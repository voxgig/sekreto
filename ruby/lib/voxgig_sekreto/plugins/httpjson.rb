# frozen_string_literal: true

# The HTTP half of every plugin that speaks to a store over the wire, in
# one place and OUTSIDE the core: a chain of built-ins never requires this
# file. One JSON round-trip, bounded in time and in size, refusing
# redirects and ignoring proxies; and the small helpers every store client
# needs.
#
# `uriescape` lives here rather than with sigv4 because four plugins that
# never sign anything need it - azure, 1password, doppler, infisical - and
# reaching it through sigv4 would make each of them require openssl. It is
# RFC 3986 escaping, which is stricter than Ruby's own encoders: AWS wants
# `!`, `'`, `(`, `)` and `*` escaped too, and CGI.escape writes a space as
# `+`.
#
# A port of typescript/plugins/httpjson.ts, which is canonical.

require 'json'
require 'net/http'
require 'uri'

require_relative '../../voxgig_sekreto'

module VoxgigSekreto
  # How long any single vault round-trip may take before it is treated
  # as unreachable. Ports carry the same bound.
  HTTP_TIMEOUT = 10

  # How much of a response body will be read before the store is treated as
  # having answered incoherently. Ports carry the same bound.
  #
  # Far above anything real - the largest legitimate payload this library
  # fetches is Doppler's whole-config download, measured in kilobytes. A
  # bound is needed because the TIMEOUT is not one: ten seconds on a
  # loopback or datacentre link is gigabytes, and the body is accumulated in
  # memory before it is parsed. This runs on an application's startup path,
  # so the failure is the application never starting.
  HTTP_MAXBODY = 8 * 1024 * 1024

  # JavaScript's white space, which Number() trims, as the bytes of its
  # UTF-8 form, so that a text in any encoding, or in none, can be read.
  # U+FEFF is in it, and U+0085 is not.
  JSSPACES = [
    ' ', "\t", "\n", "\v", "\f", "\r", "\u00A0", "\u1680", "\u2000", "\u2001", "\u2002", "\u2003",
    "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009", "\u200A", "\u2028", "\u2029",
    "\u202F", "\u205F", "\u3000", "\uFEFF"
  ].map(&:b).freeze

  DECIMAL = /\A([0-9]*)(?:\.([0-9]*))?(?:[eE]([+-]?)([0-9]+))?\z/n
  RADIXED = /\A0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)\z/n
  RADIXES = { 'x' => 16, 'o' => 8, 'b' => 2 }.freeze

  # From PASTFLOAT on a number rounds to no Float, and down to LEASTHALF
  # it rounds to zero.
  PASTFLOAT = (2**1024) - (2**970)
  LEASTHALF = Rational(1, 2**1075)

  JSONESCAPE = %r{\\(?:["\\/bfnrt]|u\h{4})}n
  JSONTEXT = /"[^"]*"/n

  module_function

  # Internal: where the white space that `bytes` starts with ends. The
  # port's own tool reads VAULT_KV with it.
  def spaceend(bytes)
    at = 0
    loop do
      space = JSSPACES.find { |one| bytes.byteslice(at, one.bytesize) == one }
      return at if space.nil?

      at += space.bytesize
    end
  end

  def spacestart(bytes, from)
    at = bytes.bytesize
    loop do
      space = JSSPACES.find do |one|
        from <= at - one.bytesize && bytes.byteslice(at - one.bytesize, one.bytesize) == one
      end
      return at if space.nil?

      at -= space.bytesize
    end
  end

  def wholefloat(whole)
    return whole.to_f if whole.abs < PASTFLOAT

    whole.negative? ? -Float::INFINITY : Float::INFINITY
  end

  # A decimal's digits as a Float. `to_f` warns of a number past a Float
  # or below the least one, so it is handed neither. The digits go to it
  # as a digit, a point, the digits that can move the rounding and a power
  # of ten, and one last digit stands for the rest.
  def decimalfloat(whole, part, exponent)
    digits = whole + part
    mantissa = digits.sub(/\A0+/n, '')
    return 0.0 if mantissa.empty?

    lead = exponent + whole.bytesize - (digits.bytesize - mantissa.bytesize) - 1
    return Float::INFINITY if 308 < lead
    return 0.0 if lead < -324

    rest = mantissa.byteslice(1..)
    if 800 < rest.bytesize
      rest = rest.byteslice(0, 800) + (rest.byteslice(800..).match?(/[1-9]/n) ? '1' : '0')
    end

    if 308 == lead || -324 == lead
      value = Rational((mantissa[0] + rest).to_i, 10**rest.bytesize) * (10**lead)
      return Float::INFINITY if PASTFLOAT <= value
      return 0.0 if value <= LEASTHALF
    end

    "#{mantissa[0]}.#{rest}0e#{lead}".to_f
  end

  # Text as the canonical's Number() reads it: NaN where it is no number
  # there.
  def textnumber(text)
    bytes = text.b
    from = spaceend(bytes)
    literal = bytes.byteslice(from, spacestart(bytes, from) - from)
    return 0.0 if literal.empty?

    if RADIXED.match?(literal)
      return wholefloat(literal.byteslice(2..).to_i(RADIXES[literal[1].downcase]))
    end

    sign = literal.start_with?('-') ? -1.0 : 1.0
    literal = literal.byteslice(1..) if literal.start_with?('+', '-')
    return sign * Float::INFINITY if 'Infinity' == literal

    whole, part, powersign, power = DECIMAL.match(literal)&.captures
    part ||= ''
    return Float::NAN if whole.nil? || (whole.empty? && part.empty?)

    # An exponent this long is past a Float's range, whatever it holds.
    power = (power || '0').sub(/\A0+/n, '')
    exponent = 9 < power.bytesize ? 999_999_999 : power.to_i

    sign * decimalfloat(whole, part, '-' == powersign ? -exponent : exponent)
  end

  # An expiry in seconds, as the canonical's Number() reads it. NaN is no
  # expiry.
  def lifetime(expires)
    return textnumber(expires) if expires.is_a?(String)
    return wholefloat(expires) if expires.is_a?(Integer)

    expires.to_f
  end

  # A header's value as it is sent, without the blanks at its ends. Refused
  # where it is not printable ASCII.
  #
  # Internal: the port's own tool sends its token so.
  def headervalue(name, value, url)
    bytes = value.to_s.b
    from = bytes.index(/[^\t\n\r ]/n)
    sent = from.nil? ? '' : bytes.byteslice(from..bytes.rindex(/[^\t\n\r ]/n))
    return sent unless sent.match?(/[^\t -~]/n)

    raise SekretoError, 'sekreto: cannot send the ' + name + ' header to ' + url.split('?')[0] +
                        ': it holds a character that no header can carry'
  end

  # One length of digits alone, and none beside a transfer-encoding.
  # Net::HTTP looks for digits anywhere in the first length.
  def framed?(res)
    lengths = res.get_fields('content-length')
    return true if lengths.nil?

    1 == lengths.size && /\A[0-9]+[ \t]*\z/.match?(lengths[0]) && !res.key?('transfer-encoding')
  end

  # A value from JSON text, as the canonical's JSON.parse reads it. Ruby's
  # own also takes an escape that JSON has not, and a comment: a backslash
  # is left when JSON's escapes are out, or a slash when the texts are.
  def readjson(text)
    plain = text.b.gsub(JSONESCAPE, '')

    if plain.include?('\\') || plain.gsub(JSONTEXT, '').include?('/')
      raise JSON::ParserError, 'not JSON'
    end

    JSON.parse(text)
  end

  # One JSON round-trip, returning [status, parsed-json-or-nil]. A 404 is
  # a normal answer here, not an exception: callers decide on status
  # first. Network failure is always an error - an unreachable store is a
  # store that could not answer. `refuse` is asked first: an exception it
  # returns is raised as it is, before anything is opened.
  def fetchjson(method, url, headers, body = nil, refuse = nil)
    refused = refuse&.call(method, url)
    raise refused unless refused.nil?

    splitaddr(url.split('?')[0])

    begin
      uri = URI.parse(url)
    rescue URI::Error
      raise SekretoError, 'sekreto: not a valid http(s) address: ' + url.split('?')[0]
    end

    request = 'POST' == method ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
    headers.each { |key, value| request[key] = headervalue(key, value, url) }
    request.body = body unless body.nil?

    # Declared out here: the streaming block below fills it, and a variable
    # first assigned inside the block would not survive it.
    text = +''

    response = begin
      # The two nils are the proxy address and port: a secrets client dials
      # the address it was configured with and nowhere else. Left off, this
      # defaults to :ENV and reads http_proxy. Ruby's resolver does exempt
      # loopback, so the local dev vault was never exposed - but the GCP and
      # Azure metadata endpoints are not loopback, and the tokens they return
      # would have gone through the proxy.
      #
      # The timeouts are the canonical port's 10s bound. Left off, Net::HTTP
      # defaults to 60 - six times that - so a vault that accepted the
      # connection and then said nothing held an application's startup for a
      # minute per request. Measured before this: still blocked at 35s where
      # every other port had given up at 10.
      # max_retries: 0 because Net::HTTP retries an idempotent request once
      # by default, which quietly doubled the bound above - measured at 20s
      # against a silent server, not the 10 the constant says. A vault read
      # is not something to repeat on its own initiative either: the caller
      # decides whether a store that could not answer is worth asking again.
      Net::HTTP.start(uri.hostname, uri.port, nil, nil,
                      use_ssl: 'https' == uri.scheme,
                      open_timeout: HTTP_TIMEOUT,
                      read_timeout: HTTP_TIMEOUT,
                      write_timeout: HTTP_TIMEOUT,
                      max_retries: 0) do |http|
        # Left on, a body shorter than its length is handed over.
        http.ignore_eof = false

        # Streamed against HTTP_MAXBODY rather than taking response.body,
        # which buffers whatever arrives. An endless body would otherwise be
        # accumulated in memory until the deadline, which on a loopback or
        # datacentre link is gigabytes.
        http.request(request) do |res|
          unless framed?(res)
            raise SekretoError, 'sekreto: malformed response from ' + url.split('?')[0]
          end

          res.read_body do |chunk|
            text << chunk
            if HTTP_MAXBODY < text.bytesize
              raise SekretoError,
                    'sekreto: oversized response from ' + url.split('?')[0]
            end
          end
          res
        end
      end
    rescue SekretoError
      # An endless body is a store that could not answer, so this propagates
      # rather than becoming a miss - the latter would fall through to a
      # weaker store on an attacker's cue.
      raise
    rescue StandardError => e
      # The client's words where no answer had begun. Behind that they repeat
      # the answer, so the error is named alone.
      before = [SystemCallError, SocketError, Timeout::Error].any? { |kind| e.is_a?(kind) } ||
               ('https' == uri.scheme && e.is_a?(OpenSSL::SSL::SSLError))
      raise SekretoError,
            'sekreto: cannot reach ' + url.split('?')[0] + ': ' + (before ? e.message : e.class.name)
    end

    parsed = begin
      readjson(text)
    rescue JSON::ParserError, TypeError
      # A success status promised JSON; a body that does not parse means
      # the store could not answer coherently, and treating it as a miss
      # would fall through to a weaker store. Error statuses may carry
      # any body - they are decided on status alone.
      if 200 == response.code.to_i
        raise SekretoError, 'sekreto: malformed response from ' + url.split('?')[0]
      end

      nil
    end

    [response.code.to_i, parsed]
  end

  # RFC 3986 escaping, which is stricter than most library encoders: AWS
  # wants `!`, `'`, `(`, `)` and `*` escaped too.
  def uriescape(text)
    text.to_s.gsub(/[^A-Za-z0-9\-_.~]/) do |ch|
      ch.bytes.map { |byte| format('%%%02X', byte) }.join
    end
  end

  # Percent-decode, and nothing else: `+` stays `+`, as on the wire.
  def uridecode(text)
    decoded = text.b.gsub(/%([0-9A-Fa-f]{2})/) { [Regexp.last_match(1)].pack('H2') }
    decoded.force_encoding(Encoding::UTF_8)
    return decoded if decoded.valid_encoding? && !text.b.match?(/%(?![0-9A-Fa-f]{2})/)

    raise SekretoError, 'sekreto: sigv4: malformed escape in the query'
  end
end
