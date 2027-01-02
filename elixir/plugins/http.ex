# One HTTP round-trip, framed in-tree over OTP's own sockets - and
# OUTSIDE THE CORE, because a socket is what makes a kind a plugin. Seven
# of the eleven plugin kinds reach a vault over HTTPS; a chain of the four
# built-ins never loads this module at all, and the BEAM never loads a
# module nothing calls.
#
# `:httpc` is in the distribution and is not used. Three of this library's
# rules are not expressible through it: the 8 MiB body bound (httpc
# buffers whatever arrives before the caller sees a byte), the single
# ten-second deadline across connect, send and read, and the guarantee
# that no proxy is consulted - httpc's proxy, cookie and redirect settings
# live on a shared profile that the host application may already have
# configured. So the request line, the headers and the chunked body are
# assembled and read here, over `:gen_tcp` and `:ssl` directly.
#
# Response headers are decoded by OTP's `{:packet, :http_bin}` mode, which
# is part of the runtime rather than a dependency.
#
# TLS is NOT hand-rolled: `:ssl` is OTP's, and it is the audit surface.
#
# THE URL FUNCTIONS LIVE HERE, not with the signer that also needs them.
# Splitting a URL and escaping a query parameter is what a client does on
# every request; SigV4 canonicalises the same pieces, so it calls these -
# the other way round would make every HTTPS kind reach a hash function
# for a string function. Ruby's port draws the same line.
#
# The models are rust/src/http.rs and the framing recipe every port
# without a client follows.

defmodule Sekreto.Plugins.Http do
  @moduledoc """
  The HTTP/1.1 client sekreto carries, and the TLS binding with it.

  A plugin module: nothing under `src/` names it. See
  docs/design/plugin-providers.md.
  """

  alias Sekreto.Error
  alias Sekreto.Providers

  # How long any single vault round-trip may take before the store is
  # treated as unreachable. Ports carry the same bound, and it covers the
  # whole trip - connect, send and read - not each step, because a deadline
  # per step is no deadline at all when the name resolves to many addresses.
  @timeout 10_000

  # How much of a response body will be read before the store is treated as
  # having answered incoherently. Far above anything real: the largest
  # legitimate payload this library fetches is Doppler's whole-config
  # download, measured in kilobytes. A bound is needed because the timeout
  # is not one - ten seconds on a loopback or datacentre link is gigabytes,
  # and this runs on an application's startup path, so the failure is the
  # application never starting.
  @maxbody 8 * 1024 * 1024

  # Headers are bounded too, and much harder: nothing legitimate sends more.
  @maxhead 64 * 1024

  @doc "A URL without its query string, for a message that must not leak one."
  def bare(url), do: url |> :binary.split("?") |> hd()

  @doc """
  RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
  wants everything but unreserved characters escaped, with uppercase hex.
  """
  def uriescape(text) do
    text
    |> :binary.bin_to_list()
    |> Enum.map_join("", fn ch ->
      if (?A <= ch and ?Z >= ch) or (?a <= ch and ?z >= ch) or (?0 <= ch and ?9 >= ch) or
           ch in [?-, ?_, ?., ?~] do
        <<ch>>
      else
        # UPPERCASE hex, deliberately: RFC 3986 and AWS SigV4 both
        # specify uppercase percent-escapes, and Integer.to_string/2
        # already gives that. src/json.ex uses the same call and must
        # LOWERCASE it -- the two are opposite requirements, which is
        # exactly how one gets copied onto the other by mistake.
        #
        # THE SPLIT MOVED THIS, TWICE, AND THE PAIRING SURVIVED BOTH:
        # `uriescape` was in src/sigv4.ex, went to plugins/ with the
        # signer, and then came here so that a kind which signs nothing
        # does not reach a hash function to escape a query parameter.
        # src/json.ex stayed in the core. Neither file is beside the
        # other any more, so each names the other outright, and
        # `hexcase` in test/plugins_test.exs pins the pair: no
        # conformance group and no integration check can see a flip.
        "%" <> String.pad_leading(Integer.to_string(ch, 16), 2, "0")
      end
    end)
  end

  @doc "Percent-decode, and nothing else: `+` stays `+`, as on the wire."
  def uridecode(text) do
    decoded = if not (text =~ ~r/%(?![0-9A-Fa-f]{2})/), do: uridecode(text, [])

    if nil == decoded or not String.valid?(decoded) do
      raise Error, message: "sekreto: sigv4: malformed escape in the query"
    end

    decoded
  end

  defp uridecode(<<>>, acc), do: acc |> Enum.reverse() |> IO.iodata_to_binary()

  defp uridecode(<<?%, digits::binary-size(2), rest::binary>>, acc),
    do: uridecode(rest, [String.to_integer(digits, 16) | acc])

  defp uridecode(<<head, rest::binary>>, acc), do: uridecode(rest, [head | acc])

  @doc """
  The `host` header value for a URL: the WHATWG `URL.host` - hostname
  lowercased, userinfo stripped, and the port appended only when it is not
  the scheme's default.

  Hand-split, like `checkaddr`: a platform URL type is free to disagree,
  and `Host: example.com:443` is not what a signature covering `host`
  was computed over.
  """
  def urlhost(url) do
    {scheme, authority, _path, _query} = urlparts(url)

    authority =
      case String.split(authority, "@") do
        [only] -> only
        many -> List.last(many)
      end

    {host, port} =
      if String.starts_with?(authority, "[") do
        case :binary.match(authority, "]") do
          {at, _len} ->
            {binary_part(authority, 0, at + 1),
             binary_part(authority, at + 1, byte_size(authority) - at - 1)}

          :nomatch ->
            {authority, ""}
        end
      else
        case :binary.split(authority, ":") do
          [only] -> {only, ""}
          [head, tail] -> {head, ":" <> tail}
        end
      end

    port =
      cond do
        ":" == port -> ""
        "https://" == scheme and ":443" == port -> ""
        "http://" == scheme and ":80" == port -> ""
        true -> port
      end

    String.downcase(host, :ascii) <> port
  end

  @doc """
  A URL split into scheme, authority, raw path and raw query - by hand, so
  that every port cuts it in the same place.
  """
  def urlparts(url) do
    {scheme, rest} =
      cond do
        String.starts_with?(url, "https://") -> {"https://", binary_part(url, 8, byte_size(url) - 8)}
        String.starts_with?(url, "http://") -> {"http://", binary_part(url, 7, byte_size(url) - 7)}
        true -> {"", url}
      end

    {authority, tail} =
      case cutat(rest, [?/, ??, ?#]) do
        nil -> {rest, ""}
        at -> {binary_part(rest, 0, at), binary_part(rest, at, byte_size(rest) - at)}
      end

    {tail, _fragment} =
      case cutat(tail, [?#]) do
        nil -> {tail, ""}
        at -> {binary_part(tail, 0, at), binary_part(tail, at, byte_size(tail) - at)}
      end

    {path, query} =
      case :binary.split(tail, "?") do
        [only] -> {only, ""}
        [head, more] -> {head, more}
      end

    {scheme, authority, path, query}
  end

  defp cutat(text, chars), do: cutat(text, chars, 0)

  defp cutat(text, chars, at) do
    case text do
      <<_::binary-size(at), ch, _::binary>> ->
        if ch in chars, do: at, else: cutat(text, chars, at + 1)

      _other ->
        nil
    end
  end

  @doc """
  One request. Answers `%{status: integer, body: binary}`.

  Every failure to complete the trip raises: an unreachable store is a
  store that could not answer, never a store that did not have the secret.

  Redirects are never followed. A followed redirect would carry
  `X-Vault-Token` to a host `checkaddr` never saw, and could downgrade
  https to http.
  """
  def fetch(method, url, headers \\ [], body \\ nil) do
    deadline = now() + @timeout

    {scheme, _authority, rawpath, rawquery} = urlparts(url)
    tls = "https://" == scheme

    # The bare host - brackets stripped - is what is dialled and what the
    # certificate is checked against.
    {host, port} = Providers.splitaddr(bare(url))
    host = host |> String.trim_leading("[") |> String.trim_trailing("]")

    path = if "" == rawpath, do: "/", else: rawpath
    target = if "" == rawquery, do: path, else: path <> "?" <> rawquery

    request = [
      String.upcase(method, :ascii),
      " ",
      target,
      " HTTP/1.1\r\n",
      # A default port stays implicit: a SigV4 signature covers `host`, and
      # `Host: example.com:443` is not what was signed.
      "Host: ",
      urlhost(url),
      "\r\n",
      "Accept: application/json\r\n",
      "Connection: close\r\n",
      Enum.map(headers, fn {key, value} ->
        [key, ": ", headervalue(key, to_string(value), url), "\r\n"]
      end),
      if(nil == body, do: [], else: ["Content-Length: ", Integer.to_string(byte_size(body)), "\r\n"]),
      "\r\n",
      body || ""
    ]

    {kind, sock} = connect(url, host, port, tls, deadline)

    try do
      send!(url, kind, sock, request)
      {status, resheaders} = readhead(url, kind, sock, deadline)
      %{status: status, body: readbody(url, kind, sock, deadline, resheaders)}
    after
      close(kind, sock)
    end
  end

  # ------------------------------------------------------------- the wire

  defguardp blank(char) when char in [?\t, ?\n, ?\r, ?\s]

  # A header's value as it is sent, without the blanks at its ends. Refused
  # where it is not printable ASCII.
  defp headervalue(key, <<char, rest::binary>>, url) when blank(char),
    do: headervalue(key, rest, url)

  defp headervalue(key, value, url) do
    sent = binary_part(value, 0, solid(value, byte_size(value)))

    if not printable?(sent) do
      raise Error,
        message:
          "sekreto: cannot send the #{key} header to #{bare(url)}: " <>
            "it holds a character that no header can carry"
    end

    sent
  end

  # How much of the value stands before the blanks at its end.
  defp solid(_value, 0), do: 0

  defp solid(value, size) do
    if blank(:binary.at(value, size - 1)), do: solid(value, size - 1), else: size
  end

  defp printable?(<<char, rest::binary>>) when char in ?\s..?~ or ?\t == char,
    do: printable?(rest)

  defp printable?(rest), do: "" == rest

  defp now, do: System.monotonic_time(:millisecond)

  defp left(url, deadline) do
    remaining = deadline - now()
    if 0 >= remaining, do: unreachable(url, "timed out")
    remaining
  end

  defp unreachable(url, why) do
    raise Error, message: "sekreto: cannot reach " <> bare(url) <> ": " <> why
  end

  defp reason(why) when is_binary(why), do: why
  defp reason(why) when is_atom(why), do: to_string(:inet.format_error(why))
  defp reason({:tls_alert, {name, _text}}), do: "TLS alert: " <> to_string(name)
  defp reason(why), do: inspect(why)

  defp connect(url, host, port, false, deadline) do
    opts = [:binary, active: false, packet: :raw, nodelay: true]

    case :gen_tcp.connect(dial(host), port, opts, left(url, deadline)) do
      {:ok, sock} -> {:tcp, sock}
      {:error, why} -> unreachable(url, reason(why))
    end
  end

  defp connect(url, host, port, true, deadline) do
    start()

    case :ssl.connect(dial(host), port, tlsopts(host), left(url, deadline)) do
      {:ok, sock} ->
        checkpeer(url, host, sock)
        {:tls, sock}

      {:error, why} ->
        unreachable(url, reason(why))
    end
  end

  # An IP literal is dialled as an address tuple, a name as a charlist:
  # `:gen_tcp.connect` then resolves the name itself, under the ONE
  # deadline, rather than this code giving each returned address a fresh
  # ten seconds.
  defp dial(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, address} -> address
      {:error, _why} -> String.to_charlist(host)
    end
  end

  # The four obligations of a TLS binding, spelled out. A binding that
  # connects without verifying is worse than no TLS, because it looks like
  # it works.
  defp tlsopts(host) do
    literal = match?({:ok, _address}, :inet.parse_address(String.to_charlist(host)))

    [
      :binary,
      active: false,
      packet: :raw,
      # (1) verify the chain, against the system trust store plus whatever
      # SEKRETO_CA_BUNDLE adds.
      verify: :verify_peer,
      cacerts: roots(),
      depth: 10,
      versions: [:"tlsv1.2", :"tlsv1.3"],
      # (2) verify the hostname. Separate from the chain, and the half
      # people forget.
      customize_hostname_check: [
        match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
      ],
      # (3) send SNI - but never for an IP literal, which RFC 6066 forbids.
      server_name_indication: if(literal, do: :disable, else: String.to_charlist(host)),
      # A refused handshake is reported by the error this raises; OTP's own
      # notice would put a second copy of it on the host application's
      # stderr, which is not this library's to write on.
      log_level: :none
    ]
  end

  # (2), continued. OTP matches a DNS name for us; an IP literal is checked
  # here, explicitly, against the certificate's iPAddress SAN. `SSL_set1_host`
  # and its equivalents do DNS-name matching and will not match an address,
  # and this repository's only TLS test endpoint is an address.
  defp checkpeer(url, host, sock) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:error, _why} ->
        :ok

      {:ok, address} ->
        with {:ok, der} <- :ssl.peercert(sock),
             cert <- :public_key.pkix_decode_cert(der, :otp),
             true <- :public_key.pkix_verify_hostname(cert, [{:ip, address}]) do
          :ok
        else
          _other -> unreachable(url, "certificate does not name " <> host)
        end
    end
  end

  @doc """
  The trust roots: the platform's, plus any certificate `SEKRETO_CA_BUNDLE`
  names.

  ADDITIVE, never a replacement, and it fails open in silence - an
  unreadable file or an unparseable certificate adds no roots and raises
  nothing, exactly as in every other port.
  """
  def roots do
    system = platformroots()
    system ++ pemcerts(Sekreto.Providers.envtext("SEKRETO_CA_BUNDLE"))
  end

  defp platformroots do
    Code.ensure_loaded(:public_key)

    got =
      if function_exported?(:public_key, :cacerts_get, 0) do
        try do
          :public_key.cacerts_get()
        rescue
          _err -> []
        catch
          _kind, _err -> []
        end
      else
        []
      end

    if [] == got, do: pemcerts("/etc/ssl/certs/ca-certificates.crt"), else: got
  end

  defp pemcerts(nil), do: []
  defp pemcerts(""), do: []

  defp pemcerts(path) do
    case File.read(path) do
      {:ok, pem} ->
        try do
          pem
          |> :public_key.pem_decode()
          |> Enum.filter(fn {label, _der, _cipher} -> :Certificate == label end)
          |> Enum.map(fn {_label, der, _cipher} -> der end)
        rescue
          _err -> []
        catch
          _kind, _err -> []
        end

      {:error, _why} ->
        []
    end
  end

  defp send!(url, kind, sock, data) do
    case tsend(kind, sock, data) do
      :ok -> :ok
      {:error, why} -> unreachable(url, reason(why))
    end
  end

  defp tsend(:tcp, sock, data), do: :gen_tcp.send(sock, data)
  defp tsend(:tls, sock, data), do: :ssl.send(sock, data)

  defp trecv(:tcp, sock, len, timeout), do: :gen_tcp.recv(sock, len, timeout)
  defp trecv(:tls, sock, len, timeout), do: :ssl.recv(sock, len, timeout)

  defp tsetopts(:tcp, sock, opts), do: :inet.setopts(sock, opts)
  defp tsetopts(:tls, sock, opts), do: :ssl.setopts(sock, opts)

  defp close(:tcp, sock), do: :gen_tcp.close(sock)
  defp close(:tls, sock), do: :ssl.close(sock)

  # The headers are decoded by OTP's own HTTP packet mode. The status line is
  # not: that mode lets a status wrap around at 32 bits.
  defp readhead(url, kind, sock, deadline) do
    tsetopts(kind, sock, packet: :line)
    line = readline(url, kind, sock, deadline, "")
    tsetopts(kind, sock, packet: :httph_bin)

    case Regex.run(~r"\AHTTP/1\.[01] ([0-9]{3})(?: .*)?\r\n\z"s, line) do
      [_all, code] ->
        {String.to_integer(code), readheaders(url, kind, sock, deadline, [], 0)}

      nil ->
        raise Error, message: "sekreto: malformed response from " <> bare(url)
    end
  end

  # A line longer than the socket's buffer comes in pieces.
  defp readline(url, kind, sock, deadline, taken) do
    if @maxhead < byte_size(taken) do
      raise Error, message: "sekreto: oversized response from " <> bare(url)
    end

    case trecv(kind, sock, 0, left(url, deadline)) do
      {:ok, piece} ->
        if String.ends_with?(piece, "\n"),
          do: taken <> piece,
          else: readline(url, kind, sock, deadline, taken <> piece)

      {:error, why} ->
        unreachable(url, reason(why))
    end
  end

  defp readheaders(url, kind, sock, deadline, acc, taken) do
    if @maxhead < taken do
      raise Error, message: "sekreto: oversized response from " <> bare(url)
    end

    case trecv(kind, sock, 0, left(url, deadline)) do
      {:ok, :http_eoh} ->
        acc

      {:ok, {:http_header, _len, name, _reserved, value}} ->
        key = String.downcase(to_string(name), :ascii)
        text = to_string(value)
        readheaders(url, kind, sock, deadline, [{key, text} | acc], taken + byte_size(text) + 32)

      {:ok, _other} ->
        readheaders(url, kind, sock, deadline, acc, taken)

      {:error, why} ->
        unreachable(url, reason(why))
    end
  end

  defp readbody(url, kind, sock, deadline, resheaders) do
    tsetopts(kind, sock, packet: :raw)

    chunked =
      case List.keyfind(resheaders, "transfer-encoding", 0) do
        {_key, value} -> String.contains?(String.downcase(value, :ascii), "chunked")
        nil -> false
      end

    case for {"content-length", value} <- resheaders, do: value do
      [] when chunked ->
        unchunk(url, drain(url, kind, sock, deadline, nil))

      [] ->
        # `Connection: close` was sent, so the server ends the body by
        # ending the connection.
        drain(url, kind, sock, deadline, nil)

      lengths ->
        coded = List.keymember?(resheaders, "transfer-encoding", 0)
        size = if 1 == length(lengths) and not coded, do: bodylength(hd(lengths))

        if nil == size do
          raise Error, message: "sekreto: malformed response from " <> bare(url)
        end

        if @maxbody < size do
          raise Error, message: "sekreto: oversized response from " <> bare(url)
        end

        drain(url, kind, sock, deadline, size)
    end
  end

  # Digits and nothing else: `Integer.parse/2` takes a sign. A length of more
  # than fifteen digits is past the bound.
  defp bodylength(value) do
    with [_all, digits] <- Regex.run(~r/\A[ \t]*([0-9]+)[ \t]*\z/, value) do
      digits = String.trim_leading(digits, "0")
      if 15 < byte_size(digits), do: @maxbody + 1, else: String.to_integer("0" <> digits)
    end
  end

  # Read `want` bytes, or everything up to the close when `want` is nil.
  # One byte over the bound is enough to know it was exceeded; an endless
  # body is a store that could not answer, so this raises rather than
  # answering a miss on an attacker's cue.
  defp drain(url, kind, sock, deadline, want), do: drain(url, kind, sock, deadline, want, [], 0)

  defp drain(url, kind, sock, deadline, want, acc, taken) do
    cond do
      @maxbody < taken ->
        raise Error, message: "sekreto: oversized response from " <> bare(url)

      nil != want and taken >= want ->
        acc |> Enum.reverse() |> IO.iodata_to_binary() |> binary_part(0, want)

      true ->
        ask = if nil == want, do: 0, else: min(want - taken, @maxbody + 1 - taken)

        case trecv(kind, sock, ask, left(url, deadline)) do
          {:ok, piece} ->
            drain(url, kind, sock, deadline, want, [piece | acc], taken + byte_size(piece))

          {:error, :closed} when nil == want ->
            acc |> Enum.reverse() |> IO.iodata_to_binary()

          {:error, why} ->
            unreachable(url, reason(why))
        end
    end
  end

  # Chunked bodies, by hand: a hex length (any `;`-separated extension
  # dropped), CRLF, that many BYTES, CRLF. Bytes, not characters: a chunk
  # boundary may fall inside a multibyte character, and a secret holding
  # one would otherwise take the process down.
  defp unchunk(url, body), do: unchunk(url, body, [])

  defp unchunk(url, body, acc) do
    with [head, rest] <- :binary.split(body, "\r\n"),
         count when is_integer(count) <- chunksize(head) do
      case rest do
        _any when 0 == count ->
          acc |> Enum.reverse() |> IO.iodata_to_binary()

        <<piece::binary-size(count), "\r\n", tail::binary>> ->
          unchunk(url, tail, [piece | acc])

        _short ->
          raise Error, message: "sekreto: malformed response from " <> bare(url)
      end
    else
      _other -> raise Error, message: "sekreto: malformed response from " <> bare(url)
    end
  end

  # Hex digits and nothing else: `Integer.parse/2` takes a sign, and a
  # negative size would raise out of `binary_part/3`. No body holds a size
  # of more than fifteen digits.
  defp chunksize(head) do
    text = head |> :binary.split(";") |> hd() |> String.trim()

    case Regex.run(~r/\A0*([0-9A-Fa-f]{1,15})\z/, text) do
      [_all, digits] -> String.to_integer(digits, 16)
      nil -> nil
    end
  end

  @doc "The applications a round-trip needs, started explicitly."
  def start do
    {:ok, _apps} = :application.ensure_all_started(:ssl)
    :ok
  end
end
