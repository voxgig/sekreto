-- HTTP/1.1, framed by hand, plus the one JSON round-trip every store
-- client makes - the HTTP half of the plugins, in one place and OUTSIDE
-- the core. A chain of built-in kinds never requires this file.
--
-- Lua has no client, and the dependency rule covers cryptographic
-- transport and nothing else - so the request line, the headers, the
-- length-counted and chunked bodies are all written here. The bytes go
-- through src/sekreto/plugins/net.lua to a socket the helper owns;
-- nothing in this file knows whether that socket is TLS.
--
-- Everything the transport contract asks of a round-trip is here:
--
--   * ten seconds on the whole exchange, and an 8 MiB body cap, read one
--     byte past the bound so that exceeding it is detectable;
--   * redirects are NEVER followed - a followed redirect carries
--     X-Vault-Token to a host checkaddr never saw, and can downgrade
--     https to http;
--   * proxies are ignored, because there is no library reading
--     http_proxy: the socket is opened to the address that was checked.
--     A proxy has sent a Vault token in the clear before.
--
-- A port of typescript/plugins/httpjson.ts and of rust/src/http.rs, which
-- is the model for a hand-framed port.

local err = require('sekreto.err')
local addr = require('sekreto.addr')
local net = require('sekreto.plugins.net')
local json = require('sekreto.plugins.json')

local M = {}

M.TIMEOUT = 10000
M.MAXBODY = 8 * 1024 * 1024

--- Split a URL into the pieces a request needs.
---
--- The BARE host (brackets stripped) is what is dialled and what the
--- certificate is checked against; the BRACKETED form is what goes in
--- `Host:`.
function M.split(url)
  local host, port = addr.splitaddr(addr.bare(url))

  local tls = 'https://' == url:sub(1, 8)
  local rest = url:sub(tls and 9 or 8)
  local stop = rest:find('[/?#]')
  local target = stop and rest:sub(stop) or '/'

  if '?' == target:sub(1, 1) or '#' == target:sub(1, 1) then
    target = '/' .. target
  end

  -- A default port stays implicit in `Host:`. A SigV4 signature covers
  -- the host header, and `Host: x:443` is not what was signed.
  local hostheader = host
  if port ~= (tls and 443 or 80) then
    hostheader = host .. ':' .. port
  end

  return {
    scheme = tls and 'https' or 'http',
    host = host:match('^%[(.*)%]$') or host,
    port = port,
    hostheader = hostheader,
    target = target,
    tls = tls,
  }
end

local function lowerascii(text)
  return (text:gsub('[A-Z]', function(ch) return string.char(ch:byte() + 32) end))
end

--- Join a chunked body back together, or nil where its chunks do not add
--- up: a hex size (any `;` extension dropped), CRLF, that many BYTES, CRLF,
--- until a size of zero.
---
--- Bytes are sliced, never characters: a chunk boundary may fall inside a
--- multibyte character, and a secret with any non-ASCII in it would
--- otherwise be mangled.
local function dechunk(raw)
  local parts = {}
  local at = 1

  while true do
    local stop = raw:find('\r\n', at, true)
    if nil == stop then
      return nil
    end

    local sizeline = raw:sub(at, stop - 1):gsub(';.*$', '')
    local digits = sizeline:match('^[ \t]*(%x+)[ \t]*$')
    if nil == digits then
      return nil
    end

    -- `tonumber` wraps past 64 bits, and a size that came back negative
    -- would send `at` backwards, to be read again without end.
    digits = digits:gsub('^0+', '')
    if 15 < #digits then
      return nil
    end

    local size = tonumber(digits, 16) or 0
    if 0 == size then
      return table.concat(parts)
    end
    if #raw < stop + 1 + size then
      return nil
    end

    parts[#parts + 1] = raw:sub(stop + 2, stop + 1 + size)
    at = stop + 2 + size + 2
  end
end

--- A header's value as it is sent, without the blanks at its ends. Refused
--- where it is not printable ASCII.
local function headervalue(name, value, url)
  -- In two steps: one pattern for both ends is quadratic in a run of blanks.
  local text = tostring(value)
  local from = text:find('[^\t\n\r ]')
  local sent = from and text:sub(from):match('^.*[^\t\n\r ]') or ''

  if sent:find('[^\t -~]') then
    err.fail('sekreto: cannot send the ' .. name .. ' header to ' .. addr.bare(url) ..
      ': it holds a character that no header can carry')
  end

  return sent
end

--- One HTTP exchange. Returns {status, headers, body}, or nil plus the
--- reason it could not be made. A non-2xx status is RETURNED, not a
--- failure: a 404 from a vault means "no such secret".
---
--- `headers` is a list of {name, value} pairs, in order.
function M.request(method, url, headers, body)
  local target = M.split(url)

  local lines = {
    method .. ' ' .. target.target .. ' HTTP/1.1\r\n',
    'Host: ' .. target.hostheader .. '\r\n',
    'Accept: application/json\r\n',
    'Connection: close\r\n',
  }

  for _, pair in ipairs(headers or {}) do
    lines[#lines + 1] = pair[1] .. ': ' .. headervalue(pair[1], pair[2], url) .. '\r\n'
  end

  if nil ~= body then
    lines[#lines + 1] = 'Content-Length: ' .. #body .. '\r\n'
  end

  lines[#lines + 1] = '\r\n'
  if nil ~= body then
    lines[#lines + 1] = body
  end

  local raw, why = net.fetch(
    target.host, target.port, target.tls,
    table.concat(lines), M.TIMEOUT, M.MAXBODY
  )

  if nil == raw then
    return nil, why
  end

  local mark = raw:find('\r\n\r\n', 1, true)
  if nil == mark then
    return nil, 'the store answered with no headers'
  end

  local head = raw:sub(1, mark - 1)
  local rest = raw:sub(mark + 4)

  local first = (head .. '\r\n'):match('^(.-)\r\n')
  local status = tonumber((first .. ' '):match('^HTTP/1%.[01] ([0-9][0-9][0-9]) ') or '')
  if nil == status then
    return nil, 'the store answered with no status'
  end

  local answerheaders = {}
  local lengths = 0
  for line in head:gmatch('\r\n([^\r\n]+)') do
    local name, value = line:match('^([^:]+):%s*(.*)$')
    if nil ~= name then
      name = lowerascii(name)
      answerheaders[name] = value
      lengths = lengths + ('content-length' == name and 1 or 0)
    end
  end

  -- An answer cut at the bound is the caller's to refuse, by its size.
  if M.MAXBODY < #raw then
    return { status = status, headers = answerheaders, body = '', raw = #raw }
  end

  local encoding = answerheaders['transfer-encoding']

  if 0 < lengths then
    -- `tonumber` takes a sign, a radix and an exponent, and no body holds a
    -- length of more than fifteen digits.
    local digits = answerheaders['content-length']:match('^([0-9]+)[ \t]*$')
    if 1 < lengths or nil ~= encoding or nil == digits then
      return nil, 'the store answered with a malformed length'
    end
    digits = '0' .. digits:gsub('^0+', '')
    if 16 < #digits or #rest < tonumber(digits) then
      return nil, 'the store answered with a part of its body'
    end
    rest = rest:sub(1, tonumber(digits))
  elseif nil ~= lowerascii(encoding or ''):find('chunked', 1, true) then
    rest = dechunk(rest)
    if nil == rest then
      return nil, 'the store answered with a malformed chunk'
    end
  end

  return { status = status, headers = answerheaders, body = rest, raw = #raw }
end

--- One JSON round-trip's result: the status, and the parsed body.
---
--- Network failure is always an error - an unreachable store is a store
--- that could not answer, and answering a miss there would fall silently
--- through to a weaker store.
---
--- `refuse` is asked first: anything but nil it answers is raised as it
--- is, before anything is opened.
function M.fetchjson(method, url, headers, body, refuse)
  if nil ~= refuse then
    local refused = refuse(method, url)
    if nil ~= refused then
      error(refused, 0)
    end
  end

  local res, why = M.request(method, url, headers, body)

  if nil == res then
    err.fail('sekreto: cannot reach ' .. addr.bare(url) .. ': ' .. why)
  end

  -- One byte over the bound is enough to know it was exceeded. An endless
  -- body is a store that could not answer, so this raises rather than
  -- returning a miss - the latter would fall through to a weaker store on
  -- an attacker's cue.
  if M.MAXBODY < res.raw then
    err.fail('sekreto: oversized response from ' .. addr.bare(url))
  end

  local parsed = json.parse(res.body)

  -- A success status promised JSON; a body that does not parse means the
  -- store could not answer coherently. Error statuses may carry any body
  -- - they are decided on status alone.
  if 200 == res.status and nil == parsed then
    err.fail('sekreto: malformed response from ' .. addr.bare(url))
  end

  return { status = res.status, body = parsed }
end

return M
