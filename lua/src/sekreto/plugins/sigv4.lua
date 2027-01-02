-- AWS Signature Version 4, hand-rolled.
--
-- The AWS providers need exactly one thing from the AWS SDK - request
-- signing - and taking the SDK for it would break the no-dependency rule
-- that keeps every port honest. SigV4 is a stable, published algorithm
-- built from HMAC-SHA256, which src/sekreto/plugins/crypto.lua carries.
-- It moved out of the core with the aws plugin: the core of no port
-- imports a hash function (docs/design/plugin-providers.md).
--
-- `sigv4` is pure: the caller passes the timestamp, so the same input
-- yields the same signature everywhere. That is what lets the shared spec
-- carry known-answer cases that all ports must reproduce bit for bit, and
-- lets the integration mock recompute the signature server-side.
--
-- `uriescape` and `uridecode` live in support, because four plugins that
-- sign nothing need them and reaching them through here would put
-- SHA-256 and HMAC behind all four.
--
-- A port of typescript/plugins/sigv4.ts, which is canonical.

local addr = require('sekreto.addr')
local crypto = require('sekreto.plugins.crypto')
local err = require('sekreto.err')
local support = require('sekreto.plugins.support')

local M = {}

local function reescape(text)
  local decoded = support.uridecode(text)
  if nil == decoded then
    err.fail('sekreto: sigv4: malformed escape in the query')
  end
  return support.uriescape(decoded)
end

-- ASCII case folding, spelled out. `string.upper` and `string.lower` go
-- through the C library's toupper/tolower, which follow the machine's
-- locale - and in a Turkish locale `i` does not fold to `I`.
local function lowerascii(text)
  return (text:gsub('[A-Z]', function(ch) return string.char(ch:byte() + 32) end))
end

local function upperascii(text)
  return (text:gsub('[a-z]', function(ch) return string.char(ch:byte() - 32) end))
end

--- The canonical query string: each pair RFC 3986-escaped, sorted by
--- escaped key then escaped value. `?b=2&a=1` signs as `a=1&b=2`.
function M.canonicalquery(query)
  if '' == query then
    return ''
  end

  local pairlist = {}
  local at = 1

  while true do
    local stop = query:find('&', at, true)
    local piece = stop and query:sub(at, stop - 1) or query:sub(at)

    local eq = piece:find('=', 1, true)
    local key = eq and piece:sub(1, eq - 1) or piece
    local value = eq and piece:sub(eq + 1) or ''

    pairlist[#pairlist + 1] = { reescape(key), reescape(value) }

    if not stop then
      break
    end
    at = stop + 1
  end

  table.sort(pairlist, function(left, right)
    if left[1] ~= right[1] then
      return left[1] < right[1]
    end
    return left[2] < right[2]
  end)

  local parts = {}
  for index, pair in ipairs(pairlist) do
    parts[index] = pair[1] .. '=' .. pair[2]
  end

  return table.concat(parts, '&')
end

--- Cut a URL where its authority begins and where it ends.
local function cuturl(url)
  local _, mark = url:find('://', 1, true)
  mark = mark or 0
  local stop = url:find('[/?#]', mark + 1) or #url + 1
  return url:sub(1, mark), url:sub(mark + 1, stop - 1), url:sub(stop)
end

--- The address with its host as it is signed: in lower case, the port a
--- plain number, and the scheme's own left out.
---
--- No platform URL type is trusted here: the signature covers `host`, and
--- a parser that keeps an explicitly written `:443`, or that leaves
--- userinfo in, signs something the server will not agree with.
function M.plainaddr(url)
  local scheme, authority, rest = cuturl(url)
  scheme = lowerascii(scheme)
  authority = authority:match('[^@]*$')

  local host, port = addr.splitaddr(scheme .. authority .. addr.bare(rest))
  local own = 'https://' == scheme and 443 or 80

  return scheme .. host .. (own == port and '' or ':' .. port) .. rest
end

--- The parts of a `plainaddr`.
local function spliturl(url)
  local _, host, tail = cuturl(url)

  local path = tail
  local query = ''

  local mark2 = tail:find('?', 1, true)
  if mark2 then
    path = tail:sub(1, mark2 - 1)
    query = tail:sub(mark2 + 1)
    local hash = query:find('#', 1, true)
    if hash then
      query = query:sub(1, hash - 1)
    end
  else
    local hash = tail:find('#', 1, true)
    if hash then
      path = tail:sub(1, hash - 1)
    end
  end

  if '' == path then
    path = '/'
  end

  return { host = host, path = path, query = query }
end

--- Trim, then collapse every internal run of spaces and tabs to one
--- space: AWS folds sequential whitespace before signing, so a header
--- value `a  b\tc` must sign as `a b c`.
local function foldvalue(text)
  local trimmed = text:gsub('^[ \t\r\n]+', ''):gsub('[ \t\r\n]+$', '')
  return (trimmed:gsub('[ \t\r\n]+', ' '))
end

--- Sign one request.
---
--- `input` is a table whose field names are the spec's JSON keys verbatim:
--- method, url, service, region, keyid, secret, datetime, headers, body,
--- session.
---
--- Returns an ORDERED list of {name, value} pairs: authorization,
--- x-amz-date, and x-amz-security-token only when a session was given.
--- The order is contract - callers print it field by field.
function M.sigv4(input)
  local url = spliturl(M.plainaddr(input.url or ''))

  local datetime = input.datetime or ''
  local date = datetime:sub(1, 8)
  local session = input.session
  if nil ~= session and '' == session then
    session = nil
  end

  -- The caller's headers first, then host / x-amz-date / the session
  -- token AFTER them, so those always win.
  local headers = {}
  local names = {}

  local function put(name, value)
    if nil == headers[name] then
      names[#names + 1] = name
    end
    headers[name] = value
  end

  for _, pair in ipairs(input.headers or {}) do
    put(lowerascii(pair[1]), foldvalue(pair[2]))
  end

  put('host', url.host)
  put('x-amz-date', datetime)
  if nil ~= session then
    put('x-amz-security-token', session)
  end

  table.sort(names)

  local canonparts = {}
  for index, name in ipairs(names) do
    canonparts[index] = name .. ':' .. headers[name] .. '\n'
  end

  local canonicalheaders = table.concat(canonparts)
  local signedheaders = table.concat(names, ';')

  local canonicalrequest = table.concat({
    upperascii(input.method or ''),
    url.path,
    M.canonicalquery(url.query),
    canonicalheaders,
    signedheaders,
    crypto.sha256hex(input.body or ''),
  }, '\n')

  local scope = date .. '/' .. (input.region or '') .. '/' ..
    (input.service or '') .. '/aws4_request'

  local stringtosign = table.concat({
    'AWS4-HMAC-SHA256',
    datetime,
    scope,
    crypto.sha256hex(canonicalrequest),
  }, '\n')

  local kdate = crypto.hmac('AWS4' .. (input.secret or ''), date)
  local kregion = crypto.hmac(kdate, input.region or '')
  local kservice = crypto.hmac(kregion, input.service or '')
  local ksigning = crypto.hmac(kservice, 'aws4_request')
  local signature = crypto.hex(crypto.hmac(ksigning, stringtosign))

  local out = {
    {
      'authorization',
      'AWS4-HMAC-SHA256 Credential=' .. (input.keyid or '') .. '/' .. scope ..
        ', SignedHeaders=' .. signedheaders ..
        ', Signature=' .. signature,
    },
    { 'x-amz-date', datetime },
  }

  if nil ~= session then
    out[#out + 1] = { 'x-amz-security-token', session }
  end

  return out
end

return M
