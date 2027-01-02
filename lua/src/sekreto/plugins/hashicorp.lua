-- The hashicorp plugin: HashiCorp Vault, over HTTPS. Needs a socket, so
-- it is not a built-in kind - a chain that never names it never requires
-- this file (docs/design/plugin-providers.md).
--
-- A port of typescript/plugins/hashicorp.ts, which is canonical.

local err = require('sekreto.err')
local name = require('sekreto.name')
local addr = require('sekreto.addr')
local providers = require('sekreto.providers')
local json = require('sekreto.plugins.json')
local httpjson = require('sekreto.plugins.httpjson')
local support = require('sekreto.plugins.support')

local fail = err.fail
local nonempty = providers.nonempty
local trimslash = providers.trimslash
local readfile = providers.readfile
local providerplugin = providers.providerplugin
local first = support.first
local nowms = support.nowms
local renewtime = support.renewtime
local NEVER = support.NEVER
local fetchjson = httpjson.fetchjson

local M = {}

--- The KV version a spec names. None given is 2, as are JavaScript's other
--- falsy values, which Lua holds true: 0, NaN and an empty text. Of the
--- rest the numbers 1 and 2 alone are versions.
local function kvof(given)
  if nil == given or json.NULL == given or false == given or 0 == given or '' == given
      or given ~= given then
    return 2
  end

  if 1 == given or 2 == given then
    return math.tointeger(given)
  end

  -- JSON has no text for an infinity, a function, or a table that its
  -- reader did not make. The first is put as JavaScript puts it, and the
  -- others are named by their type.
  local named
  if math.huge == given or -math.huge == given then
    named = 0 < given and 'Infinity' or '-Infinity'
  elseif json.isarr(given) or json.isobj(given) then
    named = json.stringify(given)
  else
    named = json.text(given) or type(given)
  end

  -- A version typo like kv: 3 must not quietly behave as v2 and turn its
  -- 404s into misses; there is nothing safe to assume it meant.
  fail('sekreto: hashicorp: unsupported kv version: ' .. named)
end

--- HashiCorp Vault.
---
--- KV v2 (the default): `api.token` reads `{addr}/v1/{mount}/data/api`
--- and takes the `token` field of `data.data`. KV v1 reads
--- `{addr}/v1/{mount}/api` and takes the field of `data`. A 404 means
--- "not here" - a miss - so a vault can sit in a chain with fallbacks.
---
--- A Vault Enterprise namespace rides the X-Vault-Namespace header, on
--- logins as well as reads.
---
--- Instead of being handed a token, the provider can log in: Kubernetes
--- auth (the pod's service-account JWT, from its conventional path) or
--- AppRole. A failed login is an error, never a miss - it means this
--- store could not answer at all.
local function hashicorp(useaddr, token, mount, kv, vaultnamespace, auth, refuse)
  local address = useaddr or ''
  local usemount = nonempty(mount) and mount or 'secret'
  local usekv = kvof(kv)

  local livetoken = nonempty(token) and token or nil
  local renewat = NEVER

  local function baseheaders()
    local out = {}
    if nonempty(vaultnamespace) then
      out[#out + 1] = { 'X-Vault-Namespace', vaultnamespace }
    end
    return out
  end

  local function login()
    if nil == auth then
      fail('sekreto: hashicorp: no token and no auth method')
    end

    local authmount = first(auth.mount, auth.method)
    local url = trimslash(address) .. '/v1/auth/' .. authmount .. '/login'
    local body

    if 'kubernetes' == auth.method then
      local jwt = auth.jwt

      if nil == jwt then
        local file = auth.jwtfile or
          '/var/run/secrets/kubernetes.io/serviceaccount/token'
        local text = readfile(file)
        if nil == text then
          fail('sekreto: hashicorp: cannot read jwt file ' .. file)
        end
        jwt = name.trim(text)
      end

      body = json.obj({ { 'role', auth.role or '' }, { 'jwt', jwt } })
    elseif 'approle' == auth.method then
      body = json.obj({
        { 'role_id', auth.roleid or '' },
        { 'secret_id', auth.secretid or '' },
      })
    else
      fail('sekreto: hashicorp: unknown auth method: ' .. tostring(auth.method))
    end

    local res = fetchjson('POST', url, baseheaders(), json.stringify(body), refuse)
    local got = json.text(json.dig(res.body, 'auth', 'client_token'))

    if 200 ~= res.status or nil == got or '' == got then
      fail('sekreto: hashicorp login failed: ' .. res.status .. ': ' .. url)
    end

    renewat = renewtime(json.dig(res.body, 'auth', 'lease_duration'))

    return got
  end

  return {
    lookup = function(secret)
      addr.checkaddr(address)

      if nil == livetoken or nowms() >= renewat then
        livetoken = login()
      end

      local ref = name.vaultref(secret)
      local base = trimslash(address) .. '/v1/' .. usemount
      local url = (1 == usekv) and (base .. '/' .. ref.path)
        or (base .. '/data/' .. ref.path)

      local headers = baseheaders()
      headers[#headers + 1] = { 'X-Vault-Token', livetoken or '' }

      local res = fetchjson('GET', url, headers, nil, refuse)

      if 404 == res.status then
        return nil
      end

      if 200 ~= res.status then
        fail('sekreto: hashicorp error: ' .. res.status .. ': ' .. url)
      end

      local data = (1 == usekv) and json.dig(res.body, 'data')
        or json.dig(res.body, 'data', 'data')

      return json.text(json.dig(data, ref.field))
    end,
    describe = function()
      return 'hashicorp:' .. address .. '/' .. usemount
    end,
  }
end

--- The kind, as a voxgig/plugin definition.
M.hashicorp = providerplugin('hashicorp', function(spec)
  return hashicorp(spec.addr, spec.token, spec.mount, spec.kv,
    spec.vaultnamespace, spec.auth, spec.refuse)
end)

return M
