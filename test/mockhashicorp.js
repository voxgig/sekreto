// A stand-in HashiCorp Vault for the integration test.
//
//   KV v2   GET  /v1/{mount}/data/{path}        X-Vault-Token
//           -> {"data":{"data":{field:value}}}
//   KV v1   GET  /v1/{mount}/{path}             X-Vault-Token
//           -> {"data":{field:value}}
//   auth    POST /v1/auth/kubernetes/login      {"role","jwt"}
//           POST /v1/auth/approle/login         {"role_id","secret_id"}
//           -> {"auth":{"client_token":...}}
//
// That is HashiCorp's published wire protocol, so this mock is a genuine
// stand-in: the provider talks to it exactly as it would to a real Vault.
//
// The answers no Vault gives: a read under a mount of `NOTJSON` below is a
// 200 whose body JSON.parse refuses, and every port must refuse it too.
// Under a mount of `OTHERSHAPE` the body is JSON, with no map where the
// fields of a secret are due. Under a mount named `size...` the body comes
// in chunks, and the first size line is no size.
//
// Under the mount `chunked` the secret comes in two good chunks, which meet
// inside a character of two bytes.
//
// Under a mount of `BROKEN` the bytes are no answer at all, with the real
// secret in them: a port that takes them hands it over, and one that quotes
// them shows it.
//
// A login with the role id `linebreak` is answered with the token, a line
// break and a header behind it.
//
// Under the mount `exponents` the secret has two numbers beside it that
// JSON.parse reads as 0, with exponents of ten digits and of twenty. Under
// the mount `twice` the field is there twice, and the last is the secret.
//
// With --namespace=<ns>, every request (logins included) must carry
// X-Vault-Namespace: <ns> - which is how a port's namespace support is
// proven end to end, the way Vault Enterprise would demand it.
//
// There is deliberately no boru mock here. boru's provision protocol
// (`boru vault serve`) is served by the real binary in the integration
// run; imitating it would test the imitation, not the integration.
//
// Usage: node mockhashicorp.js <port> <token>
//          [--namespace=NS] [--jwt=JWT --role=ROLE]
//          [--roleid=ID --secretid=ID] <name=value>...

const http = require('node:http')

const args = process.argv.slice(2)
const flags = {}
const rest = []

for (const arg of args) {
  const match = arg.match(/^--([a-z]+)=(.*)$/)
  if (match) {
    flags[match[1]] = match[2]
  } else {
    rest.push(arg)
  }
}

const port = parseInt(rest[0] || '8200', 10)
const token = rest[1] || 'vault-root'

// Secrets arrive as dotted names, exactly as an app asks for them:
//   api.token=s3cr3t  ->  path "api", field "token"
const secrets = {}
for (const pair of rest.slice(2)) {
  const eq = pair.indexOf('=')
  if (0 < eq) {
    secrets[pair.slice(0, eq)] = pair.slice(eq + 1)
  }
}

const NOTJSON = {
  leadingzero: '{"data":{"data":{"token":01}}}',
  nan: '{"data":{"data":{"token":NaN}}}',
  escapeplus: '{"data":{"data":{"token":"\\u+041"}}}',
  escapeminus: '{"data":{"data":{"token":"\\u-041"}}}',
  escapewide: '{"data":{"data":{"token":"\\u004\uff11"}}}',
  escapeunderscore: '{"data":{"data":{"token":"\\u00_1"}}}',
  escapeother: '{"data":{"data":{"token":"\\q"}}}',
  textafter: '{"data":{"data":{"token":"no"}}} x',
  nocomma: '{"data":{"data":{"at":1 "token":"no"}}}',
  otherbracket: '{"data":{"data":{"token":"no"]}}',
  comment: '{"data":{"data":{/**/"token":"no"}}}',
  linefeed: '{"data":{"data":{"token":"n\no"}}}',
  formfeed: '\f{"data":{"data":{"token":"no"}}}',
  nulafter: '{"data":{"data":{"token":"no"}}}\0',
  cutoff: '{"data":{"data":{"token":"no',
}

const OTHERSHAPE = {
  onlylist: '[1]',
  onlytext: '"no"',
  datalist: '{"data":[1]}',
  datatext: '{"data":"no"}',
}

const NOTSIZE = {
  sizenegative: '-6',
  sizewraps: '7FFFFFFFFFFFFFFA',
  sizelargest: 'ffffffffffffffff',
}

const SECRET = '{"data":{"data":{"token":"no"}}}'

const GOOD = JSON.stringify({ data: { data: { token: secrets['api.token'] } } })
const SIZE = Buffer.byteLength(GOOD)
const HEAD = 'connection: close\r\n'
const WHOLE = `\r\n${HEAD}content-length: ${SIZE}\r\n\r\n${GOOD}`

function sized(...lengths) {
  const named = lengths.map((length) => `content-length: ${length}\r\n`).join('')
  return 'HTTP/1.1 200 OK\r\n' + HEAD + named + '\r\n' + GOOD
}

const BROKEN = {
  status599: 'HTTP/1.1 599 Odd\r\n' + HEAD + "\r\nCould not connect to '" + GOOD,
  chunkopen: 'HTTP/1.1 200 OK\r\n' + HEAD + 'transfer-encoding: chunked\r\n\r\n' +
    SIZE.toString(16) + '\r\n' + GOOD + '0\r\n\r\n',
  statusnone: GOOD,
  statusletters: 'HTTP/1.1 200abc OK' + WHOLE,
  statusplus: 'HTTP/1.1 +404 OK' + WHOLE,
  statusbrackets: 'HTTP/1.1 (404) OK' + WHOLE,
  statushex: 'HTTP/1.1 0x194 OK' + WHOLE,
  statusoctal: 'HTTP/1.1 0o624 OK' + WHOLE,
  statuswraps32: 'HTTP/1.1 4294967700 OK' + WHOLE,
  statuswraps64: 'HTTP/1.1 18446744073709551816 OK' + WHOLE,
  headeropen: 'HTTP/1.1 200 OK\r\n' + HEAD + GOOD + '\r\n\r\n',
  lengthcut: sized(SIZE + 1),
  lengthmiss: 'HTTP/1.1 404 Not Found\r\n' + HEAD + 'content-length: 3\r\n\r\n{}',
  lengthhex: sized('0x' + SIZE.toString(16)),
  lengthplus: sized('+' + SIZE),
  lengthminus: sized(-2),
  lengthwraps: sized(2n ** 64n + BigInt(SIZE)),
  lengthexponent: sized('1e400'),
  lengthlong: sized('9'.repeat(5000)),
  lengthfirst: sized(SIZE, SIZE + 1),
  lengthlast: sized(SIZE + 1, SIZE),
  lengthsame: sized(SIZE, SIZE),
  lengthchunks: 'HTTP/1.1 200 OK\r\n' + HEAD + 'transfer-encoding: chunked\r\n' +
    `content-length: ${SIZE}\r\n\r\n` + SIZE.toString(16) + '\r\n' + GOOD + '\r\n0\r\n\r\n',
}

// The same name split sekreto's `vaultref` performs, so that the mock and
// the library agree without sharing code.
function vaultref(name) {
  const parts = name.split('.')
  if (1 === parts.length) {
    return { path: parts[0], field: 'value' }
  }
  return { path: parts.slice(0, -1).join('/'), field: parts[parts.length - 1] }
}

// Every field stored under one path, for the KV shapes.
function pathdata(path) {
  const data = {}
  let found = false

  for (const name of Object.keys(secrets)) {
    const ref = vaultref(name)
    if (ref.path === path) {
      data[ref.field] = secrets[name]
      found = true
    }
  }

  return found ? data : undefined
}

function send(res, code, body) {
  const text = JSON.stringify(body)
  res.writeHead(code, { 'content-type': 'application/json' })
  res.end(text)
}

// Written to the socket, as node's own server sends no odd size line.
function sendchunks(res, chunks) {
  res.socket.write(
    'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n' +
      'transfer-encoding: chunked\r\nconnection: close\r\n\r\n',
  )
  for (const [size, bytes] of chunks) {
    res.socket.write(size + '\r\n')
    res.socket.write(bytes)
    res.socket.write('\r\n')
  }
  res.socket.end('0\r\n\r\n')
}

function readbody(req) {
  return new Promise((resolve) => {
    let text = ''
    req.on('data', (chunk) => (text += chunk))
    req.on('end', () => resolve(text))
  })
}

const server = http.createServer(async (req, res) => {
  // Vault Enterprise scopes everything by namespace; when this mock is
  // told to demand one, a request without it is a hard failure - which
  // is exactly how a port that forgets the header gets caught.
  if (flags.namespace && flags.namespace !== req.headers['x-vault-namespace']) {
    return send(res, 400, { errors: ['missing or wrong X-Vault-Namespace'] })
  }

  const login = req.url.match(/^\/v1\/auth\/(kubernetes|approle)\/login$/)
  if (login && 'POST' === req.method) {
    let body = {}
    try {
      body = JSON.parse(await readbody(req))
    } catch (err) {
      return send(res, 400, { errors: ['bad json'] })
    }

    if ('kubernetes' === login[1]) {
      if (flags.jwt && flags.jwt === body.jwt && (!flags.role || flags.role === body.role)) {
        return send(res, 200, { auth: { client_token: token } })
      }
    } else {
      if ('linebreak' === body.role_id) {
        return send(res, 200, { auth: { client_token: token + '\r\nX-Injected: yes' } })
      }
      if (flags.roleid === body.role_id && flags.secretid === body.secret_id) {
        return send(res, 200, { auth: { client_token: token } })
      }
    }

    return send(res, 403, { errors: ['login denied'] })
  }

  if (token !== req.headers['x-vault-token']) {
    return send(res, 403, { errors: ['permission denied'] })
  }

  const mount = (req.url.match(/^\/v1\/([^/]+)\//) || [])[1]
  for (const bodies of [NOTJSON, OTHERSHAPE]) {
    if (Object.hasOwn(bodies, mount)) {
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(bodies[mount])
    }
  }

  if (Object.hasOwn(NOTSIZE, mount)) {
    return sendchunks(res, [[NOTSIZE[mount], SECRET]])
  }

  if (Object.hasOwn(BROKEN, mount)) {
    return res.socket.end(BROKEN[mount])
  }

  if ('chunked' === mount) {
    const body = { data: { data: pathdata('api'), metadata: { by: '\u00e9' } } }
    const raw = Buffer.from(JSON.stringify(body))
    const cut = raw.indexOf(0xc3) + 1
    return sendchunks(res, [
      ['0' + cut.toString(16) + ';half=1', raw.subarray(0, cut)],
      [(raw.length - cut).toString(16), raw.subarray(cut)],
    ])
  }

  if ('exponents' === mount) {
    const held = JSON.stringify(pathdata('api')).slice(1, -1)
    res.writeHead(200, { 'content-type': 'application/json' })
    return res.end(`{"data":{"data":{${held},"low":1e-9999999999,"none":0e99999999999999999999}}}`)
  }

  if ('twice' === mount) {
    const last = JSON.stringify(pathdata('api')).slice(1)
    res.writeHead(200, { 'content-type': 'application/json' })
    return res.end(`{"data":{"data":{"token":"no",${last}}}`)
  }

  const kv2 = req.url.match(/^\/v1\/([^/]+)\/data\/([^?]+)/)
  if (kv2) {
    const data = pathdata(kv2[2])
    if (undefined === data) {
      return send(res, 404, { errors: [] })
    }
    return send(res, 200, { data: { data, metadata: { version: 1 } } })
  }

  const kv1 = req.url.match(/^\/v1\/([^/]+)\/([^?]+)/)
  if (kv1) {
    const data = pathdata(kv1[2])
    if (undefined === data) {
      return send(res, 404, { errors: [] })
    }
    return send(res, 200, { data })
  }

  return send(res, 404, { errors: [] })
})

server.listen(port, '127.0.0.1', () =>
  console.log('mockhashicorp: listening on http://127.0.0.1:' + port),
)
