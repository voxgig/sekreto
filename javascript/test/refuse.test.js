// RUN: npm test
//
// The `refuse` option, past what the shared spec can show: an allowed
// request still goes out, and every request is asked, the login too.
//
// A port of typescript/test/refuse.test.ts.

const { after, before, describe, test } = require('node:test')
const assert = require('node:assert')
const { createServer } = require('node:http')

const { Sekreto, SekretoError } = require('../src')
const { allplugins, hashicorpprovider } = require('../plugins')

function vault() {
  const seen = []
  const server = createServer((req, res) => {
    seen.push(req.method + ' ' + req.url)
    res.setHeader('content-type', 'application/json')
    if ('POST' === req.method && '/v1/auth/approle/login' === req.url) {
      res.end(JSON.stringify({ auth: { client_token: 'tok', lease_duration: 0 } }))
    } else if ('GET' === req.method && '/v1/secret/data/api' === req.url) {
      res.end(JSON.stringify({ data: { data: { token: 'S3' } } }))
    } else {
      res.statusCode = 404
      res.end('{}')
    }
  })
  return { server, seen }
}

describe('refuse', () => {
  const { server, seen } = vault()
  let addr = ''

  before(async () => {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    addr = 'http://127.0.0.1:' + server.address().port
  })

  after(() => server.close())

  const approle = () => ({
    kind: 'hashicorp', addr, auth: { method: 'approle', roleid: 'r', secretid: 's' },
  })

  test('is asked before every request, the login too, and nothing lets it go', async () => {
    const asked = []
    seen.length = 0

    const secrets = new Sekreto({
      plugins: allplugins,
      providers: [approle()],
      refuse: (method, url) => {
        asked.push(method + ' ' + url)
      },
    })

    assert.equal(await secrets.get('api.token'), 'S3')
    assert.deepEqual(asked, [
      'POST ' + addr + '/v1/auth/approle/login',
      'GET ' + addr + '/v1/secret/data/api',
    ])
    assert.deepEqual(seen, ['POST /v1/auth/approle/login', 'GET /v1/secret/data/api'])
  })

  test('a refusal sends nothing and raises the very error the callback returned', async () => {
    const blocked = Object.assign(new Error('blocked'), { code: 'fetch_getonly_block' })
    seen.length = 0

    const secrets = new Sekreto({
      plugins: allplugins,
      providers: [approle(), { kind: 'memory', values: { API_TOKEN: 'weaker' } }],
      refuse: (method) => ('GET' === method ? undefined : blocked),
    })

    await assert.rejects(secrets.get('api.token'), (err) => err === blocked)
    await assert.rejects(secrets.try('api.token'), (err) => err === blocked)
    await assert.rejects(secrets.tryfrom('hashicorp', 'api.token'), (err) => err === blocked)
    assert.deepEqual(seen, [])
  })

  test('a callback that throws is not turned into a cannot-reach', async () => {
    const secrets = new Sekreto({
      plugins: allplugins,
      providers: [{ kind: 'hashicorp', addr, token: 't' }],
      refuse: () => {
        throw new TypeError('thrown')
      },
    })

    await assert.rejects(secrets.get('api.token'), { name: 'TypeError', message: 'thrown' })
  })

  test('a provider built by hand takes refuse in its own options', async () => {
    seen.length = 0
    const refused = new SekretoError('by hand')

    const secrets = new Sekreto({
      providers: [hashicorpprovider(addr, 't', { refuse: () => refused })],
    })

    await assert.rejects(secrets.get('api.token'), (err) => err === refused)
    assert.deepEqual(seen, [])
  })
})
