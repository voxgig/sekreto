// RUN: npm test
//
// An expiry in a login's answer, past what the shared spec can show: each
// store that logs in reads it as Number() does.
//
// A port of typescript/test/expiry.test.ts.

const { after, before, describe, test } = require('node:test')
const assert = require('node:assert')
const { createServer } = require('node:http')

const { Sekreto } = require('../src')
const { allplugins } = require('../plugins')

const NEVER = Infinity

// What a store may give for an expiry, and the seconds until the token is
// renewed. The other ports read one by a table of the same rows.
const EXPIRIES = [
  ['plain', '3600', 3540],
  ['spaces', ' 3600 ', 3540],
  ['tabnl', '\t3600\n', 3540],
  ['lead-nbsp', '\u00a03600', 3540],
  ['trail-ideosp', '3600\u3000', 3540],
  ['lead-feff', '\ufeff3600', 3540],
  ['lead-ls', '\u20283600', 3540],
  ['lead-nel', '\u00853600', NEVER],
  ['trail-nel', '3600\u0085', NEVER],
  ['lead-zwsp', '\u200b3600', NEVER],
  ['hex', '0x10', 1],
  ['hex-upper', '0X1F4', 440],
  ['hex-spaces', ' 0x1F4 ', 440],
  ['octal', '0o1750', 940],
  ['binary', '0b1111101000', 940],
  ['hex-neg', '-0x10', NEVER],
  ['hex-plus', '+0x10', NEVER],
  ['hex-empty', '0x', NEVER],
  ['hex-float', '0x1p10', NEVER],
  ['octal-bad', '0o8', NEVER],
  ['binary-bad', '0b2', NEVER],
  ['exp', '1e3', 940],
  ['exp-upper', '1E3', 940],
  ['exp-plus', '1e+3', 940],
  ['exp-neg', '1e-3', 1],
  ['exp-empty', '1e', NEVER],
  ['exp-only', 'e3', NEVER],
  ['point-lead', '.5e4', 4940],
  ['point-trail', '5000.', 4940],
  ['point-trail-exp', '5.e3', 4940],
  ['point-only', '.', NEVER],
  ['half', '0.5', 1],
  ['plus', '+3600', 3540],
  ['minus', '-3600', NEVER],
  ['plus-only', '+', NEVER],
  ['plus-space', '+ 3600', NEVER],
  ['two-signs', '--3600', NEVER],
  ['infinity', 'Infinity', NEVER],
  ['plus-infinity', '+Infinity', NEVER],
  ['minus-infinity', '-Infinity', NEVER],
  ['infinity-lower', 'infinity', NEVER],
  ['inf', 'inf', NEVER],
  ['nan-lower', 'nan', NEVER],
  ['nan', 'NaN', NEVER],
  ['underscore', '1_000', NEVER],
  ['suffix-d', '1000d', NEVER],
  ['suffix-f', '1000f', NEVER],
  ['suffix-n', '1000n', NEVER],
  ['suffix-l', '1000L', NEVER],
  ['arabic-digits', '\u0661\u0660\u0660\u0660', NEVER],
  ['fullwidth-digits', '\uff11\uff10\uff10\uff10', NEVER],
  ['empty', '', NEVER],
  ['blank', '   ', NEVER],
  ['comma-group', '1,000', NEVER],
  ['comma-point', '1000,5', NEVER],
  ['trailing-text', '3600abc', NEVER],
  ['inner-space', '36 00', NEVER],
  ['huge-exp', '1e400', NEVER],
  ['big', '1e30', 1e30],
  ['big-digits', '1000000000000000000000000000000', 1e30],
  ['lead-zeros', '00500', 440],
  ['zero', '0', NEVER],
  ['neg-zero', '-0', NEVER],
  ['true-text', 'true', NEVER],
  ['null-text', 'null', NEVER],
  ['num-3600', 3600, 3540],
  ['num-1.5', 1.5, 1],
  ['num-1e30', 1e30, 1e30],
  ['num-0', 0, NEVER],
  ['num-neg', -5, NEVER],
  ['num-inf', Infinity, NEVER],
]

const START = 1_000_000_000_000

describe('expiry', () => {
  let addr = ''
  let given = ''
  let logins = 0
  let now = START

  // Each store's login answer at once. A read carries the token, a login
  // does not, and every read is a miss.
  const server = createServer((req, res) => {
    const isread = req.headers.authorization || req.headers['x-vault-token']
    logins += isread ? 0 : 1
    res.statusCode = isread ? 404 : 200
    res.setHeader('content-type', 'application/json')
    res.end(
      isread
        ? '{}'
        : `{"auth":{"client_token":"t","lease_duration":${given}},` +
            `"access_token":"t","expires_in":${given},"accessToken":"t","expiresIn":${given}}`,
    )
  })

  const clock = Date.now

  before(async () => {
    delete process.env.GOOGLE_OAUTH_ACCESS_TOKEN
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    addr = 'http://127.0.0.1:' + server.address().port
    Date.now = () => now
  })

  after(() => {
    Date.now = clock
    server.close()
  })

  const client = { clientid: 'c', clientsecret: 's' }
  const stores = {
    hashicorp: () => ({
      kind: 'hashicorp', addr, auth: { method: 'approle', roleid: 'r', secretid: 's' },
    }),
    azuresecrets: () => ({
      kind: 'azuresecrets', vault: addr, loginaddr: addr, tenant: 't', ...client,
    }),
    'azuresecrets by IMDS': () => ({ kind: 'azuresecrets', vault: addr, imdsaddr: addr }),
    gcpsecrets: () => ({ kind: 'gcpsecrets', addr, metadataaddr: addr, project: 'p' }),
    infisical: () => ({ kind: 'infisical', addr, project: 'p', environment: 'e', ...client }),
  }

  for (const [store, spec] of Object.entries(stores)) {
    test(store + ' renews a token when Number() says', async () => {
      for (const [label, value, lead] of EXPIRIES) {
        // JSON has no infinity of its own, and reads this as one.
        given = Infinity === value ? '1e400' : JSON.stringify(value)
        logins = 0

        const secrets = new Sekreto({ plugins: allplugins, providers: [spec()], cache: false })
        const due = START + lead * 1000
        const last = NEVER === due ? Number.MAX_VALUE : due - Math.max(1, due * 1e-15)
        const counts = []

        for (const at of NEVER === due ? [START, last] : [START, last, due]) {
          now = at
          assert.equal(await secrets.try('api.token'), undefined)
          counts.push(logins)
        }

        assert.deepEqual(counts, NEVER === due ? [1, 1] : [1, 1, 2], label)
      }
    })
  }
})
