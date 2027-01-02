import { after, before, describe, test } from 'node:test'
import assert from 'node:assert'
import { createServer } from 'node:http'
import { AddressInfo } from 'node:net'

import { ProviderSpec, Sekreto } from '../src'
import { allplugins } from '../plugins'

// Texts that JSON.parse refuses. The other ports put them to their readers.
const REFUSED = [
  '{"a":1} x', '{"a":1}{"a":2}', '{"a":1}}', '{"a":1},', '1 2', '[1]]', 'truex', 'nullx',
  '{"a":1 "b":2}', '[1 2]', '{"a":1]', '[1}', '{"a":1,}', '[1,]', '{,"a":1}', '[,1]',
  '{"a":1,,"b":2}', '[1,,2]', '{"a"}', '{"a" 1}', '{"a"=1}', '{"a":}', '{"a"::1}', '{a:1}',
  "{'a':1}", "'a'", 'tru', 'True', 'undefined', '"\\q"', '"\\\'"', '"\\x41"', '"\\U0041"', '"\\0"',
  '"\\\n"', '/* c */{"a":1}', '{"a":1/* c */}', '{"a":1}//c', '{"a":1//c\n}', '#c\n{"a":1}',
  '"x\u0001y"', '"x\ty"', '"x\ny"', '"x\ry"', '"x\u001fy"', '"x\u0000y"', '{"x\ty":1}', '[\f1]',
  '[\v1]', '[\u00001]', '[\u001c1]', '[\u00851]', '[\u00a01]', '[\u16801]', '[\u20001]',
  '[\u20281]', '[\u202f1]', '[\u205f1]', '[\u30001]', '\f1', '1\f', '1\u0000', '{"a":"b',
  '{"a":"b"', '{"a":', '{"a"', '{"a', '{', '[1', '[', '"a', '"a\\', '"a\\u00', '', ' ',
]

// Texts that it reads, each with what it holds under `a`.
const READ: [string, string][] = [
  [' \t\r\n{ "b" : [ ] , "c" : [ 1 , 2 ] , "a" : "x" } \t\r\n', 'x'],
  ['{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}', 'x'],
  ['{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC"}', '"\\/\b\f\n\r\tA\u00e9\u20ac'],
  ['{"a":"\\\\q"}', '\\q'], ['{"a":"// \\"/* \\\\"}', '// "/* \\'],
  ['{"a":"\u007f\u0085\u2028"}', '\u007f\u0085\u2028'], ['{"a":"x","a":"y"}', 'y'],
  ['{"a":"x","b":1,"a":{"a":"z"},"a":"y"}', 'y'], ['{"":"x","a":"y"}', 'y'],
]

describe('json', () => {
  let addr = ''
  let answer: (url: string) => string = () => ''

  const server = createServer((req, res) => res.end(answer(req.url || '')))

  before(async () => {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    addr = 'http://127.0.0.1:' + (server.address() as AddressInfo).port
  })

  after(() => server.close())

  // What a chain of one store makes of the answer.
  function ask(spec: ProviderSpec, name: string, body: string) {
    answer = () => body
    return new Sekreto({ plugins: allplugins, providers: [spec], cache: false }).try(name)
  }

  const vault = (): ProviderSpec => ({ kind: 'hashicorp', addr, token: 't', kv: 1 })
  const aws = (): ProviderSpec => ({
    kind: 'awssecrets', addr, region: 'r', keyid: 'k', secret: 's',
  })

  test('an answer that is not JSON is malformed', async () => {
    for (const text of REFUSED) {
      await assert.rejects(ask(vault(), 'api.a', text), /malformed response/, JSON.stringify(text))
    }
  })

  test('a SecretString that is not JSON is a plain text, with no fields', async () => {
    for (const text of REFUSED) {
      const body = JSON.stringify({ SecretString: text })
      assert.equal(await ask(aws(), 'api', body), text)
      assert.equal(await ask(aws(), 'api.a', body), undefined, JSON.stringify(text))
    }
  })

  test('a text that is JSON is read', async () => {
    for (const [text, want] of READ) {
      assert.equal(await ask(vault(), 'api.a', '{"data":' + text + '}'), want)
      assert.equal(await ask(aws(), 'api.a', JSON.stringify({ SecretString: text })), want)
    }
  })

  // JSON with no map, or no list, where the store is known to give one.
  const SHAPES = ['"x"', '1', '[1]', 'true', 'null', '{}']

  test('an answer of another shape holds no secret', async () => {
    const reads: [ProviderSpec, string[]][] = [
      [{ kind: 'hashicorp', token: 't', kv: 1 }, ['$', '{"data":$}']],
      [{ kind: 'hashicorp', token: 't' }, ['$', '{"data":$}', '{"data":{"data":$}}']],
      [{ kind: 'boru', token: 't' }, ['$', '{"data":$}', '{"data":{"data":$}}']],
      [aws(), ['$']],
      [{ ...aws(), kind: 'awsparams' }, ['$', '{"Parameter":$}']],
      [{ kind: 'gcpsecrets', token: 't', project: 'p' }, ['$', '{"payload":$}']],
      [{ kind: 'azuresecrets', token: 't' }, ['$']],
      [{ kind: 'infisical', token: 't', project: 'p', environment: 'e' }, ['$', '{"secret":$}']],
    ]

    for (const [spec, bodies] of reads) {
      for (const body of bodies.flatMap((text) => SHAPES.map((held) => text.replace('$', held)))) {
        const got = await ask({ ...spec, addr, vault: addr }, 'api.token', body)
        assert.equal(got, undefined, spec.kind + ': ' + body)
      }
    }
  })

  test('a login answered in another shape has failed', async () => {
    const logins: [ProviderSpec, string[]][] = [
      [{ kind: 'hashicorp', auth: { method: 'approle' } }, ['$', '{"auth":$}']],
      [{ kind: 'gcpsecrets', project: 'p' }, ['$']],
      [{ kind: 'azuresecrets', tenant: 't', clientid: 'c', clientsecret: 's' }, ['$']],
      [{ kind: 'azuresecrets' }, ['$']],
      [{ kind: 'infisical', clientid: 'c', clientsecret: 's', project: 'p', environment: 'e' }, ['$']],
    ]
    const here = () => ({ addr, vault: addr, loginaddr: addr, metadataaddr: addr, imdsaddr: addr })

    for (const [spec, bodies] of logins) {
      for (const body of bodies.flatMap((text) => SHAPES.map((held) => text.replace('$', held)))) {
        await assert.rejects(ask({ ...spec, ...here() }, 'api.token', body),
          /^SekretoError: sekreto: .*(login failed|did not answer)/, spec.kind + ': ' + body)
      }
    }
  })

  test('a 1Password item of another shape holds no secret', async () => {
    const spec: ProviderSpec = { kind: 'onepassword', addr, token: 't', vault: 'v' }
    const secrets = new Sekreto({ plugins: allplugins, providers: [spec], cache: false })

    for (const held of SHAPES) {
      for (const [items, item] of [
        ['[$]', '{}'], ['[{"id":"i"}]', '$'],
        ['[{"id":"i"}]', '{"fields":$}'], ['[{"id":"i"}]', '{"fields":[$]}'],
      ]) {
        answer = (url) => url.endsWith('/vaults') ? '[{"id":"v"}]' :
          (url.includes('/items?') ? items : item).replace('$', held)
        assert.equal(await secrets.try('api.token'), undefined, items + ' ' + item + ' ' + held)
      }
    }
  })
})
