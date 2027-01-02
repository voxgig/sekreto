
import { describe, test } from 'node:test'
import assert from 'node:assert'

import { checkaddr } from '../src'
import { splitaddr } from '../src/provider/addr'

describe('checkaddr', () => {
  test('https is always allowed, whatever the host', () => {
    assert.doesNotThrow(() => checkaddr('https://vault.example.com:8200'))
  })

  // The bug this file was added for: splitting the authority on ':' yields
  // '[' for a bracketed IPv6 address, so these could never match and the
  // '::1' / '[::1]' entries in the allowlist were unreachable.
  test('http to IPv6 loopback is allowed', () => {
    assert.doesNotThrow(() => checkaddr('http://[::1]:8200'))
    assert.doesNotThrow(() => checkaddr('http://[::1]/'))
    assert.doesNotThrow(() => checkaddr('http://[::1]'))
  })

  test('http to IPv4 loopback and localhost is allowed', () => {
    assert.doesNotThrow(() => checkaddr('http://127.0.0.1:8200'))
    assert.doesNotThrow(() => checkaddr('http://localhost:8200'))
    assert.doesNotThrow(() => checkaddr('http://localhost'))
    assert.doesNotThrow(() => checkaddr('http://localhost/v1/secret'))
    assert.doesNotThrow(() => checkaddr('http://localhost?a=1'))

    assert.doesNotThrow(() => checkaddr('http://LOCALHOST:8200'))
  })

  test('http to anything else is refused', () => {
    assert.throws(() => checkaddr('http://vault.example.com:8200'), /plaintext/)
    assert.throws(() => checkaddr('http://10.0.0.5:8200'), /plaintext/)
  })

  test('an address with userinfo is refused, however it is dressed up', () => {
    assert.throws(() => checkaddr('http://localhost:8200@evil.example.com/'), /credentials/)
    assert.throws(() => checkaddr('http://127.0.0.1@evil.example.com/'), /credentials/)
    assert.throws(() => checkaddr('http://a@127.0.0.1@evil.example.com/'), /credentials/)

    assert.throws(() => checkaddr('http://user:pass@localhost:8200/'), /credentials/)
    assert.throws(() => checkaddr('https://user:pass@vault.example.com/'), /credentials/)
  })

  test('an @ in the path is not userinfo', () => {
    assert.doesNotThrow(() => checkaddr('http://localhost:8200/v1/a@b'))
  })

  test('a non-http scheme is refused', () => {
    assert.throws(() => checkaddr('ftp://127.0.0.1/'), /not an http/)
    assert.throws(() => checkaddr('127.0.0.1:8200'), /not an http/)
  })

  test('an unparseable address is refused rather than crashing', () => {
    assert.throws(() => checkaddr('http://[::1'), /not a valid http/)
  })

  test('a port is a number from 1 to 65535, or not named', () => {
    const taken: [string, string, number][] = [
      ['http://LOCALHOST', 'localhost', 80],
      ['https://Vault.example.com/v1:8200', 'vault.example.com', 443],
      ['http://127.0.0.1:?at=:8200', '127.0.0.1', 80],
      ['http://127.0.0.1:1', '127.0.0.1', 1],
      ['https://vault.example.com:' + '0'.repeat(1000) + '65535#', 'vault.example.com', 65535],
      ['http://[::1]', '[::1]', 80],
      ['http://[::1]:08200/v1', '[::1]', 8200],
    ]
    for (const [addr, host, port] of taken) {
      assert.deepStrictEqual(splitaddr(addr), { host, port })
    }

    for (const port of ['0', '000', '65536', '80abc', '0x50', '+80', '1'.repeat(1000)]) {
      assert.throws(() => checkaddr('https://vault.example.com:' + port), /not a valid http/)
      assert.throws(() => checkaddr('http://[::1]:' + port), /not a valid http/)
    }
  })

  test('IPv4-mapped IPv6 loopback is not (yet) in the allowlist', () => {
    assert.throws(() => checkaddr('http://[::ffff:127.0.0.1]:8200'), /plaintext/)
  })

  test('a numeric form of loopback is refused rather than normalised', () => {
    assert.throws(() => checkaddr('http://0177.0.0.1:8200'), /plaintext/)
    assert.throws(() => checkaddr('http://2130706433:8200'), /plaintext/)
  })

  // The invariant that makes a hand parse safe: it ends the authority at
  // '/', '?' or '#' only. A client that also breaks on '\' - WHATWG does,
  // so `fetch` dials `localhost` here - can only ever see a shorter host
  // than this reads, so this can refuse where the client would have been
  // safe, and never the reverse.
  test('a backslash does not end the authority, so this refuses first', () => {
    assert.throws(() => checkaddr('http://localhost\\.evil.example.com/'), /plaintext/)
  })
})
