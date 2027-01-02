// RUN: npm test
//
// A port of typescript/test/httpjson.test.ts.

const { describe, test } = require('node:test')
const assert = require('node:assert')

const { SekretoError } = require('../src')
const { fetchjson } = require('../plugins/httpjson')

describe('httpjson', () => {
  test('an address that fetch refuses is named without its query', async () => {
    await assert.rejects(
      fetchjson('GET', 'https://exa mple.com/v1?name=api.token', {}),
      (err) =>
        err instanceof SekretoError &&
        'sekreto: not a valid http(s) address: https://exa mple.com/v1' === err.message,
    )
  })
})
