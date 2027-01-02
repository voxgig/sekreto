import { describe, test } from 'node:test'
import assert from 'node:assert'

import { SekretoError } from '../src'
import { fetchjson } from '../plugins/httpjson'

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
