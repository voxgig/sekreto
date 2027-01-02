/* Copyright (c) 2025 Voxgig Ltd, MIT License */

import { Refuse, SekretoError } from '../src/provider/support'
import { splitaddr } from '../src/provider/addr'

const HTTP_TIMEOUT_MS = 10000

const HTTP_MAXBODY = 8 * 1024 * 1024

const BLANKS = '\t\n\r '

/** A header's value as it is sent, without the blanks at its ends. Refused
 * where it is not printable ASCII: `fetch`'s own refusal quotes the value.
 * INTERNAL: exported only so that the port's own tool sends its token so. */
export function headervalue(name: string, value: string, url: string): string {
  const text = String(value)
  let from = 0
  let upto = text.length
  while (from < upto && BLANKS.includes(text[from])) {
    from++
  }
  while (from < upto && BLANKS.includes(text[upto - 1])) {
    upto--
  }

  const sent = text.slice(from, upto)
  if (/[^\t -~]/.test(sent)) {
    throw new SekretoError(
      'sekreto: cannot send the ' +
        name +
        ' header to ' +
        url.split('?')[0] +
        ': it holds a character that no header can carry',
    )
  }

  return sent
}

export async function fetchjson(
  method: string,
  url: string,
  headers: Record<string, string>,
  body?: string,
  refuse?: Refuse,
): Promise<{ status: number; body: any }> {
  // Outside the try below: a refusal is the caller's error, never a
  // "cannot reach".
  const refused = null == refuse ? undefined : refuse(method, url)
  if (null != refused) {
    throw refused
  }

  splitaddr(url.split('?')[0])

  try {
    new URL(url)
  } catch {
    throw new SekretoError('sekreto: not a valid http(s) address: ' + url.split('?')[0])
  }

  const sent = Object.entries(headers).map(([name, value]) => [name, headervalue(name, value, url)])

  let res: Response
  try {
    res = await fetch(url, {
      method,
      headers: Object.fromEntries(sent),
      body,
      // A vault API never legitimately redirects, and a followed redirect
      // carries X-Vault-Token to the redirect's host (and can downgrade
      // https to http), which checkaddr - it only validates the configured
      // address - cannot see. Refuse to follow one.
      redirect: 'error',
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    })
  } catch (err: any) {
    throw new SekretoError('sekreto: cannot reach ' + url.split('?')[0] + ': ' + err.message)
  }

  let text = ''
  try {
    const decoder = new TextDecoder()
    let size = 0

    for await (const chunk of res.body ?? []) {
      size += chunk.length
      if (HTTP_MAXBODY < size) {
        throw new SekretoError('sekreto: oversized response from ' + url.split('?')[0])
      }
      text += decoder.decode(chunk, { stream: true })
    }
    text += decoder.decode()
  } catch (err: any) {
    if (err instanceof SekretoError) {
      throw err
    }
    throw new SekretoError('sekreto: cannot reach ' + url.split('?')[0] + ': ' + err.message)
  }

  let parsed: any = undefined
  try {
    parsed = JSON.parse(text)
  } catch (err: any) {
    if (200 === res.status) {
      throw new SekretoError('sekreto: malformed response from ' + url.split('?')[0])
    }
  }

  return { status: res.status, body: parsed }
}
