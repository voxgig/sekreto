
import { safeaddr, splitaddr } from '../src/provider/addr'
import { SekretoError } from '../src/provider/support'

function crypto(): typeof import('node:crypto') {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('node:crypto')
  } catch (err: any) {
    throw new Error(
      'sekreto: AWS request signing needs node:crypto, which this runtime ' +
        'does not provide: ' +
        err.message,
      { cause: err },
    )
  }
}

export type Sigv4Input = {
  method: string
  /** Full request URL; the host, path and query are signed. */
  url: string
  /** Extra headers to sign, e.g. content-type and x-amz-target. */
  headers?: Record<string, string>
  body?: string
  service: string
  region: string
  keyid: string
  secret: string
  /** STS session token; signed as x-amz-security-token when present. */
  session?: string
  datetime: string
}

/** The headers to attach to the request: authorization, x-amz-date, and
 * x-amz-security-token when a session token was given. */
export type Sigv4Output = Record<string, string>

function sha256hex(text: string): string {
  return crypto().createHash('sha256').update(text, 'utf8').digest('hex')
}

function hmac(key: Buffer | string, text: string): Buffer {
  return crypto().createHmac('sha256', key).update(text, 'utf8').digest()
}

/** RFC 3986 escaping, which is stricter than encodeURIComponent: AWS
 * wants `!`, `'`, `(`, `)` and `*` escaped too. */
function uriescape(text: string): string {
  return encodeURIComponent(text).replace(
    /[!'()*]/g,
    (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase(),
  )
}

function uridecode(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch {
    throw new SekretoError('sekreto: sigv4: malformed escape in the query')
  }
}

/** The canonical query string: each pair RFC 3986-escaped, sorted by
 * escaped key then escaped value. */
function canonicalquery(query: string): string {
  if ('' === query) {
    return ''
  }

  const pairs = query.split('&').map((pair) => {
    const eq = pair.indexOf('=')
    const key = -1 === eq ? pair : pair.slice(0, eq)
    const value = -1 === eq ? '' : pair.slice(eq + 1)
    return [uriescape(uridecode(key)), uriescape(uridecode(value))]
  })

  pairs.sort((left, right) => {
    if (left[0] !== right[0]) {
      return left[0] < right[0] ? -1 : 1
    }
    return left[1] < right[1] ? -1 : left[1] > right[1] ? 1 : 0
  })

  return pairs.map((pair) => pair[0] + '=' + pair[1]).join('&')
}

/** The address with its host as it is signed: in lower case, the port a
 * plain number, and the scheme's own left out. */
export function plainaddr(addr: string): string {
  const { host, port } = splitaddr(addr)
  const own = addr.startsWith('https://') ? 443 : 80

  return addr.replace(
    /^(https?:\/\/)[^/?#]*/,
    (_all, scheme) => scheme + host + (own === port ? '' : ':' + port),
  )
}

/** Sign one request. Returns the headers to attach. */
export function sigv4(input: Sigv4Input): Sigv4Output {
  let url: URL
  try {
    url = new URL(input.url)
  } catch {
    throw new SekretoError(
      'sekreto: not a valid http(s) address: ' + safeaddr(input.url.split('?')[0]),
    )
  }

  const date = input.datetime.slice(0, 8)
  const body = input.body || ''

  const headers: Record<string, string> = {}
  for (const [key, value] of Object.entries(input.headers || {})) {
    headers[key.toLowerCase()] = String(value).trim().replace(/\s+/g, ' ')
  }
  headers['host'] = url.host
  headers['x-amz-date'] = input.datetime
  if (input.session) {
    headers['x-amz-security-token'] = input.session
  }

  const names = Object.keys(headers).sort()
  const canonicalheaders = names.map((name) => name + ':' + headers[name] + '\n').join('')
  const signedheaders = names.join(';')

  const canonicalrequest = [
    input.method.toUpperCase(),
    url.pathname || '/',
    canonicalquery(url.search.replace(/^\?/, '')),
    canonicalheaders,
    signedheaders,
    sha256hex(body),
  ].join('\n')

  const scope = date + '/' + input.region + '/' + input.service + '/aws4_request'

  const stringtosign = [
    'AWS4-HMAC-SHA256',
    input.datetime,
    scope,
    sha256hex(canonicalrequest),
  ].join('\n')

  const kdate = hmac('AWS4' + input.secret, date)
  const kregion = hmac(kdate, input.region)
  const kservice = hmac(kregion, input.service)
  const ksigning = hmac(kservice, 'aws4_request')
  const signature = crypto()
    .createHmac('sha256', ksigning)
    .update(stringtosign, 'utf8')
    .digest('hex')

  const out: Sigv4Output = {
    authorization:
      'AWS4-HMAC-SHA256 Credential=' +
      input.keyid +
      '/' +
      scope +
      ', SignedHeaders=' +
      signedheaders +
      ', Signature=' +
      signature,
    'x-amz-date': input.datetime,
  }

  if (input.session) {
    out['x-amz-security-token'] = input.session
  }

  return out
}
