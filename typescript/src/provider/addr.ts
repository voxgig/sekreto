/* Copyright (c) 2025 Voxgig Ltd, MIT License */

import { SekretoError } from './support'

export function safeaddr(addr: string): string {
  const mark = addr.indexOf('://')
  if (-1 === mark) {
    return addr
  }

  const rest = addr.slice(mark + 3)
  const end = rest.search(/[/?#]/)
  const authority = -1 === end ? rest : rest.slice(0, end)

  const at = authority.lastIndexOf('@')
  if (-1 === at) {
    return addr
  }

  return addr.slice(0, mark + 3) + '[redacted]' + addr.slice(mark + 3 + at)
}

export function checkaddr(addr: string): void {
  const { host } = splitaddr(addr)

  if (addr.startsWith('https://')) {
    return
  }

  if ('localhost' === host || '127.0.0.1' === host || '::1' === host || '[::1]' === host) {
    return
  }

  throw new SekretoError(
    'sekreto: refusing to send a token in plaintext to ' + safeaddr(addr) + ' (use https)',
  )
}

/** The host in lower case, brackets and all, and the port: the scheme's own
 * where the address names none. */
export function splitaddr(addr: string): { host: string; port: number } {
  const scheme = addr.startsWith('https://')
    ? 'https://'
    : addr.startsWith('http://')
      ? 'http://'
      : ''

  if ('' === scheme) {
    throw new SekretoError('sekreto: not an http(s) address: ' + safeaddr(addr))
  }

  const rest = addr.slice(scheme.length)
  const end = rest.search(/[/?#]/)
  const authority = -1 === end ? rest : rest.slice(0, end)

  if (authority.includes('@')) {
    throw new SekretoError(
      'sekreto: refusing an address with embedded credentials: ' + safeaddr(addr),
    )
  }

  // A bracketed IPv6 literal keeps its brackets. Splitting the authority
  // on the first colon yields '[', so `http://[::1]:8200` could never
  // match — which made the '[::1]' entry above unreachable, and refused a
  // legitimate local vault.
  const mark = authority.startsWith('[')
    ? authority.indexOf(']') + 1
    : (authority + ':').indexOf(':')
  const port = authority.slice(mark)

  if (!/^(:(0*[1-9]\d{0,4})?)?$/.test(port) || 65535 < Number(port.slice(1))) {
    throw new SekretoError('sekreto: not a valid http(s) address: ' + safeaddr(addr))
  }

  return {
    host: authority.slice(0, mark).toLowerCase(),
    port: Number(port.slice(1)) || ('https://' === scheme ? 443 : 80),
  }
}
