/* Copyright (c) 2025 Voxgig Ltd, MIT License */

import { ProviderSpec, Provider, Refuse, SekretoError, envkey, providerplugin } from '../src/provider/support'
import { checkaddr } from '../src/provider/addr'
import { fetchjson } from './httpjson'

export function dopplerprovider(options?: {
  token?: string
  project?: string
  config?: string
  addr?: string
  refuse?: Refuse
}): Provider {
  const opts = options || {}

  let values: Record<string, string> | undefined

  const load = async (): Promise<Record<string, string>> => {
    if (undefined !== values) {
      return values
    }

    const addr = (opts.addr || 'https://api.doppler.com').replace(/\/$/, '')
    checkaddr(addr)

    let url = addr + '/v3/configs/config/secrets/download?format=json'
    if (opts.project) {
      url += '&project=' + encodeURIComponent(opts.project)
    }
    if (opts.config) {
      url += '&config=' + encodeURIComponent(opts.config)
    }

    const res = await fetchjson(
      'GET', url, { authorization: 'Bearer ' + (opts.token || '') }, undefined, opts.refuse)

    if (200 !== res.status || !res.body || 'object' !== typeof res.body) {
      throw new SekretoError('sekreto: doppler error: ' + res.status)
    }

    values = {}
    for (const [key, value] of Object.entries(res.body)) {
      if (null !== value && undefined !== value) {
        values[key] = String(value)
      }
    }

    return values
  }

  return {
    lookup: async (name: string) => (await load())[envkey(name)],
    describe: () =>
      'doppler' + (opts.project ? ':' + opts.project + '/' + (opts.config || '') : ''),
  }
}


/** The plugin. Needs HTTPS. */
export const doppler = providerplugin('doppler', (spec: ProviderSpec) =>
  dopplerprovider(spec))
