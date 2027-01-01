# frozen_string_literal: true

# A tiny app that needs a secret.
#
# It asks sekreto for `api.token` and calls the token-protected API with
# it. Every port ships this same CLI, and test/integration.sh runs all of
# them against the same server from every secret source - which is
# what proves the library, rather than the spec alone.
#
# Usage: ruby sekreto_cli.rb <api-url> [--source <source>] [--store <name>]
#
# Sources: env dotenv file hashicorp boru boruwire awssecrets awsparams
#          gcpsecrets azuresecrets onepassword doppler infisical
#          secretspec minivault chain
#
# Each source's configuration arrives in the environment variables its
# own ecosystem already uses (VAULT_*, AWS_*, OP_CONNECT_*, ...), listed
# in chainfor below.

require 'json'
require 'net/http'
require 'uri'

# voxgig_plugin: installed, or a sibling checkout (see test/pluginhome.rb).
require_relative '../test/pluginhome'

pluginpath

require_relative '../lib/voxgig_sekreto'

# THE FULL SET, passed to Sekreto. The CLI is asked for any provider kind
# on the command line, so it is the one consumer that legitimately wants
# all eleven plugins; an app passes the one or two it configures.
require_relative '../lib/voxgig_sekreto/plugins'

LANG = 'ruby'

# A variable that goes back to the system, as a path, a program or a
# child's argument, is read from ENV: Ruby hands its bytes on as they are.
# Every other one is text, and is read as UTF-8 whatever the locale.
ENVIRON = VoxgigSekreto::Environ

# A number after JavaScript's white space, which is matched as the bytes of
# its UTF-8 form, so that a text in any encoding, or in none, can be read.
KVSHAPE = /\A(?:[\x20\t\n\x0B\f\r]|\xC2\xA0|\xE1\x9A\x80|\xE2\x80[\x80-\x8A\xA8\xA9\xAF]|
            \xE2\x81\x9F|\xE3\x80\x80|\xEF\xBB\xBF)*([+-]?[0-9]+)/nx

def chainfor(source)
  envspec = { 'kind' => 'env', 'prefix' => ENVIRON.fetch('SEKRETO_PREFIX', nil) }
  dotenvspec = { 'kind' => 'dotenv', 'file' => ENV['SEKRETO_DOTENV'] || '.env' }
  filespec = { 'kind' => 'file', 'dir' => ENV['SEKRETO_FILEDIR'] || '/run/secrets' }

  vaultauth = ENVIRON.fetch('VAULT_AUTH', nil)
  vaultkv = ENVIRON.fetch('VAULT_KV', nil)

  hashicorpspec = {
    'kind' => 'hashicorp',
    'addr' => ENVIRON['VAULT_ADDR'] || '',
    'token' => ENVIRON['VAULT_TOKEN'] || '',
    'mount' => ENVIRON.fetch('VAULT_MOUNT', nil),
    # As the canonical's parseInt(text, 10) reads it: nil when it holds no number.
    'kv' => vaultkv && vaultkv.b[KVSHAPE, 1]&.to_i,
    'vaultnamespace' => ENVIRON.fetch('VAULT_NAMESPACE', nil),
    'auth' => if vaultauth && !vaultauth.empty?
                {
                  'method' => vaultauth,
                  'role' => ENVIRON.fetch('VAULT_ROLE', nil),
                  'jwtfile' => ENV.fetch('VAULT_JWT_FILE', nil),
                  'roleid' => ENVIRON.fetch('VAULT_ROLE_ID', nil),
                  'secretid' => ENVIRON.fetch('VAULT_SECRET_ID', nil)
                }
              end
  }

  boruspec = {
    'kind' => 'boru',
    'command' => ENV['BORU_COMMAND'] || 'boru',
    'namespace' => ENV.fetch('BORU_NAMESPACE', nil),
    'home' => ENV.fetch('BORU_HOME', nil)
  }

  # The same vault over its wire protocol (`boru vault serve`) instead
  # of the CLI: an address plus a capability token from `vault grant`.
  boruwirespec = {
    'kind' => 'boru',
    'addr' => ENVIRON['BORU_ADDR'] || '',
    'token' => ENVIRON['BORU_TOKEN'] || '',
    'namespace' => ENVIRON.fetch('BORU_NAMESPACE', nil)
  }

  awssecretsspec = {
    'kind' => 'awssecrets',
    'region' => ENVIRON.fetch('AWS_REGION', nil),
    'addr' => ENVIRON.fetch('AWS_ENDPOINT', nil)
  }

  awsparamsspec = {
    'kind' => 'awsparams',
    'region' => ENVIRON.fetch('AWS_REGION', nil),
    'addr' => ENVIRON.fetch('AWS_ENDPOINT', nil),
    'prefix' => ENVIRON.fetch('AWS_PARAM_PREFIX', nil)
  }

  gcpspec = {
    'kind' => 'gcpsecrets',
    'project' => ENVIRON.fetch('GCP_PROJECT', nil),
    'addr' => ENVIRON.fetch('GCP_ADDR', nil),
    'metadataaddr' => ENVIRON.fetch('GCP_METADATA_ADDR', nil)
  }

  azurespec = {
    'kind' => 'azuresecrets',
    'vault' => ENVIRON.fetch('AZURE_VAULT', nil),
    'token' => ENVIRON.fetch('AZURE_TOKEN', nil),
    'tenant' => ENVIRON.fetch('AZURE_TENANT', nil),
    'clientid' => ENVIRON.fetch('AZURE_CLIENT_ID', nil),
    'clientsecret' => ENVIRON.fetch('AZURE_CLIENT_SECRET', nil),
    'loginaddr' => ENVIRON.fetch('AZURE_LOGIN_ADDR', nil),
    'imdsaddr' => ENVIRON.fetch('AZURE_IMDS_ADDR', nil)
  }

  onepasswordspec = {
    'kind' => 'onepassword',
    'addr' => ENVIRON.fetch('OP_CONNECT_HOST', nil),
    'token' => ENVIRON.fetch('OP_CONNECT_TOKEN', nil),
    'vault' => ENVIRON.fetch('OP_VAULT', nil)
  }

  dopplerspec = {
    'kind' => 'doppler',
    'token' => ENVIRON.fetch('DOPPLER_TOKEN', nil),
    'project' => ENVIRON.fetch('DOPPLER_PROJECT', nil),
    'config' => ENVIRON.fetch('DOPPLER_CONFIG', nil),
    'addr' => ENVIRON.fetch('DOPPLER_ADDR', nil)
  }

  # SecretSpec's own environment variables where it has them, so a
  # shell already set up for secretspec needs nothing further.
  secretspecspec = {
    'kind' => 'secretspec',
    'command' => ENV['SECRETSPEC_COMMAND'] || 'secretspec',
    'file' => ENV.fetch('SECRETSPEC_FILE', nil),
    'profile' => ENV.fetch('SECRETSPEC_PROFILE', nil),
    'backend' => ENV.fetch('SECRETSPEC_PROVIDER', nil),
    'reason' => ENV.fetch('SECRETSPEC_REASON', nil)
  }

  # The mini vault, read-only here: the CLI is an app that needs a
  # secret, and writing one is a separate act with its own API.
  minivaultspec = {
    'kind' => 'minivault',
    'file' => ENV['SEKRETO_VAULT_FILE'] || '',
    'vaultkey' => ENVIRON.fetch('SEKRETO_VAULT_KEY', nil),
    'passphrase' => ENVIRON['SEKRETO_VAULT_PASSPHRASE'] || ''
  }

  infisicalspec = {
    'kind' => 'infisical',
    'addr' => ENVIRON.fetch('INFISICAL_ADDR', nil),
    'token' => ENVIRON.fetch('INFISICAL_TOKEN', nil),
    'clientid' => ENVIRON.fetch('INFISICAL_CLIENT_ID', nil),
    'clientsecret' => ENVIRON.fetch('INFISICAL_CLIENT_SECRET', nil),
    'project' => ENVIRON.fetch('INFISICAL_PROJECT', nil),
    'environment' => ENVIRON.fetch('INFISICAL_ENV', nil),
    'path' => ENVIRON.fetch('INFISICAL_PATH', nil)
  }

  case source
  when 'env' then [envspec]
  when 'dotenv' then [dotenvspec]
  when 'file' then [filespec]
  when 'hashicorp' then [hashicorpspec]
  when 'boru' then [boruspec]
  when 'boruwire' then [boruwirespec]
  when 'awssecrets' then [awssecretsspec]
  when 'awsparams' then [awsparamsspec]
  when 'gcpsecrets' then [gcpspec]
  when 'azuresecrets' then [azurespec]
  when 'onepassword' then [onepasswordspec]
  when 'doppler' then [dopplerspec]
  when 'infisical' then [infisicalspec]
  when 'secretspec' then [secretspecspec]
  when 'minivault' then [minivaultspec]
  else
    # The default: the chain an app would actually ship with - local
    # overrides first, shared vaults last.
    [envspec, dotenvspec, hashicorpspec, boruspec]
  end
end

# SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
# test/integration.sh drives the `refuse` option end to end.
def refusing(listed)
  return nil if listed.nil?

  methods = listed.split(',').map(&:strip)
  ->(method, url) { methods.include?(method) ? StandardError.new('refused ' + method + ' ' + url) : nil }
end

def main
  args = ARGV
  url = args[0] || 'http://127.0.0.1:8099/whoami'

  flag = args.index('--source')
  source = flag.nil? ? 'chain' : args[flag + 1]

  # --store names a store outright: the secret must come from that one, not
  # from whichever provider happens to answer first.
  storeflag = args.index('--store')
  store = storeflag.nil? ? '' : args[storeflag + 1]

  secrets = VoxgigSekreto::Sekreto.new('plugins' => VoxgigSekreto::Plugins::ALL,
                                       'providers' => chainfor(source),
                                       'refuse' => refusing(ENVIRON.fetch('SEKRETO_REFUSE', nil)))

  begin
    token = store.empty? ? secrets.get('api.token') : secrets.getfrom(store, 'api.token')
  rescue StandardError => e
    warn 'sekreto-cli: ' + e.message
    return 2
  end

  uri = URI.parse(url)
  request = Net::HTTP::Get.new(uri)
  request['Authorization'] = 'Bearer ' + token
  request['X-Sekreto-Lang'] = LANG

  response = Net::HTTP.start(uri.hostname, uri.port, use_ssl: 'https' == uri.scheme) do |http|
    http.request(request)
  end

  if '200' != response.code
    # Never print the token itself, even when the call fails.
    warn 'sekreto-cli: ' + secrets.redact(response.body.to_s)
    return 1
  end

  body = JSON.parse(response.body)

  puts JSON.generate({ 'ok' => true, 'lang' => LANG, 'source' => source,
                       'store' => store, 'caller' => body['caller'] })

  0
end

exit(main)
