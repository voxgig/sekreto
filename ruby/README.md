# sekreto — Ruby

The Ruby port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make test                     # the conformance suite, and the plugin seam
```

Synchronous, on `json` — and, in the plugins that speak to a store over
the wire, `net/http`. Both stdlib.

Provider specs are accepted with either string or symbol keys, so a chain
read from JSON and one written by hand both work.

## Built in, or a plugin

`voxgig_sekreto` carries the chain and the four kinds that read at most a
local file: `env`, `memory`, `dotenv`, `file`. Requiring it loads the
core, those four and `voxgig_plugin`, and nothing under `plugins/` —
which means no `net/http`, no `openssl` and no `open3`. Every other kind
is a plugin file there, a
[voxgig/plugin](https://github.com/voxgig/plugin) definition the calling
project requires and passes in:

```ruby
require 'voxgig_sekreto'
require 'voxgig_sekreto/plugins/hashicorp'
require 'voxgig_sekreto/plugins/aws'

secrets = VoxgigSekreto::Sekreto.new(
  'plugins' => [VoxgigSekreto::Plugins::HASHICORP, VoxgigSekreto::Plugins::AWSSECRETS],
  'providers' => [
    { 'kind' => 'env' },
    { 'kind' => 'dotenv', 'file' => '.env' },
    { 'kind' => 'hashicorp', 'name' => 'prod',
      'addr' => ENV['VAULT_ADDR'], 'token' => ENV['VAULT_TOKEN'] },
    { 'kind' => 'awssecrets', 'region' => 'eu-west-1' }
  ]
)

token = secrets.get('api.token')
prod = secrets.getfrom('prod', 'api.token')

secrets.host.list  # {"awssecrets"=>"live", "dotenv"=>"live", "env"=>"live", "hashicorp$prod"=>"live"}
secrets.close      # every store deactivated and unloaded, in reverse
```

| | require | holds |
|---|---|---|
| the core | `voxgig_sekreto` | `Sekreto`, the name helpers, the four built-in providers, `providerplugin`, `checkaddr` |
| one plugin | `voxgig_sekreto/plugins/<name>` | the definition (`Plugins::HASHICORP`, `Plugins::AWSSECRETS` + `Plugins::AWSPARAMS` + `sigv4`, …) and its provider class |
| every plugin | `voxgig_sekreto/plugins` | `Plugins::ALL` |

Requiring one plugin loads only that plugin — Ruby has no package
initializer to run, so a directory of files gets that for free. The trap
Ruby has instead is that the three things nearest to hand are all not
definitions: `require` returns `true`, a plugin file defines a *module*,
and the definition is one constant further on. `Sekreto` refuses all
three by name, saying what to pass.

A kind that was not passed in is refused by name, with the plugin to
pass. A custom store is `providerplugin(kind, make)`; see
[DOCS.md](../DOCS.md#plugins).

The one dependency is voxgig/plugin, which itself has none. There is no
gem yet, so the library requires it by name — an installed gem wins — and
a checkout finds the port the way the tests find omni: `PLUGIN_HOME`,
then the usual places (`test/pluginhome.rb`) for both the tests and the CLI.
`make deps` fetches a shallow clone into `../.plugin` when there is none,
which is what `npm install` and `go mod download` do for the other ports.
The library itself searches no path.

## Installing

`voxgig_sekreto.gemspec` lets Bundler take the port from this repository,
pinned to a commit, a tag, or a branch. The gemspec is in `ruby/`, so name it with
`glob`:

```ruby
gem 'voxgig_sekreto', git: 'https://github.com/voxgig/sekreto', ref: '<commit>',
                      glob: 'ruby/*.gemspec'
```

The gemspec does not declare voxgig/plugin, because plugin's Ruby port is
not a gem: RubyGems does not serve it, and its repository carries no
gemspec for Bundler to read from git. A dependency nothing can resolve
would stop Bundler installing this gem at all. So the calling project puts
plugin's `ruby/lib` on the load path itself, from a checkout, before it
requires `voxgig_sekreto`:

```sh
ruby -I /path/to/plugin/ruby/lib app.rb
```

That is also what blocks a RubyGems release. A gem pushed there would
install, then fail at its first `require 'voxgig_plugin'`, so it waits
until plugin's Ruby port is a gem the gemspec can name.

## The mini vault

`lib/voxgig_sekreto/plugins/minivault.rb` is a store this port owns
outright rather than a client for a server somebody else runs: every
secret, encrypted, in one binary file. It has a master key and restricted
keys, and it is the port's worked example of a definition publishing an
API beside its provider.

```ruby
require 'voxgig_sekreto'
require 'voxgig_sekreto/plugins/minivault'

vault = VoxgigSekreto.createvault('file' => 'app.skmv', 'passphrase' => master)
vault.set('api.token', 'tok01')
vault.grant('key' => 'ci', 'passphrase' => ci, 'names' => ['api.token'])

secrets = VoxgigSekreto::Sekreto.new(
  'plugins' => [VoxgigSekreto::Plugins::MINIVAULT],
  'providers' => [{ 'kind' => 'minivault', 'file' => 'app.skmv',
                    'vaultkey' => 'ci', 'passphrase' => ci }]
)

secrets.get('api.token')            # the chain reads
VoxgigSekreto.vaultof(secrets).list # ['api.token'] — as the `ci` key sees it
```

A chain reads; writing is a deliberate act with an API of its own, so the
definition exports `vault` beside `provider` and `vaultof` reads it back
off `secrets.host`. OpenSSL is ruby's standard library, so all four
primitives come from it and nothing here is hand-rolled. What each key may
do, what the file holds, and what the whole thing does and does not
protect are in
[DOCS.md](../DOCS.md#minivault--a-local-mini-vault--plugin-minivault).

`vault.rekey(passphrase, 'iterations' => n)` changes the passphrase of
the key the handle opened, master or restricted: a fresh salt, the same
id, role and grants, and every other key and secret left as they were.
The handle keeps working; the old passphrase raises from then on. This
port writes `test/fixture/minivault-rb-rekey.skmv`, its own
`minivault-rb.skmv` after a `rekey` of each of its three keys, and its
suite calls `rekey` on a copy of every committed vault.

Ports carrying this kind read each other's files, which
`test/test_minivault.rb` checks against every committed vault in
`test/fixture/`, including the one this port wrote.

## Layout

| | |
|---|---|
| `lib/voxgig_sekreto/sekreto.rb` | the facade on a voxgig/plugin host, the name helpers, `parsedotenv`, `redact` |
| `lib/voxgig_sekreto/providers.rb` | `providerplugin`, `BUILTINS`, `KINDS`, and the four built-in providers |
| `lib/voxgig_sekreto/addr.rb` | `checkaddr`, the plaintext-address guard — pure, and on the spec |
| `lib/voxgig_sekreto/plugins/<name>.rb` | one plugin each; `aws.rb` carries `sigv4.rb` beside it |
| `lib/voxgig_sekreto/plugins/httpjson.rb` | the bounded, redirect-refusing HTTP round-trip every wire plugin shares |
| `lib/voxgig_sekreto/plugins/minivault.rb` | the mini vault: the format, the keys, the API, the definition |
| `lib/voxgig_sekreto/plugins.rb` | the full set |
| `test/test_sekreto.rb` | the conformance suite |
| `test/test_plugins.rb` | the plugin seam, from both sides |
| `test/test_minivault.rb` | the mini vault, and the committed files every port reads |
| `test/test_env.rb` | the environment, read the same in every locale |
| `test/test_text.rb` | text that is not UTF-8, from files and children |
| `cli/sekreto_cli.rb` | the app that needs a secret |
| `voxgig_sekreto.gemspec` | the gem: `lib/` and this page, for Bundler from git |

## Notes

- **The environment is read as UTF-8 whatever the locale.** Ruby tags a
  value of `ENV` by the locale, so with no UTF-8 locale a value past
  ASCII is not the text it was set to. The port reads the value's bytes
  as UTF-8, and a byte that is not UTF-8 becomes U+FFFD.

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the Ruby
[voxgig/omni](https://github.com/voxgig/omni) runner. Set `OMNI_HOME` if
your omni checkout is not a sibling of this repository, and `PLUGIN_HOME`
likewise for voxgig/plugin.

`test/test_plugins.rb` is the other half, and the conformance suite
cannot see any of it: that suite hands every plugin to every chain it
builds, so it can never notice a missing one. The seam tests pin what a
consumer gets — the full set holds every kind, an unloaded kind is
refused naming the fix, a `SekretoError` crosses the boundary and comes
back as itself — and, in a fresh interpreter, what `$LOADED_FEATURES`
holds after each require. That last one is this port's version of a link
map: Ruby has no compile-time boundary, so the boundary is the import
graph, and it is measured rather than asserted.

That suite proves this port computes the same answers as the others. What
proves it can actually *fetch* a secret is the integration run, from the
repository root:

```sh
make integration              # every port
./test/integration.sh ruby    # just this one
```

It starts a token-protected API and stand-in vaults, then runs this
port's CLI against them from each secret source in turn:

```sh
(nothing to build)
ruby cli/sekreto_cli.rb http://127.0.0.1:8099/whoami --source hashicorp
```

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
Ruby is listed there.
