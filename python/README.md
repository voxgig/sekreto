# sekreto — Python

The Python port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make test                     # the conformance suite
```

Synchronous throughout — `urllib.request` blocks, and a secrets lookup
at startup has no reason not to.

The optional lookup is `try_`, since `try` is a statement. A miss is
`None`.

## Built in, or a plugin

The package — `voxgig_sekreto` — carries the chain and the four kinds
that read at most a local file: `env`, `memory`, `dotenv`, `file`.
Importing it pulls in the core, those four and `voxgig_plugin`, and
nothing under `plugins/`. Every other kind is a plugin module there, a
[voxgig/plugin](https://github.com/voxgig/plugin) definition the calling
project imports and passes in:

```python
from voxgig_sekreto import Sekreto
from voxgig_sekreto.plugins.hashicorp import hashicorp
from voxgig_sekreto.plugins.aws import awssecrets

secrets = Sekreto({
    'plugins': [hashicorp, awssecrets],
    'providers': [
        {'kind': 'env'},
        {'kind': 'dotenv', 'file': '.env'},
        {'kind': 'hashicorp', 'name': 'prod', 'addr': os.environ['VAULT_ADDR'], 'token': os.environ['VAULT_TOKEN']},
        {'kind': 'awssecrets', 'region': 'eu-west-1'},
    ],
})

token = secrets.get('api.token')
prod = secrets.getfrom('prod', 'api.token')

secrets.host.list()    # {'env': 'live', 'dotenv': 'live', 'hashicorp$prod': 'live', 'awssecrets': 'live'}
secrets.close()        # every store deactivated and unloaded, in reverse
```

| | import | exports |
|---|---|---|
| the core | `voxgig_sekreto` | `Sekreto`, the name helpers, the four built-in providers, `providerplugin`, `checkaddr` |
| one plugin | `voxgig_sekreto.plugins.<name>` | the definition (`hashicorp`, `awssecrets` + `awsparams` + `sigv4`, …) and its provider class |
| every plugin | `voxgig_sekreto.plugins` | `ALL` — built when first read, which imports every plugin |

Importing one plugin imports only that plugin: the package initializer
imports none of them, and `ALL` is assembled on demand. One trap, because
each module is named after the definition it holds: `from
voxgig_sekreto.plugins import hashicorp` is the *module*, and `Sekreto`
refuses it by name, saying to import the definition from it.

A kind that was not passed in is refused by name, with the plugin to pass.
A custom store is `providerplugin(kind, make)`; see
[DOCS.md](../DOCS.md#plugins).

The one dependency is `voxgig-plugin`, which itself has none. It is not
on PyPI yet, so `pyproject.toml` declares it from git, pinned to plugin's
`python/v0.3.0` tag so that one sekreto commit always installs the same
plugin; a checkout that
has not pip-installed it finds a sibling `plugin` checkout the way the
tests find omni — `PLUGIN_HOME`, then the usual places
(`tests/pluginhome.py`) — for the tests and the CLI, and `make deps`
fetches a shallow clone into `../.plugin` when there is none, which is
what `npm install` and `go mod download` do for the other two ports.
The library itself searches no path.

## The mini vault

`voxgig_sekreto/plugins/minivault.py` is a store this port owns outright
rather than a client for a server somebody else runs: every secret,
encrypted, in one binary file. It has a master key and restricted keys,
and it is the port's worked example of a definition publishing an API
beside its provider.

```python
from voxgig_sekreto import Sekreto
from voxgig_sekreto.plugins.minivault import createvault, minivault, vaultof

vault = createvault({'file': 'app.skmv', 'passphrase': master})
vault.set('api.token', 'tok01')
vault.grant({'key': 'ci', 'passphrase': ci, 'names': ['api.token']})

secrets = Sekreto({
    'plugins': [minivault],
    'providers': [{'kind': 'minivault', 'file': 'app.skmv',
                   'vaultkey': 'ci', 'passphrase': ci}],
})

secrets.get('api.token')        # the chain reads
vaultof(secrets).list()         # the API writes
```

A chain reads; writing is a deliberate act with an API of its own, so the
definition exports `vault` beside `provider` and `vaultof` reads it back
off the chain's host. That is why this one definition is written out
rather than built by `providerplugin`, which publishes the provider and
nothing else.

**Where the crypto comes from, and why it is not a new dependency.**
Three of the four primitives the format needs are in the standard
library: `hashlib.pbkdf2_hmac`, `hmac` over `hashlib.sha256`, and
`os.urandom`. The fourth, AES-256-GCM, python has no interface to at all
— so the plugin calls it through `ctypes` in the libcrypto CPython has
already loaded. `import ssl` links OpenSSL into the process; it is what
`urllib` speaks HTTPS through, and what the HTTP plugins in this same
folder already depend on. The whole surface is five EVP calls, and the
library is found three ways, because one is not enough anywhere but
Linux: the loader's own search path, the directory `_ssl` was built
beside, then the names each platform ships under.

The alternative was a pure-python AES, which is exactly what the
dependency rule exists to forbid: a table-driven cipher passes every
known-answer test in the world and still hands its key to anyone who can
time a cache. So this module never hand-rolls a primitive and never falls
back to one. Where no libcrypto can be reached the vault refuses and says
so, rather than encrypting a secret with something weaker.

**Two handles on one file serialize.** Each handle is its own object, so
without a shared lock both could finish reading before either saved, and
the second write would discard the first one's change while reporting
success. The lock is keyed by the absolute path, so two handles spelled
differently still meet. The GIL does not make this safe: it is released
around every file read and write, which is exactly where the two handles
interleave.

`vault.rekey(passphrase, {'iterations': n})` changes the passphrase of
the key the handle opened, master or restricted: a fresh salt, the same
id, role and grants, and every other key and secret left as they were.
The handle keeps working; the old passphrase raises from then on. This
port writes `test/fixture/minivault-py-rekey.skmv`, its own
`minivault-py.skmv` after a `rekey` of each of its three keys, and its
suite calls `rekey` on a copy of every committed vault.

Ports carrying this kind read each other's files, which
`tests/test_minivault.py` checks against every committed vault in
`test/fixture/`, including the one this port wrote:

```sh
make vaulttest                       # all of it
make vaulttest CASE=two_handles      # one case
```

## Layout

| | |
|---|---|
| `voxgig_sekreto/sekreto.py` | the facade on a voxgig/plugin host, the name helpers, `parsedotenv`, `redact` |
| `voxgig_sekreto/providers.py` | `Provider`, `providerplugin`, `BUILTINS`, and the four built-in providers |
| `voxgig_sekreto/addr.py` | `checkaddr`, the plaintext-address guard — pure, and on the spec |
| `voxgig_sekreto/plugins/<name>.py` | one plugin each; `aws.py` carries `sigv4.py` beside it |
| `voxgig_sekreto/plugins/httpjson.py` | the bounded, redirect-refusing HTTP round-trip every wire plugin shares |
| `voxgig_sekreto/plugins/minivault.py` | the mini vault: the file format, the vault API, and the provider over it |
| `voxgig_sekreto/plugins/__init__.py` | the full set |
| `tests/test_sekreto.py` | the conformance suite |
| `tests/test_plugins.py` | the plugin seam, from both sides |
| `tests/test_minivault.py` | the mini vault, and the committed files every port reads |
| `tests/test_env.py` | the environment, paths, and a child's text, the same in every locale |
| `tests/test_text.py` | text that is not UTF-8, and line ends, from files and children |
| `cli/sekreto_cli.py` | the app that needs a secret |

## Notes

- **`writejson`, not `json.dumps`, for anything emitted.** `json.dumps`
  defaults to `ensure_ascii=True`, which renders every non-ASCII character
  as `\uXXXX`, and to a space after each comma and colon. Neither is
  wrong, and both made python's request bodies and CLI line differ byte
  for byte from the other ports, which emit a secret's accented or
  non-Latin characters as the UTF-8 they already are.
- **`readjson`, not `json.loads`, for anything read.** `json.loads` also
  takes `NaN` and `Infinity`, which JSON has not, and ends in a
  `RecursionError` on a text nested past the interpreter's own limit. To
  `readjson`, both are text that is not JSON. A whole number of more than
  4,300 digits is refused too, as the interpreter converts none that long.
- **The environment is read as UTF-8 whatever the locale.** Python decodes
  `os.environ` by the locale, and keeps a byte it cannot read as a lone
  surrogate. The port reads the bytes of `os.environb` instead, and a byte
  that is not UTF-8 becomes U+FFFD. Where Python has no `os.environb`, as
  on Windows, a variable stays as Python read it.
- **A path is UTF-8 whatever the locale.** Python writes a file's name by
  the locale, and so what it gives a child. The port gives it bytes instead.
  Where only the name as Python writes it is there, that file is read.

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the Python
[voxgig/omni](https://github.com/voxgig/omni) runner. Set `OMNI_HOME` if
your omni checkout is not a sibling of this repository, and
`PLUGIN_HOME` likewise for voxgig/plugin.

That suite proves this port computes the same answers as the others. What
proves it can actually *fetch* a secret is the integration run, from the
repository root:

```sh
make integration              # every port
./test/integration.sh python  # just this one
```

It starts a token-protected API and stand-in vaults, then runs this
port's CLI against them from each secret source in turn:

```sh
(nothing to build)
python3 cli/sekreto_cli.py http://127.0.0.1:8099/whoami --source hashicorp
```

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
Python is listed there.
