# sekreto — PHP

The PHP port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make deps                     # find (or fetch) voxgig/plugin
make test                     # the conformance suite, then the plugin seam
make check-core               # what requiring the core pulls in
```

No autoloader: `require_once` and nothing else, so the library drops into
any project.

## Four kinds are built in; the other eleven are plugins

The core holds the chain, the cache, redaction, and the four provider kinds
that read at most a local file — `env`, `memory`, `dotenv`, `file`. Every
kind that opens a socket, signs a request, spawns a process, or does
cryptography is a [voxgig/plugin](https://github.com/voxgig/plugin) definition in its own
file under `plugins/`, and a `Sekreto` can build only the kinds it was
handed:

```php
require_once __DIR__ . '/src/Sekreto.php';
require_once __DIR__ . '/plugins/hashicorp.php';

use Voxgig\Sekreto\Sekreto;
use function Voxgig\Sekreto\Plugins\hashicorp;

$secrets = new Sekreto([
    'plugins' => [hashicorp()],
    'providers' => [
        ['kind' => 'env'],
        ['kind' => 'hashicorp', 'addr' => $addr, 'token' => $token],
    ],
]);
```

A kind that was not passed in is refused, and the message names the fix.
For every kind at once — the CLI, the conformance suite, an app whose
chain is decided at run time — `allplugins()` from `plugins/plugins.php`.

The boundary is the require graph plus the namespace: `src/` is
`Voxgig\Sekreto`, `plugins/` is `Voxgig\Sekreto\Plugins`, and nothing in
the first requires or names anything in the second. `make check-core`
prints the core's include graph; `test/plugins.php` asserts it, together
with the fifteen other things the conformance suite cannot see.

voxgig/plugin is a dependency of the library itself, not only of the
tests. Plugin's own PHP port ships no Composer manifest, so the
dependency is a checkout, found the way this port finds voxgig/omni:
`PLUGIN_HOME`, then a sibling checkout. `make deps` fetches a shallow
clone when there is none.

HTTP goes through the stream wrapper with `ignore_errors` set, so a 404
from a vault is read as an answer rather than thrown away. That needs no
extension beyond a default PHP build — `curl` is not required.

## Installing with Composer

`composer.json` names the port `voxgig/sekreto`. Composer reads a
package's manifest from the root of a repository, on each branch and tag,
and this one is in `php/`, so a `vcs` repository pointing at this
repository finds nothing to install. Packagist reads the same way. Two
routes work today.

A `path` repository reads `php/composer.json` from a checkout:

```json
{
    "repositories": [{ "type": "path", "url": "../sekreto/php" }],
    "require": { "voxgig/sekreto": "@dev" }
}
```

A `package` repository declares the package in the calling project and
clones the whole repository at a tag or commit, so the port is under
`php/` in the installed copy and this manifest is not read:

```json
{
    "repositories": [{
        "type": "package",
        "package": {
            "name": "voxgig/sekreto", "version": "0.1.0", "type": "library",
            "source": { "type": "git", "url": "https://github.com/voxgig/sekreto",
                        "reference": "<commit>" }
        }
    }],
    "require": { "voxgig/sekreto": "0.1.0" }
}
```

Either way, require the core by path, with voxgig/plugin found as before:
`PLUGIN_HOME` set, or plugin's `php/src/plugin.php` required first.

```php
require_once __DIR__ . '/vendor/voxgig/sekreto/src/Sekreto.php';      // path
require_once __DIR__ . '/vendor/voxgig/sekreto/php/src/Sekreto.php';  // package
```

The manifest declares no version: in a `path` repository Composer takes it
from the checkout's branch. Packagist needs a repository with this port
at its root, which a split of `php/` into a repository of its own would
give, and voxgig/plugin's PHP port has the same gap.

## The mini vault

`plugins/minivault.php` is a store this port owns outright rather than a
client for a server somebody else runs: every secret, encrypted, in one
binary file. It has a master key and restricted keys, and it is the port's
worked example of a definition publishing an API beside its provider.

```php
require_once 'plugins/minivault.php';

use function Voxgig\Sekreto\Plugins\createvault;
use function Voxgig\Sekreto\Plugins\minivault;
use function Voxgig\Sekreto\Plugins\vaultof;

$vault = createvault(['file' => 'app.skmv', 'passphrase' => $master]);
$vault->set('api.token', 'tok01');
$vault->grant(['key' => 'ci', 'passphrase' => $ci, 'names' => ['api.token']]);

$secrets = new Sekreto([
    'plugins' => [minivault()],
    'providers' => [['kind' => 'minivault', 'file' => 'app.skmv',
                     'vaultkey' => 'ci', 'passphrase' => $ci]],
]);

$secrets->get('api.token');   // the chain reads
vaultof($secrets)->list();    // ['api.token'] — as the `ci` key sees it
```

A chain reads; writing is a deliberate act with an API of its own, so the
definition exports `vault` beside `provider` and `vaultof` reads it back
off `$secrets->host`. ext-openssl and ext-hash carry all four primitives,
so nothing here is hand-rolled. What each key may do, what the file holds,
and what the whole thing does and does not protect are in
[DOCS.md](../DOCS.md#minivault--a-local-mini-vault--plugin-minivault).

One thing this port has to say out loud: an empty `grants` is an OBJECT in
a key ring and an ARRAY in a meta record, and PHP's `[]` encodes as `[]`
for both. `mvjson` forces the ring's, because a ring that reads back as a
list is a key with no grants at all.

`$vault->rekey($passphrase, ['iterations' => $n])` changes the passphrase
of the key the handle opened, master or restricted: a fresh salt, the same
id, role and grants, and every other key and secret left as they were.
The handle keeps working; the old passphrase raises from then on. This
port writes `test/fixture/minivault-php-rekey.skmv`, its own
`minivault-php.skmv` after a `rekey` of each of its three keys, and its
suite calls `rekey` on a copy of every committed vault.

Ports carrying this kind read each other's files, which
`test/minivault.php` checks against every committed vault in
`test/fixture/`, including the one this port wrote.

## Layout

| | |
|---|---|
| `src/Sekreto.php` | the facade, `Name`, `parsedotenv`, `redact` |
| `src/Providers.php` | `Provider`, `providerplugin`, the four built-in kinds |
| `src/Addr.php` | `checkaddr`, `splitaddr`, `safeaddr` |
| `src/Plugin.php` | where voxgig/plugin is — the only path search in the library |
| `plugins/<kind>.php` | one plugin kind per file, `Voxgig\Sekreto\Plugins` |
| `plugins/httpjson.php` | the shared HTTP round-trip |
| `plugins/runcmd.php` | the shared child process |
| `plugins/sigv4.php` | AWS request signing — the only hashing in this port |
| `plugins/minivault.php` | the mini vault: the format, the keys, the API, the definition |
| `plugins/plugins.php` | `allplugins()`, the full set, built on demand |
| `test/run.php` | the conformance suite |
| `test/plugins.php` | the plugin seam |
| `test/minivault.php` | the mini vault, and the committed files every port reads |
| `test/included.php` | what one require costs, in a fresh interpreter |
| `cli/sekreto-cli.php` | the app that needs a secret |
| `composer.json` | the Composer package, `voxgig/sekreto` |

## Notes

- **`writejson`, not `json_encode`, for anything emitted.** `json_encode`
  escapes `/` as `\/` and every non-ASCII character as `\uXXXX` unless
  given `JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE`. The AWS plugin
  had passed the first flag alone since it signs the body it sends; with
  only the slashes turned off, a non-ASCII secret path still signed
  different bytes from every other port.
- **A `dotenv` or `file` store asks the system why a read failed.** An
  absent file is a miss, and any other failure raises. PHP's own message
  is in the language the application set, and an error handler can take
  it, so the port reads under a handler of its own and asks
  `posix_access` for the error number. Without the `posix` extension, as
  on Windows, and for a path written as a `file://` address, the words
  of PHP's message decide. The port compares them with the system's own
  words for an absent file, in English and in the language the system
  speaks at that moment, which two reads that fail for that reason give.
  PHP words a loop of symbolic links as an absent file, so without the
  extension the port follows a path's links itself, and a path with more
  than forty of them raises. It follows them where paths and link
  targets are written with `/`. On Windows a loop still reads as an
  absent file.

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the PHP
[voxgig/omni](https://github.com/voxgig/omni) runner. Set `OMNI_HOME` if
your omni checkout is not a sibling of this repository.

That suite proves this port computes the same answers as the others. What
proves it can actually *fetch* a secret is the integration run, from the
repository root:

```sh
make integration              # every port
./test/integration.sh php     # just this one
```

It starts a token-protected API and stand-in HashiCorp and boru vaults,
then runs this port's CLI against them from each secret source in turn:

```sh
(nothing to build)
php cli/sekreto-cli.php http://127.0.0.1:8099/whoami --source vault
```

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
PHP is listed there.
