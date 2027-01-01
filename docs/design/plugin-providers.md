# Provider plugins: sekreto on voxgig/plugin

**Status:** landed in typescript (canonical), go and python. Nine ports
pending; the order is at the end.

## Why

sekreto shipped thirteen provider kinds in one 1,279-line `Providers.ts`,
reachable from a `makeprovider` switch. Every consumer got all thirteen,
so an SDK whose chain was `[dotenv, env]` still carried AWS SigV4 request
signing, seven HTTP vault clients, and the `node:crypto` edge that comes
with them — in every language, because every port had the same switch.

`nodemod()` deferred the *platform module* to first use, and that was
worth doing — importing sekreto became safe on a runtime with no
`node:fs`. But it does not make the code absent, and its own comment
says so: a bundler still resolves a `require` it can see. Leanness needs
the provider to not be there at all.

The goal, stated by the consumer that forced it: **baseline sekreto has
no platform dependencies in any language port, and everything else is a
matter of choice or of what the app actually needs.**

## The shape

| layer | holds | needs |
|---|---|---|
| **core** | the chain (`get`/`try`/`getfrom`/`tryfrom`), cache, redaction, `Provider`, `SekretoError`, `checkaddr`, and the four **built-in** kinds `env` `memory` `dotenv` `file` | a local file, at most |
| **plugins** | `hashicorp` `boru` `aws` (`awssecrets` + `awsparams`, with `sigv4`) `gcpsecrets` `azuresecrets` `onepassword` `doppler` `infisical` `secretspec` | HTTPS; HMAC-SHA256 for aws; a child process for boru and secretspec |

**The line is "reads at most a local file".** An earlier draft kept only
`env` and `memory` in the core because only they *import* nothing; the
decision taken is broader and more useful: the four kinds an app needs
to define secrets as options, read the environment, read a plaintext
`.env` and read a mounted secret directory are built in everywhere, and
a chain of them works with no plugin loaded. Everything that needs a
socket, a signature or a subprocess is a plugin. Crypto is the sharpest
instance: `sigv4` moved into the aws plugin, and the core of no port
imports a hash function.

**And NOTHING BUT AWS may import the signer.** Keeping the core clean is
only half of it. Five ports — swift, dart, elixir, cpp and haskell — each
found the same thing independently, which makes it a property of the
design rather than five accidents: `uriescape` and the strict base64
decoder started life beside `sigv4`, because that is where the AWS
signing needed them, and `azuresecrets`, `onepassword`, `doppler` and
`infisical` all need to escape a query parameter or decode a payload. So
four plugins that sign nothing were pulling in SHA-256 and HMAC, and a
consumer whose only store is doppler linked a hash function it never
calls. No rule was broken; the leanness the split exists for was simply
gone.

Percent-encoding and base64 belong with the TRANSPORT — `httpjson`, or
whatever the port calls it — not with the signer. The doc used to say
only that `sigv4` moves with aws, which is why five agents each had to
rediscover the rest.

Test it as an EQUALITY, not a subset. haskell's first version asked
whether a hashicorp-only build contained any forbidden module and passed
while `Sigv4` and `Crypto` were linked into it; only asking whether the
build was EXACTLY the expected set found the leak. The same error turned
up again in that port's core check, and in ocaml's, and in lean's — an
intersection answers "is anything bad here", never "is anything here that
should not be".

**The same set in every port.** Four built-ins and ten plugins, the same
names, the same `kind` strings, the same store names, whatever the
language. The spec already pins the behaviour; this document pins where
each kind lives.

## Providers are voxgig/plugin definitions

[`voxgig/plugin`](https://github.com/voxgig/plugin) is the general-purpose
plugin architecture for the stack — zero dependencies, one model across
every language. sekreto does not invent a second registry, and no longer
has one: the module-global `register()` of the first typescript draft is
gone.

- A **provider kind** is a plugin `Definition`, named after the kind. Its
  `define` reads the instance's options — the ProviderSpec — builds the
  provider, and exports it under the key `provider`. One helper makes
  every one of them, built-in or plugin, shipped or custom:
  `providerplugin(kind, make)` / `sekreto.ProviderPlugin`.
- A **configured provider** is a plugin instance on `Sekreto.host`,
  addressed by name+tag: `kind` for a store named after its kind,
  `kind$store` otherwise — `hashicorp$prod` and `hashicorp$test`
  coexist and `host.list()` reads like the chain. Two providers may
  share a store name (the spec says a directed read walks both), an
  instance ref may not, so a repeat takes a numbered tag from the host's
  `autotag` and keeps its store name. A store name must therefore be a
  valid plugin tag; one that is not is `sekreto: invalid store name`.
- **Lifecycle is plugin's:** `load` runs `define` (the provider is
  built), `activate` takes it live, `Sekreto.close()` deactivates and
  unloads in reverse. Nothing is contacted by any of it — a provider
  opens nothing until its first lookup — and a provider that does hold a
  resource acquires it in `activate` and lets the scope unwind it.
- **The catalog is built-ins first, then what the caller passed.** A
  plugin naming a built-in kind replaces it: a host substituting an
  implementation, never an accident, because the four names are
  documented.

## A definition may publish more than ONE export

`providerplugin` exports exactly one value, under the key `provider`,
because a provider is all a chain needs. That is the whole of what the
helper does, and for nine of the ten shipped plugins it is enough: they
are clients for somebody else's server, and the server is where a secret
is written.

`minivault` is the first kind sekreto OWNS, and owning a store means
writing to it. So the question arrived as "does voxgig/plugin allow a
plugin to expose a programmatic API of its own?", and the answer is that
it already does, and has since its design was written: exports (plugin's
design §11) are values an instance publishes for other plugins **and for
the application**, read back as `host.exports('<ref>/<key>')`. Nothing
was added to plugin for this. What was added is a how-to on its DOCS.md
page, because the mechanism was documented for plugin-to-plugin use and
the application-facing half was not written down.

Concretely:

- `minivault`'s `define` exports `provider` (the read half, which the
  chain uses) and `vault` (the API). Both are ordinary exports and the
  host treats them identically.
- Because it publishes two, it cannot be built by `providerplugin` and
  writes its `define` out. The one thing it must reproduce is the error
  bridge: a `SekretoError` raised in `define` takes the code
  `sekreto_error` so the host hands it back unchanged.
- `vaultof(secrets)` / `minivault.VaultOf(sek, "")` is the one call that
  reads the export back. It lives in the plugin, never on `Sekreto`,
  because the core imports no plugin.
- With no store named it uses the UNQUALIFIED ALIAS, which is plugin's
  own rule: one vault in the chain resolves whatever it is called, two
  raise `plugin_export_ambiguous` rather than one winning silently.

The alternative considered and rejected was widening `providerplugin` to
take a map of extra exports. It is the same function in twenty-three
ports, and a change to it is a change to twenty-three ports plus the
corpus, to save eight lines in the one definition that needs it.

## The mini vault

A store with no server: every secret a project owns, encrypted, in one
binary file. A plugin rather than a built-in, because the built-in line
is "reads at most a local file, and needs no crypto", and this needs
AES-256-GCM and PBKDF2-HMAC-SHA256.

**Restricted keys are cryptographic, not a policy check.** The design
that makes that true:

- A **root key** per vault, random, held only by a master key's ring.
- Each secret's value key is `HMAC-SHA256(root, "skmv1:secret:" + name)`,
  so a master reaches every name including ones written later, and a
  restricted key holds a fixed set of derived keys and nothing that
  produces another.
- Each entry is addressed by `HMAC-SHA256(valuekey, "skmv1:id")`, so a
  restricted key finds its entries without the file naming the rest.
  Names are sealed under `HMAC-SHA256(root, "skmv1:names")`, which is why
  only a master can CREATE a name and a restricted `write` key can only
  overwrite what it was granted.
- Each key's ring is sealed under PBKDF2 over its own passphrase, so no
  master can read another key's ring. What `keys()` reports instead comes
  from a per-record metadata blob sealed under
  `HMAC-SHA256(root, "skmv1:meta")`, written when the master minted it.
- Every blob's AAD binds it to its place, so no ciphertext can be moved
  between key records or between names.

Three consequences are stated rather than hidden. `rotate` drops every
other key, because their rings are sealed under passphrases the rotating
process does not have. `revoke` bars the live file and not a copy
somebody took. And nothing here defends the file's INTEGRITY against a
party who can write it: restricted keys bound what a reader learns.

**A name outside the grant is a MISS, not an error.** The vault answers
as the key that opened it, which is what makes a restricted vault in
front of a broader store a workable chain. A missing vault FILE is the
opposite and raises: a vault is configured deliberately, with a key, so
its absence is a broken deployment rather than "no secrets here".

**The corpus cannot carry it yet.** `spec/sekreto.json` runs against all
twenty-three ports, so a `minivault` entry would fail the five that have
no such kind. Until the last port has it, the ports that do carry it pin
the on-disk format against `test/fixture/`: each writes one vault file
there and every one of them reads all of them. That covers the one thing
per-port tests cannot: every port can write and read its own vault
perfectly while disagreeing about where a length prefix goes. One file
per port and not one shared file, because a suite that reads only what
its own port wrote is satisfied by a serializer and a parser that share
a mistake.

## Loading is static, in every language

The calling project imports the plugins it needs and passes them to the
constructor — `plugins: [hashicorp, awssecrets]` — and a `Sekreto` can
build exactly those kinds and the four built-ins. No dynamic discovery,
no registry filled at import, no module loaded by name.

That is the same in a language with dynamic loading as in one without,
on purpose, for two reasons. The set of stores an app can reach is not
something to discover at run time. And a side effect of importing is a
thing a compiler can erase: the first typescript draft registered kinds
at import, the CLI's only import of the full set named a type, and every
kind but two failed in the integration suite while `make test` stayed
green. A list handed to a constructor cannot be erased.

Per language, the boundary the split enforces is the one the language
has:

| | plugins live in | boundary | dependency on voxgig/plugin |
|---|---|---|---|
| typescript | `typescript/plugins/`, one module per plugin, `index.ts` the full set (`allplugins`) | bundling: `src/` reaches nothing under `plugins/` | `@voxgig/plugin` from npm |
| go | `go/plugins/<kind>/`, one package per plugin, `plugins` the full set (`All()`) | linking: `sekreto/` imports no `net/http`, `crypto`, `os/exec`; an unimported package is not in the binary | `github.com/voxgig/plugin/go` from the module proxy |
| python | `python/voxgig_sekreto/plugins/`, one module per plugin, the package the full set (`ALL`, assembled on demand through a module `__getattr__` so that importing one plugin imports one) | importing: `import voxgig_sekreto` pulls in the core, the built-ins and `voxgig_plugin`, and no module under `plugins/`; one plugin pulls in itself | `voxgig-plugin` from git, until it is on PyPI |

The shared HTTP helper — bounded, redirect-refusing, proxy-ignoring —
lives under `plugins/` too (`httpjson`), because a chain of built-ins
must never link it.

## The one seam that is NOT plugin's: async lookup

**voxgig/plugin has no async surface.** `compose()` is synchronous, and
the only mention of asynchrony in the library is a comment in `Point.ts`
explaining why the fan-out modes exist at all. That is deliberate — the
§18 portability budget spans twenty languages, many with no
async/await — and it is not a gap to be filled.

sekreto's `Provider.lookup` is inherently async: seven of the fourteen
kinds are HTTP clients.

So the boundary is:

- **plugin owns** the catalog, instances, name+tag addressing,
  lifecycle, and the options each instance was declared with.
- **sekreto owns** the walk. It reads each instance's exported provider
  off the host at construction and iterates them in its own language's
  idiom.

Two things this deliberately avoids:

1. **`bail` mode cannot express first-hit here.** `bail` stops at the
   first binding that returns a value; an async lookup returns a
   Promise, which is always a value, so every chain would stop at its
   first provider whether or not it found the secret.
2. **A `chain` point would work in TypeScript and mislead nine ports.**
   `compose` builds `fn(inner, ...args)`, which composes correctly when
   the bindings are async — *in JavaScript*, because promises compose.
   Relying on that would make the canonical port pass while giving the
   other ports a construct their languages do not have.

## Errors across the boundary

A provider that refuses its own configuration — `kv: 3`, a missing
project — raises a `SekretoError` from inside `define`, and the spec
pins that message byte for byte. voxgig/plugin keeps an error that
carries a code and wraps a code-less one as `plugin_define_failed`, and
in go it can only see a code on its own `*PluginError`. So the bridge is
the same in all three ports: `providerplugin` catches a `SekretoError`
and re-raises it as a plugin error with the code `sekreto_error` and the
message as `cause`; `Sekreto` unwraps exactly that code back into a
`SekretoError`. Any other error a `define` raises is not sekreto's to
rewrite and surfaces as the host reports it, naming the instance.

The unknown-kind message tells a typo from a plugin that was not passed:
`sekreto: unknown provider kind: doppler (available: dotenv, env, file,
memory) - doppler is a sekreto plugin, not built in: pass it in the
plugins option`. Collapsing the two was the first thing that made the
split confusing to use.

## Consequences accepted

- **Port coverage gates propagation.** plugin has twenty-three ports;
  sekreto has twelve, and all twelve overlap since plugin's P6 gave zig
  a port. That port was written for zig 0.13 while this one is on 0.16,
  and one `zig build-exe` cannot mix toolchains, so plugin's zig port
  now builds on both: a comptime switch on the compiler version selects
  the managed list, the file I/O and the environment access, and its own
  CI stays on 0.13 while sekreto compiles it on 0.16. It also gained a
  consumer root (`zig/src/plugin.zig`), because zig confines a module's
  imports to its root's directory and a host cannot reach `host.zig`,
  `value.zig` and `types.zig` through three roots in one directory.
- **Zig's core cannot reach the plugins even by accident**, for the same
  reason: `src/` is the `sekreto` module's root and `plugins/` is outside
  it. The plugin value model carries numbers and strings, not pointers,
  so a definition's `define` exports the index of the provider it built
  and `Sekreto.init` reads it back; the allocator and process config
  `define` needs travel through a module-global set for the duration of
  `init` (the shape plugin's zig port uses for its error slot), and the
  port claims no thread safety across constructions. `Provider` became
  a vtable, since a tagged union of every kind is a core that links every
  kind.
- **Python's dependency is from git.** voxgig/plugin's python port was
  not packaged at all; it now carries a `pyproject.toml`, and sekreto
  declares it from git until it is on PyPI. A checkout that has not
  pip-installed it finds a sibling `plugin` checkout the way every port
  finds omni (`PLUGIN_HOME`, `tests/pluginhome.py`), and the Makefile
  fetches a shallow clone when there is none — for the tests and the
  CLI only; the library does no path search. CI therefore needs no
  checkout step for it, as it needs none for npm or the module proxy.
- **Go's `New` returns an error**, because building a chain can now
  fail in ways the old `New` could not, and the Go port ships no
  package to stay compatible with. `Options.Providers` is a list of
  specs, and a spec may carry a `Provider` already built for the custom
  case.
- **One kind is not yet in every port.** `minivault` ships in typescript
  and go. Rule 4's "the same four built-ins and the same ten plugin
  kinds in every port" held exactly because no kind was ever added after
  the split; adding one makes the set temporarily uneven, and the
  alternative — writing it twenty-three times before anyone can use it —
  is worse. The uneven set is visible in the README, in DOCS.md and in
  the propagation order below, and it costs nothing in the corpus
  because the corpus cannot name the kind until the set is even again.
- **The Go workspace needed two `replace` directives** for the phantom
  `v0.0.0` versions in `testutil/go.mod`; see AGENTS.md. Generated into
  the gitignored `go.work`, never checked in.
- **The spec did not change.** The chain groups build from `memory` and
  `file`, and the hashicorp cases fail before a socket; the conformance
  suites hand every plugin to every chain they build. What the suites
  cannot see — that the core reaches no plugin, that an unloaded kind is
  refused, and that the CONSUMER's list is right — is pinned per port by
  `lazyload.test.ts` + `plugins.test.ts`, `plugin_test.go` +
  `plugins/plugins_test.go`, and `test_plugins.py`.

  This paragraph used to claim the suites could not see **the full set
  holding every kind** either. They can. Measured in dart by dropping each
  of the ten kinds from `allplugins` in turn: every one failed conformance
  — `hashicorp` three groups, `boru`, `awssecrets`, `onepassword` and
  `doppler` two, the rest one — because `sources` and `stores` name all
  ten. The seam test for the full set is still worth keeping; it fails
  faster and names the kind. It is just not covering a blind spot.

  The consumer's list genuinely is a blind spot, and it is the one that
  bites: a CLI that passes one plugin instead of ten leaves all fourteen
  conformance groups green and fails nine integration checks.

## Propagation order

typescript (canonical) ✅ → go ✅, python ✅ → zig ✅ → javascript, ruby,
php, perl, rust, java, csharp, kotlin (plugin ports exist; the same
layout — built-ins in the core, one plugin per module or package under
`plugins/`, a full set, a `plugins` option, the `sekreto_error` bridge,
and the three seam tests).

### `minivault`, separately

typescript (canonical) ✅ → go ✅ → javascript ✅, ruby ✅, php ✅,
java ✅, csharp ✅, fsharp ✅, elixir ✅, kotlin ✅, scala ✅, clojure ✅,
zig ✅, c ✅, cpp ✅, ocaml ✅, haskell ✅, lua ✅, lean ✅, rust ✅, python ✅,
perl ✅ → dart and swift.

A port takes it when its language has AES-256-GCM and PBKDF2-HMAC-SHA256
within the dependency rule — from the standard library, from a
cryptographic library the port already links, or written small in-tree
the way go writes PBKDF2 because `crypto/pbkdf2` postdates the version it
targets. Rust took the second: `ring` arrived with rustls under
`plugins/httpjson` and carries all four primitives, so naming it in the
vault crate adds an edge to the closure rather than a crate to it. Python
took the second as well, one level down: three of the four primitives are
in `hashlib`, `hmac` and `os`, and AES-256-GCM comes through `ctypes`
from the libcrypto that `import ssl` has already loaded. Perl took none
of the three and needed a fourth: its core has SHA-256 and nothing else the
format wants, so the kind takes `CryptX` — declared the way this port
already declares `IO::Socket::SSL` for https, as a package the store needs
rather than one the library depends on, failing closed with the package to
install.

The two still to come have no answer yet, and neither is a port of
somebody else's. **Dart** resolves nothing: `pubspec.yaml` declares no
dependencies, `dart pub get` is never run, and `package:cryptography`
would be the port's first — so the way in is `dart:ffi` to the libcrypto
already under `dart:io`. **Swift** has no `Package.swift` at all, since
the port builds with `swiftc` directly; CryptoKit ships only on Apple
platforms and swift-crypto is a package, so the way in is a C binding to
the libcrypto Foundation sits on, as c, cpp, ocaml, haskell, lean and lua
already do. Both are a decision about the port's build before they are a
decision about the vault, which is why each waits for its own.

The acceptance test is `test/fixture/`: a port that reads every vault
committed there, key by key, and writes one the others read has the
format right. A `minivault` section joins `spec/sekreto.aon` when the
last port lands, and not before.
