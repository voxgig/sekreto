# Working in this repository

sekreto is one library written twenty-three times. The rules below exist
so those twenty-three stay one.

## The three that matter

1. **TypeScript is canonical.** `typescript/src/Sekreto.ts`,
   `typescript/src/provider/` and `typescript/plugins/` define the
   behaviour. Every other port is a translation of them. Change canonical
   first, then propagate.

2. **`spec/sekreto.aon` is the contract.** It runs against every port. A
   port that disagrees with the spec is the thing that is wrong — not the
   spec. Changing the spec means changing twenty-three ports, so change it
   deliberately.

   The cases live in `spec/def/*.aon`; `spec/sekreto.json` is **generated**
   from them by `make spec` and committed so that no port needs a Node
   toolchain to run its tests. Never hand-edit the JSON — edit the aontu,
   run `make spec`, commit both. CI's `spec-freshness` job rebuilds and
   fails on any drift.

3. **No third-party dependencies, with one narrow exception — and one
   Voxgig dependency.** (`tools/` is
   build machinery, not a port — it depends on `@voxgig/model`, and nothing
   at test time ever reaches it.) Where a
   standard library is missing something, the port carries a small one of
   its own: JSON in Java and Rust (C# uses the BCL's), HTTP in Rust. That is
   the cost of the rule and it is worth paying.

   The Voxgig dependency is [voxgig/plugin](https://github.com/voxgig/plugin),
   which itself takes nothing: a port that has adopted the plugin
   architecture (rule 4) depends on plugin's port of its language, the
   way that language takes a dependency — npm for typescript, the module
   proxy for go, git at a release tag for python and rust until they are
   on PyPI and crates.io. The other eighteen
   take a CHECKOUT, found where omni is found or fetched by `make deps`,
   because their language has no registry entry to resolve: zig names it
   on the command line as the module `plugin`, c, cpp, ocaml, haskell and
   lean compile it into their own `build/`, and the rest put it on a
   path. Needed by the library itself, not only the tests — which is why
   CI checks it out beside omni and sets `PLUGIN_HOME`, rather than
   leaving each port to clone it. That is the whole list. voxgig/omni is not on it: it drives the tests and no shipped
   manifest may name it (`tools/omni_isolation.py` proves that).

   The exception is **cryptography**, and it is a principle rather than a
   list. Where a port's standard library has TLS, it uses it. Where it
   does not, it binds the platform's audited TLS library — the same one
   that language's own ecosystem binds. Hand-rolling TLS in a secrets
   library would be far worse than depending on an audited
   implementation, and no community these ports live in does otherwise.

   **This used to say cryptographic TRANSPORT**, and the narrower reading
   is why `rust/plugins/aws/src/crypto.rs`, `cpp/plugins/Crypto.hpp`,
   `ocaml/plugins/crypto.ml` and their siblings carry SHA-256 and
   HMAC-SHA256 in-tree beside a linked libcrypto that already has both.
   That was affordable: SigV4 is a signature, its correctness is settled
   by known-answer vectors, and a wrong bit fails loudly at the first one.

   The mini vault is where it stopped being affordable. It needs
   AES-256-GCM to protect secrets **at rest**, and a block cipher has
   properties no vector can check: a table-driven AES passes every
   known-answer test in the world and still hands its key to anyone who
   can time a cache. The rationale in the paragraph above — that
   hand-rolling is far worse than depending on an audited implementation
   — was always an argument about cryptography rather than about
   transport, so the rule now says what the rationale says.

   So: a port takes its AES-256-GCM, PBKDF2-HMAC-SHA256, HMAC-SHA256 and
   SHA-256 from its standard library where it has them, and otherwise
   from the audited library it already links for TLS. Reaching for
   libcrypto's `EVP_*` is now correct in the six ports that link it, and
   the in-tree SigV4 digests stay where they are: they work, they are
   pinned by vectors, and rewriting them buys nothing.

   What does NOT widen: a port still takes no new package for this. If a
   language has neither an audited implementation in its standard library
   nor one already linked, it does not get the mini vault yet — see
   `docs/design/plugin-providers.md` for which ports those are and why
   the kind set is uneven.

   Rust is the instance you can already read: `rustls`, plus `webpki-roots`
   for the trust anchors, because rustls deliberately ships no root set and
   something has to supply one. (Perl is a quieter one: its HTTPS needs
   `IO::Socket::SSL`, which is not core — `HTTP::Tiny` picks it up when
   present, so nothing declares it, and a machine without it has a Perl
   port that cannot reach a real vault.)

   The exception is that narrow. Everything else a standard library lacks
   is still written in-tree — JSON, HTTP framing, PEM, base64, all of which
   these ports carry rather than taking a package. If you think you need a
   dependency for one of those, the answer is a small in-tree
   implementation.

   A binding that connects without **verifying** is worse than no TLS,
   because it looks like it works: verify the chain, verify the hostname
   (a separate step, and the one people forget), send SNI, and honour
   `SEKRETO_CA_BUNDLE` for extra roots. `test/realstores.sh` proves it both
   ways — the Azure emulator must be refused without its certificate and
   accepted with it. See `docs/design/more-ports.md`.

4. **Four kinds are built in; everything else is a plugin, in the port's
   `plugins/` folder, loaded statically by the calling project.** What
   makes a kind built in is that it reads at most a local file: `env`,
   `memory`, `dotenv`, `file`. Every kind that opens a socket, signs a
   request, spawns a process or needs crypto — the vault clients, the
   cloud stores, the two CLIs, `sigv4`, and `minivault` — is a
   voxgig/plugin definition under `plugins/`, and a `Sekreto` can build
   only the kinds its constructor was handed. The same four built-ins
   and the same ten store clients in every port; only the loading
   mechanism follows the language.

   **`minivault` is the eleventh kind and the one exception to that,
   deliberately.** Twenty-one ports ship it; dart and swift follow, and
   both are waiting on rule 3 — neither has a stdlib AEAD, nor one
   already linked, nor a manifest to declare a package in. **Dart**
   resolves nothing at all: `pubspec.yaml` declares no dependencies and
   `dart pub get` is never run, so the answer is `dart:ffi` to the
   libcrypto under `dart:io`, not a first pub package. **Swift** has no
   `Package.swift` — the port builds with `swiftc` — so the answer is a
   C binding to the libcrypto Foundation already sits on, not swift-crypto
   (CryptoKit is Apple-only). Neither is a port of somebody else's work,
   which is why neither is started on the back of the ports that have
   landed. It is the first kind sekreto owns rather than a client for
   somebody else's server, so it is also the first that is WRITTEN to:
   its definition publishes two exports, `provider` for the chain and
   `vault` for the programmatic API, which is why it writes its `define`
   out instead of calling `providerplugin`. Writing `define` by hand
   means reproducing the `sekreto_error` bridge, and nothing else.

   A `minivault` case cannot go in `spec/sekreto.json` until the last
   port has the kind — the spec runs against all twenty-three. Until
   then `test/fixture/` is what pins the on-disk format: ONE VAULT FILE
   PER WRITING PORT, and every port's suite reads ALL of them, by
   scanning the directory rather than by a list somebody has to edit. A
   port that reads every file there key by key, and writes one the
   others read, has the format right. Every port can write and read its
   own vault perfectly while disagreeing with every other about where a
   length prefix goes, and only the fixtures see that.

   The rules that keep it true:

   - **The core imports no plugin, in any form.** Not the module, not
     the full set, not a type that the compiler would erase anyway. In
     Go that is a linking boundary (`sekreto/` imports no `net/http`,
     `crypto` or `os/exec`); in TypeScript a bundling one (nothing under
     `src/` reaches `plugins/`); in Python it decides what
     `import voxgig_sekreto` pulls in. `lazyload.test.ts`,
     `plugin_test.go` and `test_plugins.py` each pin their half.
   - **Loading is explicit, never a side effect of importing.** An
     earlier shape registered kinds at import into a module-global
     registry; the CLI's only import of the full set named a type,
     TypeScript erased it, and every kind but two failed in the
     integration suite while `make test` stayed green. A list handed to
     the constructor cannot be erased.
   - **A `SekretoError` crosses the plugin boundary under the code
     `sekreto_error`** and comes back out as itself. The spec pins those
     messages byte for byte, and voxgig/plugin wraps a code-less error
     raised in `define` as `plugin_define_failed`. `providerplugin` puts
     the code on; `Sekreto` takes it off. Do not catch and rewrap
     anywhere else.
   - **All twenty-three ports have adopted it.** There is no `kind`
     switch left anywhere, and a new port takes the architecture from
     its first commit rather than adding a switch to convert later.
     What each port owes, and how each language draws the boundary, is
     [`docs/design/plugin-providers.md`](./docs/design/plugin-providers.md).
   - **A NAME LIST IS NOT A BOUNDARY CHECK.** Every port proves its core
     reaches no plugin, and the proofs that failed all failed the same
     way: they enumerated what was forbidden. On Linux swift's core
     opened a socket and spawned a process through Glibc, naming nothing
     on the list; C's did the same through a bare declaration; elixir's
     reached four socket modules OTP spells differently; haskell's ran a
     child through `execl`, a family the list stopped one short of; and
     lean's spawned one through `lean_io_process_spawn`, which is Lean's
     OWN runtime binding and so slipped past a check that skipped
     `lean_*`. Each was found by an audit, not by the suite. Prove it
     from the built artifact, match EXACT symbol names rather than
     substrings, prefer an allowlist to a denylist, and give the check a
     CONTROL that fails it when it read nothing — an empty intersection
     is not a pass.
   - **In zig the core cannot reach the plugins even by mistake.** A
     module's imports are confined to its root's directory; `sekreto` is
     rooted at `zig/src/sekreto.zig`, `zig/plugins/` is outside it, and
     the compiler refuses the import. What the compiler cannot see —
     the HTTP client, crypto, a child process — `make check-core` greps
     for. The plugin host cannot carry a pointer, so a definition's
     `define` exports the INDEX of the provider it built and
     `Sekreto.init` reads it back; the allocator and process config it
     needs travel through a module-global set for the duration of
     `init`, the same shape plugin's own zig port uses for its error
     slot, and neither claims thread safety.

   Deferring a builtin (`nodemod`) is not the same thing and does not
   replace it: deferring stops a Node module being EVALUATED at import,
   which is what lets the core's `dotenv` and `file` load `node:fs` at
   first lookup rather than at import. It does not remove code from a
   build; the split does that.

5. **Two ways to read, and they are not interchangeable.** `get` is
   transparent — the chain answers and the caller never learns which store
   did. `getfrom` is directed — one named store answers, or nothing. Adding
   a method to one half means adding its twin to the other.

## Both suites, every time

```sh
make test         # every port computes the same answers
make integration  # every port can actually fetch a secret and use it
make all          # both — run this before pushing
```

`make test` alone is not enough. It proves the pure functions and the
chain logic; it says nothing about whether a port can open a socket, speak
the vault protocol and come back with a secret. `test/integration.sh` is
what proves that, and it is the suite most likely to catch a real bug.

Run one port with `make test-go`, or one group with the `RUN-SOME:` line
at the top of each port's test file.

### And a third, when you have docker

```sh
make realstores   # the same CLIs against the REAL vaults, in containers
```

`test/integration.sh` runs against mocks, and a mock is a *claim* — "this
is what the real server does" — written by the same people who wrote the
client. `test/realstores.sh` checks the claim against HashiCorp Vault,
LocalStack, self-hosted Infisical, a Key Vault emulator and a real boru.

It is not part of `make all`: it needs docker, pulls images, and takes
minutes. CI runs it weekly and on demand
(`.github/workflows/real-stores.yml`), and a failure there means either a
port has a bug the mocks do not model or a mock has drifted from the
server it imitates.

It has already found both kinds. Read `docs/design/real-stores.md` before
changing it — in particular for which services are the vendor's own
server, which are emulators, and why AWS signing is still guarded by the
mock rather than by LocalStack.

Both suites share `test/checks.sh`: what a check is, how a port's CLI is
invoked, and what counts as a leak are defined once, because two suites
that disagree about what passing means are worse than one.

## Adding a port

A port is complete when it has all four:

- the library — the equivalent of `Sekreto`, the four built-in kinds in
  its core, and the ten store-client plugin kinds in its `plugins/`
  folder where voxgig/plugin has its language (the `kind` switch over
  all fourteen where it does not yet). `minivault` is the eleventh
  plugin kind and is not required yet; take it when the language has
  AES-256-GCM and PBKDF2-HMAC-SHA256 within rule 3, and prove it against
  every vault in `test/fixture/`
- a conformance suite running `spec/sekreto.json` through that language's
  voxgig/omni runner, covering all fifteen groups
- a CLI at the path `test/integration.sh` expects, printing exactly
  `{"ok":true,"lang":"<lang>","source":"<source>","caller":"<lang>"}`
- `build`, `test`, `clean` and `inspect` targets in its `Makefile`

Then add it to `LANGS` in the top-level `Makefile` and to the two case
statements in `test/integration.sh`.

### Things that have bitten every port so far

- **Field order in the CLI's output.** Ports that print from a map get the
  language's key order, not the spec's: Go's `encoding/json` sorts keys,
  Perl hashes are unordered, Java's `HashMap` is neither. Print from an
  ordered structure, or assemble the line field by field.
- **THE BYTES ARE THE CONTRACT, AND THE LOCALE IS NOT A CONFIGURATION.**
  Printing the right *characters* is not enough: every port must print the
  same *bytes*, and it must do so however the process was started.
  Measured across all of them, nine disagreed. Three chose different
  escapes — Go's `encoding/json` escapes `<`, `>` and `&` unless
  `SetEscapeHTML(false)`; PHP's `json_encode` escapes `/` and every
  non-ASCII character without `JSON_UNESCAPED_SLASHES |
  JSON_UNESCAPED_UNICODE`; Python's `json.dumps` escapes non-ASCII unless
  `ensure_ascii=False`. Six more were not writer faults at all but
  *output encoding*: the four JVM ports turned every non-ASCII character
  into `?`, haskell died with `commitBuffer: invalid argument`, and
  elixir emitted a raw latin1 byte and Erlang's `\x{2603}` notation, which
  is neither JSON nor UTF-8. All of those come from the platform default,
  so `LC_ALL=C.UTF-8` hides five of the six — which is why the check runs
  under `env -i` with no locale at all. Each port now forces UTF-8 on its
  own streams. `check_escapes` in `test/checks.sh` compares the whole
  line across every port; the corpus cannot, because no spec entry takes
  a writer as its subject and a chain never prints.
- **A writer's output is what LEAVES the process.** `WriteJSON`,
  `writejson` and their siblings are for a request body, a returned
  secret, the CLI's line. A marshal whose bytes are parsed again without
  ever being emitted — `SpecOf` and `OptionsOf` in the go port — needs no
  such care, and saying so where it happens stops the next reader
  "fixing" it.
- **Booleans.** `validname` returns whatever the language calls true. The
  spec says JSON `true`, so adapt in the *test*, not by making the library
  hand back JSON booleans.
- **Cache ordering.** `redact` walks the resolved values. If the cache is a
  hash map with randomised iteration, redaction output varies between runs.
  Go and Rust keep insertion order explicitly for this reason.
- **A missing `.env` is not an error.** It means "no secrets here". A port
  that raises there breaks every chain on a machine without one.
- **A miss and a failure are different.** 404 from HashiCorp, and boru's
  "no alias named", mean *this store does not hold it* — the chain carries
  on. A locked vault, a wrong passphrase or an unreachable host means *this
  store could not answer* — that must raise. Getting this backwards makes a
  chain silently fall through to a weaker store, which is the worst failure
  mode the library has.
- **Naming a store that does not exist raises, even from `tryfrom`.** `try`
  already means "may not have it"; letting it also mean "may not exist"
  swallows typos.
- **Store names come from `describe()`.** The default is everything before
  the first `:`, so a new provider gets a sensible store name for free —
  but it means `describe()` must keep leading with the kind. A spec'd
  store's name is decided before the provider exists — `name` or `kind`
  — and is also the plugin instance's tag, so it has to be a valid one.
- **A Go workspace does not resolve a phantom version.** `testutil/go.mod`
  used to require omni and the library at `v0.0.0`, reached through a
  generated `go.work`, and `use` alone does not stop the module-graph
  loader fetching a go.mod at that version. It went unnoticed while the
  graph held only workspace modules; requiring voxgig/plugin from the
  proxy made every workspace-mode build fail on omni. The suite now
  requires omni by its release tag and replaces the library with a path
  relative to its own go.mod, and there is no workspace to get wrong.

## voxgig/omni

The conformance suites run through [voxgig/omni](https://github.com/voxgig/omni)'s
runner, one port each. Only the *test* depends on omni — the library and
CLI never do, and `tools/omni_isolation.py` proves it (omni register 4.13).
Each port takes the runner the way omni publishes it for that language
(omni `DOCS.md` §8.3):

| ports | how omni arrives | wiring |
|---|---|---|
| typescript, javascript | npm: `@voxgig/omni`, `@voxgig/omni-js`, as a **devDependency** — omni's isolation device for Node, since npm never installs one transitively | `npm install`, nothing else |
| go | the module proxy, by omni's `go/vX.Y.Z` release tag | `testutil/go.mod` requires the tag and replaces the library with `../`; no `go.work` |
| rust | a git dependency pinned to omni's `rust/vX.Y.Z` tag, fetched by Cargo | `corpus/Cargo.toml`; no vendor link |
| python, ruby, php, perl, java, csharp, zig, kotlin | a **checkout** — omni publishes nothing for these runners | `$OMNI_HOME`, then `../../omni`, `../../../omni`, `/workspace/omni`, `/home/user/omni`, the first with `spec/fib.json`; C# passes `-p:OmniPath=`, Java puts it on the classpath, both gitignored |

Bumping omni is therefore three edits — the two npm ranges, the Go tag,
the Rust tag — and, for the checkout ports, whatever CI checks out.

**The spec declares omni format version 1** (`OMNI: version: 1` in
`spec/sekreto.aon`), which turns on strict entry validation in every
runner: an unknown entry field, more than one of `in`/`args`/`ctx`, `err`
beside `out` and an empty set all fail instead of passing silently.
`make spec` and `make spec-check` also unify every source with omni's
spec-format shape (`spec/def/omni-spec.aon`, a verbatim copy, like
`tools/build-spec.js` and `tools/check-spec-shape.js`; resync them from
omni, never edit them here) and prove the shape can go red.

## The API server and the vaults

`test/integration.sh` stands up:

- `api/server.js` — Fastify, and the only thing it does is refuse any
  request without the right bearer token
- `test/mockhashicorp.js` — HashiCorp Vault, enough of it: KV v2 and v1,
  namespace enforcement, kubernetes/approle logins. Vault publishes its
  wire protocol, so imitating it is legitimate: the provider talks to this
  exactly as it would to a real Vault.
- `test/mockaws.js`, `test/mockgcp.js`, `test/mockazure.js`,
  `test/mockonepassword.js`, `test/mockdoppler.js`,
  `test/mockinfisical.js` — the other published wire protocols, same
  justification. The AWS mock re-derives every request's SigV4 signature
  and refuses mismatches, so wrong signing fails here the way it would
  against real AWS.
- a **real boru vault**, built by running `boru vault init` and
  `boru vault add` against the actual binary, found via `$BORU` or `PATH`
  — read through the CLI, and also over `boru vault serve` (its provision
  wire protocol) with a capability token from `vault grant`.
- a **mini vault**, written by `test/minivaultinit.js` through the
  canonical port. There is no server and no mock here, because the store
  IS the file: what the run proves is that a vault one port wrote is one
  another port reads, through the CLI. The three checks are the master
  key, a restricted key granted `api.token`, and a wrong passphrase that
  must RAISE — a vault that misses on a bad passphrase sends the chain to
  a weaker store. Ports without the kind are skipped by name;
  `MINIVAULT_LANGS` in `test/checks.sh` is that list, and it goes away
  when the last port takes the kind.

Neither suite will start a server on a port something else already holds.
`waitport` alone cannot tell a mock that bound from a squatter that was
already there — the mock dies in milliseconds while the squatter answers
the probe instantly — so the port is claimed first. A developer's own
`vault server -dev` on 8200 is exactly the case: without the guard every
HashiCorp check silently tests the wrong server.

**Neither is there a SecretSpec mock**, for the same reason and with the
same consequence: `secretspec` is read through its own CLI, so the thing
under test is whether a port reads what that program prints and tells its
two failure shapes apart. SecretSpec words both of them as "not found" —
`Secret 'API_TOKEN' not found` is a miss, `Provider backend 'keyring' not
found` is a store that could not answer — so a port that matches loosely
passes the easy check and silently falls through to a weaker store on the
hard one. `test/integration.sh` checks both, against the real binary,
found via `$SECRETSPEC` or `PATH`, and skips them when it is absent.

**There is still no boru mock, and there should not be one.** boru's wire
protocol ships inside the same binary the CLI does, so both boru paths are
exercised against the real thing; a mock would test the imitation. When
the binary is absent the boru checks are skipped, and the run says so. A
skipped check is honest; a faked one is not.

One boru boundary stays deliberate: the provider speaks `vault serve`
(the provision endpoint, built to hand a value back under capability
tokens) and never `vault proxy` or `vault mcp` — those are a credential
*broker*, built precisely so that a caller never receives the credential.
Read `design/VAULT-WIRE-PROTOCOL.0.md` in boru-lang/boru for the line
between the two.

## Release and publish

Twenty-three ports, **two of which publish a package**:

| port | package | tag |
| --- | --- | --- |
| `typescript/` | npm `@voxgig/sekreto` | `typescript/v<version>` |
| `javascript/` | npm `@voxgig/sekreto-js` | `javascript/v<version>` |

The other twenty-one (python, ruby, php, perl, go, rust, java, csharp,
zig, kotlin, scala, clojure, swift, dart, elixir, cpp, c, lua, ocaml,
haskell, lean) ship no package and have no publish flow yet — they are
consumed from this repository.

### Releasing

**Actions → release → Run workflow**, on `main`, choosing the `port`. Or push
a matching tag. The version comes from that port's own manifest, so **bump it
first in a reviewed PR**, then dispatch.

### `release.yml` is the only file that can publish, and it has three jobs

npm registers a trusted publisher against one owner, one repo, and a single
workflow **filename**, so the tag has to live in the same file as the publish.
They cannot be split across two files: a ref pushed with `GITHUB_TOKEN` starts
no further workflow run, so "tag in A, publish on the tag" publishes nothing,
silently. An unregistered workflow's OIDC token is refused as **404, not
403**, which reads as "the package does not exist".

Within that one file the work is split three ways, and the split is the
security shape of the file rather than tidiness:

| job | holds | runs |
| --- | --- | --- |
| `build` | `contents: read` | install, build, tests, packaging checks — all project code and every dependency lifecycle script. Uploads the tarball. |
| `publish` | `id-token: write`, `contents: read` | downloads that tarball and publishes it. **No checkout at all.** |
| `tag` | `contents: write` | git, and nothing else. |

The `publish` job's `contents: read` is belt-and-braces: it never checks out,
so nothing there reads the repository, and the grant could be dropped. It is
listed because a permissions table that omits a grant is worse than no table —
anyone auditing the OIDC isolation from it would conclude the job holds no
repository credential at all.

`id-token: write` is a **job-level** grant: it puts the OIDC request URL and
token in the environment of every process in the job, so a compromised
`postinstall` during `npm install` could mint a publish credential. Hence the
publish job never checks out the repository and never runs project code.

### Irreversible

**npm never allows republishing a version.** If a run publishes and then fails
before tagging, re-dispatch: the registry check skips the completed publish
and retries the tag. Never publish locally over a token — that bypasses OIDC
and its provenance attestation entirely.

The fullest write-up of this design is `voxgig/apidef`'s
`docs/how-to/release-and-tag.md`; the three-job shape here matches
`voxgig/omni`'s.


## Prose follows STYLE-GUIDE.md

[`STYLE-GUIDE.md`](STYLE-GUIDE.md) is normative for the reader-facing pages:
the root `README.md` and `DOCS.md`, and every port's `README.md` — 25 pages.
Two gates enforce it and both run in CI (`.github/workflows/docs.yml`) and
under `make test`:

| Gate | Checks |
|---|---|
| `vale --minAlertLevel=error $(python3 tools/check_prose.py --files)` | Google's rules plus the banned list, at the levels in `.vale.ini` |
| `python3 tools/check_prose.py` | the banned list across line wraps, em-dash spacing and ration, first person, no emoji, no citations of a working document, resolving relative links, a complete page set |

`make scan-prose` runs both (Vale where installed). The banned list is
`.vale/styles/config/vocabularies/Sekreto/reject.txt`, read by both gates.
The page set is the configuration block at the top of
`tools/check_prose.py`: a new port's `README.md` is picked up by directory,
and any other new page must be reachable from that block or neither gate
reads it.

Three things trip agents most often: a page must not name or link
`AGENTS.md` or `docs/design/*` (state the fact instead —
those are plans, arguments and reviews, and the spec under `spec/` is what
a page cites); the em dash is spaced (` — `) and rationed to one aside per
line; and a word Vale's dictionary does not know goes into `accept.txt` one
entry at a time, never as a suffix pattern.

## Style

Match the surrounding code. Across ports that means: lowercase function
names in the dynamic languages, the language's own convention in the
compiled ones; comments that say *why*, not *what*; and constants on the
left of a comparison (`404 == status`), which is the house style
throughout voxgig.

## Source code comments

Follow [COMMENT-POLICY.md](COMMENT-POLICY.md): comments are sparse and terse,
only for intricate or surprising code. Names carry intent; documents carry
requirements. Run `make comments comments-test` after editing source.

Durable implementation rationale is in [COMMENT-NOTES.md](COMMENT-NOTES.md).
