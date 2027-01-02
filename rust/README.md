# sekreto — Rust

The Rust port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make deps                     # fetch the crates, voxgig/plugin among them
make test                     # the conformance suite, and the plugin seam
make check-core               # what the core actually links
```

## The core, and the plugins

Four provider kinds are **built in** — `env`, `memory`, `dotenv` and
`file` — and what makes them built in is that they read at most a local
file. Everything that opens a socket, signs a request, or spawns a process
is a [voxgig/plugin](https://github.com/voxgig/plugin) definition in its
own crate under `plugins/`, and a `Sekreto` can build exactly the kinds
its constructor was handed:

```rust
use voxgig_sekreto::{Options, ProviderSpec, Sekreto};

let mut secrets = Sekreto::new(Options {
    plugins: vec![voxgig_sekreto_hashicorp::plugin()],
    providers: vec![
        ProviderSpec { values: local, ..ProviderSpec::of("memory") },
        ProviderSpec { addr, token, ..ProviderSpec::of("hashicorp") },
    ],
    ..Default::default()
})?;
```

Loading is explicit and never a side effect of importing: a list handed to
a constructor cannot be erased by a compiler, and the set of stores an app
can reach is not something to discover at run time. A kind that was not
passed in is refused with the message that names the fix.

**Cargo is the boundary, and it is checkable.** The core crate's whole
dependency list is `voxgig_plugin`; it does not name a TLS crate, and it
cannot name a plugin, because every plugin crate depends on it:

```sh
$ cargo tree -p voxgig_sekreto --edges normal
voxgig_sekreto v0.1.0
└── voxgig_plugin v0.3.0 (https://github.com/voxgig/plugin?tag=rust%2Fv0.3.0#2202a614)
```

So a consumer whose chain is `[dotenv, env]` compiles no TLS, no HTTP
client and no request signing. The one exception for cryptographic transport
has not gone away — it has moved to `plugins/httpjson`, which is where the
sockets are, and `plugins/secretspec` (a subprocess, no network) has no
TLS anywhere in its closure at all.

`plugins/httpjson/src/http.rs` speaks HTTP/1.1 over a `TcpStream`: a GET,
a status line, and a body delimited by `Content-Length`, by chunks, or by
the connection closing. https goes over **rustls**, verifying both the
server certificate and the host name, with `SEKRETO_CA_BUNDLE` adding
roots for an internal CA — which is how most private Vault deployments are
set up. std has no HTTP client and no JSON, so this port carries small
ones of both, next to each other and under `plugins/`.

`sigv4` travels with the AWS plugin, `crypto.rs` with it: the core of no
port imports a hash function.

Errors come back as `SekretoError` in a `Result`; a provider miss is
`Ok(None)`. Building a chain can also fail the host's way, so
`Sekreto::new` returns `ChainError` — `Sekreto` for sekreto's own refusals
(the spec pins those messages byte for byte) and `Plugin` for anything
else a definition raised, kept exactly as the host reported it. The cache
is a `Vec`, not a map, so redaction order is stable.

## voxgig/plugin, and omni

voxgig/plugin has no crates.io release, so Cargo takes it from git by its
release tag. `Cargo.toml` names the tag once, and every crate here
inherits it. An application that takes sekreto from git gets plugin the
same way. One that names plugin itself writes the same line:

```toml
voxgig_plugin = { git = "https://github.com/voxgig/plugin", tag = "rust/v0.3.0" }
```

Named in any other way, even by the commit the tag stands for, plugin is
built a second time, and its types do not meet sekreto's.

No checkout of plugin is read, and `$PLUGIN_HOME` means nothing to this
port. To try one that is not released yet, tell Cargo on its command line:

```sh
cargo test --workspace \
  --config 'patch."https://github.com/voxgig/plugin".voxgig_plugin.path="../../plugin/rust"'
```

That rewrites plugin's line in `Cargo.lock`, which is not to be committed.

The conformance suite is its own package, `corpus/`, which takes omni as a
git dependency pinned to omni's `rust/vX.Y.Z` release tag; Cargo fetches
it, and no shipped manifest here ever names it.

## The mini vault

`plugins/minivault/` is a store this port owns outright rather than a
client for a server somebody else runs: every secret, encrypted, in one
binary file. It has a master key and restricted keys, and it is the port's
worked example of a definition publishing an API beside its provider.

```rust
use voxgig_sekreto::{Options, ProviderSpec, Sekreto};
use voxgig_sekreto_minivault::{createvault, minivault, vaultof, GrantSpec, VaultOptions};

let vault = createvault(&VaultOptions {
    file: "app.skmv".to_string(),
    passphrase: master.clone(),
    ..Default::default()
})?;

vault.set("api.token", "tok01")?;
vault.grant(&GrantSpec {
    key: "ci".to_string(),
    passphrase: ci.clone(),
    names: vec!["api.token".to_string()],
    ..Default::default()
})?;

let secrets = Sekreto::new(Options {
    plugins: vec![minivault()],
    providers: vec![ProviderSpec {
        file: "app.skmv".to_string(),
        vaultkey: "ci".to_string(),
        passphrase: ci,
        ..ProviderSpec::of("minivault")
    }],
    ..Default::default()
})?;

secrets.get("api.token")?;              // the chain reads
vaultof(&secrets, "")?.list()?;         // the API writes
```

A chain reads; writing is a deliberate act with an API of its own, so the
definition exports `vault` beside `provider` and `vaultof` reads it back
off the chain's host. **Both cross as `Value::Opaque`** — voxgig/plugin's
escape hatch for a client the library never inspects, which is what
`providerplugin` already does for the provider. Most ports park the handle
in a slot table and export an index, because their value model carries
only numbers and strings; rust puts the handle itself in.

`VaultKeyInfo` is a plain value, so the defect the review round found in
the canonical — a caller flipping its own `write` bit on the record it was
handed — changes a copy and nothing the vault reads.

`vault.rekey(passphrase, &RekeyOptions { iterations })` changes the
passphrase of the key the handle opened, master or restricted: a fresh
salt, the same id, role and grants, and every other key and secret left
as they were. An `iterations` of zero keeps the key's current count. The
handle keeps working; the old passphrase raises from then on. This port
writes `test/fixture/minivault-rs-rekey.skmv`, its own `minivault-rs.skmv`
after a `rekey` of each of its three keys, with
`plugins/minivault/examples/rekeyfixture.rs`, and its suite calls `rekey`
on a copy of every committed vault.

**Where the crypto comes from, and why it is not a new dependency.**
`ring` has been in `Cargo.lock` since TLS arrived: `plugins/httpjson`
takes rustls with its `ring` feature, and ring is rustls's crypto
provider. Naming it in this crate adds an edge to something already in the
closure rather than a crate to it — and a consumer that takes this kind
and no HTTPS one pays for ring alone, not for rustls, which is what the
split is for. It carries all four primitives the format is built from:
AES-256-GCM, PBKDF2-HMAC-SHA256, HMAC-SHA256 and the entropy under them.

The in-tree SHA-256 and HMAC in `plugins/aws/src/crypto.rs` stay where
they are, which reads as a contradiction and is not one: the dependency
rule used to confine the exception to cryptographic *transport*, and now
covers cryptography, because a block cipher protecting secrets **at rest**
has properties no known-answer vector can check. Those two work, a SigV4
signature is a chain of them so one wrong bit fails the published vectors
loudly, and rewriting them buys nothing.

Ports carrying this kind read each other's files, which
`plugins/minivault/tests/minivault.rs` checks against every committed
vault in `test/fixture/`, including the one this port wrote:

```sh
make vaulttest                                    # all of it
make vaulttest CASE=two_handles                   # one case
```

## Layout

| | |
|---|---|
| `src/sekreto.rs` | the facade, the name helpers, `parsedotenv`, `redact` |
| `src/providers.rs` | `Provider`, `ProviderSpec`, the four built-ins, `providerplugin` |
| `src/addr.rs` | `checkaddr` — pure, so it stays in the core |
| `plugins/httpjson/` | the HTTP/1.1 client and the JSON reader — and the TLS |
| `plugins/<kind>/` | one crate per plugin kind; `aws` carries `sigv4` |
| `plugins/minivault/` | the mini vault: `format.rs` is the SKMV bytes, `lib.rs` the key model |
| `plugins/all/` | the full set, and the CLI that needs it |
| `tests/plugin.rs` | the plugin seam, from the core's side |
| `plugins/all/tests/plugins.rs` | the plugin seam, from the plugins' side |
| `corpus/tests/sekreto.rs` | the conformance suite |

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the Rust
[voxgig/omni](https://github.com/voxgig/omni) runner, pinned by tag; no
checkout is needed. It hands **every** plugin to every chain it builds, so
it can never notice a missing one — which is exactly why the two seam
suites preceding this exist.

That suite proves this port computes the same answers as the others. What
proves it can actually *fetch* a secret is the integration run, from the
repository root:

```sh
make integration              # every port
./test/integration.sh rust    # just this one
```

It starts a token-protected API and stand-in HashiCorp and boru vaults,
then runs this port's CLI against them from each secret source in turn:

```sh
make build
target/release/sekreto-cli http://127.0.0.1:8099/whoami --source hashicorp
```

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
Rust is listed there.
