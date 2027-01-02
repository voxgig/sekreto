# sekreto — Java

The Java port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make test                     # the conformance suite, and the plugin seam
```

`Json.java` is sekreto's own and HTTP is `java.net.http.HttpClient`
(JDK 11+), so the only thing this port depends on is
[voxgig/plugin](https://github.com/voxgig/plugin) — the provider kinds
are its definitions. There is **no Maven and no Gradle**: `javac` and
`java` over a source tree, driven from the Makefile, which is also what
makes the split below a boundary rather than a convention. Only the
conformance suite needs voxgig/omni, and only on its classpath.

The optional lookup is `tryget`, since `try` is a keyword.

## Built in, or a plugin

The core carries the chain and the four kinds that read at most a local
file: `env`, `memory`, `dotenv`, `file`. It reaches no HTTP client, no
hash function and no child process. Every other kind is a plugin under
`plugins/` — a voxgig/plugin definition the calling project passes in:

```java
Sekreto secrets = new Sekreto(new Sekreto.Options()
    .plugins(List.of(Hashicorp.PLUGIN))
    .providers(List.of(
        Map.of("kind", "env"),
        Map.of("kind", "hashicorp", "name", "prod", "addr", addr, "token", token))));

// The plugin host reads like the chain:
// secrets.host().list() -> { env=live, hashicorp$prod=live }
```

A kind that was not passed in is refused by name, with the plugin to
pass. `Plugins.ALL` is the full set, for a caller that genuinely wants
all eleven kinds — the CLI, the conformance suite — and naming it links
every one of them, which is the cost the split exists to remove.

A custom store is one call:

```java
Definition mystore = Support.providerplugin(
    "mystore", spec -> new MyStore(Support.text(spec.get("addr"))));
```

**The boundary is the one `javac` draws.** `plugins/` is a source root of its own, and
`make core` compiles `src/` with voxgig/plugin on the classpath and
nothing else, so an import of a plugin from the core does not compile.
`make check-core` then reads the compiled classes back with `jdeps` and
fails on any reference to the plugins package — or to an HTTP client, a
hash function or a child process.

## The mini vault

`plugins/com/voxgig/sekreto/plugins/Minivault.java` is a store this port
owns outright rather than a client for a server somebody else runs: every
secret, encrypted, in one binary file. It has a master key and restricted
keys, and it is the port's worked example of a definition publishing an
API beside its provider.

```java
Minivault.Vault vault = Minivault.createvault(
    new Minivault.Options().file("app.skmv").passphrase(master));
vault.set("api.token", "tok01");
vault.grant(new Minivault.Grant().key("ci").passphrase(ci)
    .names(List.of("api.token")));

Sekreto secrets = new Sekreto(new Sekreto.Options()
    .plugins(List.of(Minivault.PLUGIN))
    .providers(List.of(Map.of(
        "kind", "minivault", "file", "app.skmv",
        "vaultkey", "ci", "passphrase", ci))));

secrets.get("api.token");              // the chain reads
Minivault.vaultof(secrets).list();     // ['api.token'] — as the `ci` key sees it
```

A chain reads; writing is a deliberate act with an API of its own, so the
definition exports `vault` beside `provider` and `vaultof` reads it back
off `secrets.host()`. `javax.crypto` carries all four primitives, so
nothing here is hand-rolled. What each key may do, what the file holds,
and what the whole thing does and does not protect are in
[DOCS.md](../DOCS.md#minivault--a-local-mini-vault--plugin-minivault).

`vault.rekey(passphrase, new Minivault.RekeyOptions().iterations(n))`
changes the passphrase of the key the handle opened, master or
restricted: a fresh salt, the same id, role and grants, and every other
key and secret left as they were. The handle keeps working; the old
passphrase raises from then on. This port writes
`test/fixture/minivault-java-rekey.skmv`, its own `minivault-java.skmv`
after a `rekey` of each of its three keys, and its suite calls `rekey` on
a copy of every committed vault.

`KeyInfo` has final fields and an immutable `grants`, which is how this
port answers the defect the review round found in the canonical: a caller
handed the live permission record could flip its own `write` bit. Here
that does not compile.

Ports carrying this kind read each other's files, which
`test/MinivaultTest.java` checks against every committed vault in
`test/fixture/`, including the one this port wrote.

## Layout

| | |
|---|---|
| `src/com/voxgig/sekreto/Sekreto.java` | the facade, the chain, the name helpers, `parsedotenv`, `redact` |
| `src/com/voxgig/sekreto/Support.java` | `providerplugin` — how a kind becomes a plugin definition |
| `src/com/voxgig/sekreto/Builtins.java` | the four built-in kinds, and the names of the eleven that are not |
| `src/com/voxgig/sekreto/Addr.java` | `checkaddr`, the guard every network plugin runs first |
| `src/com/voxgig/sekreto/Json.java` | the JSON reader and writer |
| `plugins/com/voxgig/sekreto/plugins/` | the eleven plugin kinds, `Httpjson`, `Proc`, `Sigv4`, and `Plugins.ALL` |
| `plugins/com/voxgig/sekreto/plugins/Minivault.java` | the mini vault: the format, the keys, the API, the definition |
| `test/SekretoTest.java` | the conformance suite |
| `test/PluginsTest.java` | the plugin seam, which the conformance suite cannot see |
| `test/MinivaultTest.java` | the mini vault, and the committed files every port reads |
| `test/EnvTest.java` | the environment, paths, and a child's text, the same in every locale |
| `cli/Cli.java` | the app that needs a secret |

`make build` compiles those into three trees — `build/core`,
`build/plugins` and voxgig/plugin's `build/plugin` — and then assembles
`build/classes`, which is the one directory `test/integration.sh` runs
the CLI from. A lean consumer takes `build/core` and the plugin classes
it named, and nothing else.

## Notes

- **No Jackson, no Gson.** `Json.java` is a reader and a writer over plain
  Java values. `Json.parse` answers `null` for text that is not JSON: text
  behind the value, a missing comma, a body that was cut off. A literal
  `null` reads as `null` too, so `Json.isnull` is there for the distinction
  `fetchjson` needs: only the first means the store could not answer. The
  reader caps nesting at 128, because a response body arrives before any
  trust check, and `[[[[…` must not overflow the stack.
- **stdout and stderr are opened as UTF-8, not left to the platform.**
  `System.out` encodes with the default character set, and a process
  started with no `LANG` — a container, a systemd unit — gets ASCII,
  where every
  non-ASCII character in a secret or a store's reply silently becomes
  `?`. That is data loss, not a rendering quirk, and it stays invisible
  until something non-ASCII shows up. The CLI prints through its own
  `PrintStream` on `FileDescriptor.out` instead, so the output does not
  depend on how the caller was started.
- **The environment is read as UTF-8 whatever the locale.** The JVM
  decodes a variable by the locale, and with none it loses every
  character past ASCII. Where the locale is not UTF-8, the port takes
  the variable's bytes from `/proc/self/environ` instead. On a system
  without that file, a variable stays as the JVM decoded it.
- **A path is UTF-8 whatever the locale.** The JVM writes a file's name by
  the locale, and with none it refuses a name past ASCII. Where the locale
  is not UTF-8, the port gives it the bytes of the name through a `file:`
  URI. Where only the name as the JVM writes it is there, that file is read.
  A child is given UTF-8 too. With no locale the JVM has no way to hand over
  text past ASCII, so there `boru` and `secretspec` refuse to run one.

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the Java
[voxgig/omni](https://github.com/voxgig/omni) runner. Set `OMNI_HOME` if
your omni checkout is not a sibling of this repository, and `PLUGIN_HOME`
for voxgig/plugin; `make deps` fetches a shallow clone of the latter when
there is none.

The suite hands every plugin to every chain it builds, so it can never
notice a missing one. `PluginsTest` is what pins that half: the full set,
the unknown-kind message, the `sekreto_error` bridge, and the boundary
itself — read off a class loader that holds `build/core` alone, and off
the compiled class files.

What proves this port can actually *fetch* a secret is the integration
run, from the repository root:

```sh
make integration              # every port
./test/integration.sh java    # just this one
```

It starts a token-protected API and stand-in vaults, then runs this
port's CLI against them from each secret source in turn:

```sh
make build
java -cp build/classes sekreto.Cli http://127.0.0.1:8099/whoami --source hashicorp
```

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
Java is listed there.
