# sekreto — F#

The F# port of [sekreto](../README.md): one interface for secrets,
wherever they live.

```sh
make test                     # the conformance suite, the seam, and the port's own cases
make test-plugins             # the plugin seam alone
make check-core               # the core names no type that only a plugin needs
make check-trim               # a trimmed program carries the plugin it names, and no other
```

.NET 8, and no package references. HTTP, JSON, and the cryptography are
part of .NET, and `FSharp.Core`, the library that every F# program
needs, comes with the SDK.

The one dependency is the F# port of
[voxgig/plugin](https://github.com/voxgig/plugin). It is on no package
registry, so it comes from a checkout: `make` looks in `PLUGIN_HOME`,
then in the usual places, and passes the path as `-p:PluginPath=`, so
that no project file holds a path of one machine. `make deps` fetches a
shallow clone when there is none.

## Use

```fsharp
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins

let secrets =
    Sekreto
        { SekretoOptions.Default with
            Plugins = [ Hashicorp.plugin ]
            Providers =
                [ Spec(Json.map [ "kind", "env" ])
                  Spec(Json.map [ "kind", "dotenv"; "file", ".env" ])
                  Spec(Json.map [ "kind", "hashicorp"; "addr", vaultaddr; "token", vaulttoken ]) ] }

secrets.Get "api.token" // "tok01", from the first provider that has it
secrets.GetFrom("hashicorp", "api.token") // "tok01", from one named store
secrets.TryGet "no.such.secret" // None
secrets.Redact "Bearer tok01" // "Bearer [redacted]"
secrets.Close()
```

A spec is data as voxgig/plugin has it, a `Dictionary<string, obj>`.
`Json.map` makes one, and `Json.parse` reads one from text.

**Loading is a list handed to the constructor.** To open a namespace
loads nothing, and a kind that was not passed in is refused with a
message that names the fix. `Plugins.all` is every plugin at once, for a
program whose chain is decided at run time. The command-line tool is one.

A provider is a record of two functions. One that is there already goes
into the chain as `Live`, and `providerplugin` makes a kind of your own
that a spec can name:

```fsharp
let mine (spec: ProviderSpec) : Provider =
    { Lookup = fun name -> if "db.pass" = name then Some "hunter2" else None
      Describe = fun () -> "mine" }

let secrets =
    Sekreto
        { SekretoOptions.Default with
            Plugins = [ Providers.providerplugin "own" mine ]
            Providers = [ Live(mine (Json.map [])); Spec(Json.map [ "kind", "own" ]) ] }

secrets.Stores() // ["mine"; "own"]
secrets.GetFrom("own", "db.pass") // "hunter2"
```

`Refuse` is asked before every HTTP request that a plugin sends. `None`
lets it go, and an exception refuses it. See
[Refusing a request](../DOCS.md#refusing-a-request).

## The mini vault

`plugins/MiniVault.fs` is a store that this port owns outright, rather
than a client for a server that somebody runs: every secret, encrypted,
in one binary file. It has a master key and restricted keys.

```fsharp
let vault =
    MiniVault.createvault
        { VaultOptions.Default with
            File = "app.skmv"
            Passphrase = master }

vault.Set("api.token", "tok01")

vault.Grant
    { GrantSpec.Default with
        Key = "ci"
        Passphrase = ci
        Names = [ "api.token" ] }

let secrets =
    Sekreto
        { SekretoOptions.Default with
            Plugins = [ MiniVault.plugin ]
            Providers =
                [ Spec(Json.map [ "kind", "minivault"; "file", "app.skmv"; "vaultkey", "ci"; "passphrase", ci ]) ] }

secrets.Get "api.token" // "tok01"
(MiniVault.vaultof secrets None).List() // ["api.token"], as the `ci` key has it
```

A chain only reads. To write, take the vault itself: the plugin exports
it beside the provider, and `vaultof` reads it back off the chain. What
each key may do, what the file holds, and what the whole thing does and
does not protect are in
[DOCS.md](../DOCS.md#minivault--a-local-mini-vault--plugin-minivault).

`vault.Rekey(passphrase, iterations = n)` puts the key that the handle
opened under another passphrase. Without `iterations`, or with 0, the
key keeps its count. It is an `int`, as `GrantSpec.Iterations` is, so a
count past 2147483647 cannot be asked for.

`KeyInfo` is a record that nobody can change, so a caller who was handed
one cannot give a key more than it has.

Ports that carry this kind read each other's files. This port writes
`test/fixture/minivault-fs.skmv`, and `minivault-fs-rekey.skmv` is the
same vault after a `Rekey` of each of its three keys. `test/Vault.fs`
reads every committed vault, and calls `Set` and `Rekey` on a copy of
each.

## Two assemblies, and why

Four kinds are built in — `env`, `memory`, `dotenv`, and `file` —
because they read at most a local file. Every kind that opens a socket,
signs a request, runs a program, or encrypts is a plugin, in an assembly
of its own.

The boundary is the project graph: `plugins/SekretoPlugins.fsproj`
references `src/Sekreto.fsproj`, and a reference back is a cycle that
the build refuses. To see what the core itself reaches for takes more
than its list of referenced assemblies. An F# assembly references
`netstandard`, which stands for every type of the platform. So
`make check-core` reads each type that the compiled core names, and then
those of the plugins' assembly, to show that it would have seen one.

The eleven plugins share one assembly, and a program that passes one of
them carries them all until it is published trimmed. `make check-trim`
publishes a program that names `Hashicorp.plugin` alone, runs it, and
looks for the others.

## Layout

| | |
|---|---|
| `src/Names.fs`, `src/Dotenv.fs`, `src/Addr.fs` | the names, the `.env` reader, and the address check |
| `src/Providers.fs` | the four built-in kinds, and `providerplugin` |
| `src/Sekreto.fs` | `Redact`, `SekretoOptions`, and the chain |
| `src/Support.fs` | the error, the provider, and how a spec is read |
| `plugins/*.fs` | the plugins, one file each, but for the two of AWS in `Aws.fs` |
| `plugins/Http.fs`, `plugins/Child.fs`, `plugins/Token.fs` | what they share: a request, a child process, and a token with an end |
| `plugins/Sigv4.fs` | the signing of a request to AWS |
| `plugins/Skmv.fs`, `plugins/MiniVault.fs` | the vault file, and the mini vault |
| `plugins/Plugins.fs` | `Plugins.all` |
| `cli/Program.fs` | the app that needs a secret |
| `test/Corpus.fs` | the conformance suite |
| `test/Seam.fs` | the plugin seam, which the conformance suite cannot see |
| `test/Core.fs`, `test/Stores.fs`, `test/Transport.fs`, `test/Vault.fs` | the port's own cases |
| `trim/Program.fs` | the program that `make check-trim` publishes |

F# compiles a file against the files before it, so each project lists its
sources in order.

## Testing

The conformance suite runs [`spec/sekreto.json`](../spec/sekreto.json) —
the same file every port runs — through the F#
[voxgig/omni](https://github.com/voxgig/omni) runner. Set `OMNI_HOME` if
your omni checkout is not a sibling of this repository.

To run a part of the cases, state what their names hold:

```sh
make test ONLY=vault
```

That suite proves that this port computes the same answers as the
others. What proves it can *fetch* a secret is the integration run, from
the repository root:

```sh
make integration              # every port
./test/integration.sh fsharp  # just this one
```

It starts a token-protected API, mock HashiCorp, AWS, GCP, Azure,
1Password, Doppler, and Infisical servers, and a real boru vault, then
runs this port's command-line tool against them from each secret source
in turn:

```sh
make build
dotnet cli/bin/Release/net8.0/SekretoCli.dll http://127.0.0.1:8099/whoami --source hashicorp
```

## Notes

**A miss is `None`, and a failure raises.** `TryGet` answers `None` where
no provider has the secret. A store that cannot tell raises a
`SekretoError`, which stops the chain.

Left to itself, .NET would do some of this otherwise. `test/Core.fs` and
`test/Transport.fs` hold the cases:

| .NET | this port |
|---|---|
| sends a request through the proxy that the environment names, follows a redirect, and keeps cookies | none of them, so a credential goes to the configured address alone |
| sends a header value as it is, a line break included | refuses one that no header can hold, and names the header rather than the value |
| looks for a program in the current folder first | looks for a bare name on `PATH` alone |
| writes every public property of an object as JSON | `Sekreto` has methods and no properties, because its host leads to the specs |
| prints every field of a record with `%A` | prints one that holds a credential without it |
| upper-cases a name as the culture does | does as the canonical, whatever the culture |

Two answers differ from the canonical TypeScript by choice, and no spec
group pins either. `Rotate` seals each entry as it is rather than by its
name, so a file in which two entries state one name is refused and left
as it was (`test/Vault.fs`). A Doppler answer that is a list rather than
a map is an error, as it is in C# (`test/Stores.fs`).

Where an option or an answer has a type that it should not have, the
canonical can end in a `TypeError`, or pass JavaScript's own value on.
This port reads it as text or as a miss, or raises a `SekretoError`.

A `Sekreto` can be used from several threads at once, and so can a
vault.

## API

See [DOCS.md](../DOCS.md) for the full API. Anything named differently in
F# is listed there.
