# Fixture vaults

Mini vaults written by one port and read by every other, so the on-disk
format is pinned by bytes rather than by agreement between
implementations.

| file | written by |
|---|---|
| `minivault.skmv` | typescript, the canonical port |
| `minivault-go.skmv` | go |
| `minivault-js.skmv` | javascript |
| `minivault-rb.skmv` | ruby |
| `minivault-php.skmv` | php |
| `minivault-java.skmv` | java |
| `minivault-cs.skmv` | csharp |
| `minivault-ex.skmv` | elixir |
| `minivault-kt.skmv` | kotlin |
| `minivault-scala.skmv` | scala |
| `minivault-clj.skmv` | clojure |
| `minivault-zig.skmv` | zig |
| `minivault-c.skmv` | c |
| `minivault-cpp.skmv` | cpp |
| `minivault-ml.skmv` | ocaml |
| `minivault-hs.skmv` | haskell |
| `minivault-lua.skmv` | lua |
| `minivault-lean.skmv` | lean |
| `minivault-rs.skmv` | rust |
| `minivault-py.skmv` | python |
| `minivault-pl.skmv` | perl |
| `minivault-rekey.skmv` | typescript, by `rekey` |
| `minivault-js-rekey.skmv` | javascript, by `rekey` |
| `minivault-go-rekey.skmv` | go, by `rekey` |
| `minivault-rb-rekey.skmv` | ruby, by `rekey` |
| `minivault-php-rekey.skmv` | php, by `rekey` |
| `minivault-java-rekey.skmv` | java, by `rekey` |
| `minivault-cs-rekey.skmv` | csharp, by `rekey` |
| `minivault-ex-rekey.skmv` | elixir, by `rekey` |
| `minivault-kt-rekey.skmv` | kotlin, by `rekey` |
| `minivault-scala-rekey.skmv` | scala, by `rekey` |
| `minivault-clj-rekey.skmv` | clojure, by `rekey` |
| `minivault-zig-rekey.skmv` | zig, by `rekey` |
| `minivault-c-rekey.skmv` | c, by `rekey` |
| `minivault-cpp-rekey.skmv` | cpp, by `rekey` |
| `minivault-ml-rekey.skmv` | ocaml, by `rekey` |
| `minivault-hs-rekey.skmv` | haskell, by `rekey` |
| `minivault-lua-rekey.skmv` | lua, by `rekey` |
| `minivault-lean-rekey.skmv` | lean, by `rekey` |
| `minivault-rs-rekey.skmv` | rust, by `rekey` |
| `minivault-py-rekey.skmv` | python, by `rekey` |
| `minivault-pl-rekey.skmv` | perl, by `rekey` |

**One file per writing port, and every port reads all of them.** A suite
that reads only what its own port wrote proves the reader agrees with the
writer beside it, which a port whose serializer and parser share a
mistake satisfies perfectly. A port joins this directory by adding its
own file; the suites read the directory rather than a list, so nothing
else has to be edited for a new one to be checked everywhere.

A format two implementations merely agree about is a format that drifts,
and nothing else in either suite would notice: each port can write and
read its own vault perfectly while disagreeing with every other port
about where a length prefix goes.

### The rekeyed files

A file whose name ends in `-rekey` is the same writing port's own file
after that port's `rekey` has re-sealed every key under the passphrase it
already had, at 1000 rounds. The keys and the secrets are unchanged, so
every suite's existing scan reads it with no list to edit; what differs is
that each key record holds a salt and a sealed ring written by `rekey`
rather than by `createvault` or `grant`. To write one, copy the port's
file to `minivault-<port>-rekey.skmv` and rekey `master`, `reader` and
`writer`, in that order, each to its own passphrase with
`iterations: 1000`.

### A vault that is not UTF-8

`not-utf8/minivault-php.skmv` holds one secret, `api.token`, whose value is
the bytes `tok-`, `0xFF` and `-end`. A port whose text is bytes can write
such a value, and php did. It has one key, `master`, with the passphrase
below. It is in a folder of its own because the suites expect the secrets
below in every vault of this one.

## What is in it

Every file holds the same keys and the same secrets, so a suite asserts
the same values whichever it reads.

Written with 1000 PBKDF2 rounds rather than the library default of
210000, so that reading them costs a test nothing. **These passphrases
are published, and the files hold no real secret.** Regenerate them only
when the format version changes, each with the port named above.

| key | passphrase | reads |
|---|---|---|
| `master` | `fixture-master` | everything, and writes |
| `reader` | `fixture-reader` | `api.token`, read-only |
| `writer` | `fixture-writer` | `db.pass`, and may overwrite it |

| secret | value |
|---|---|
| `api.token` | `fixture-token` |
| `db.pass` | `fixture-pass` |
| `deep.nested.name` | `fixture-deep` |

A test that writes copies the file to a temporary directory first: the
committed bytes are the contract and a suite that edits them proves
nothing.
