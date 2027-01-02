/-
Running a child program, for the two kinds that read a secret out of one.

A PLUGIN MODULE, and the whole of this port's process handling. `boru`
and `secretspec` are read through their own CLIs; nothing in the core
spawns anything, which is half of what makes a chain of built-ins cheap.

The two plugins share this rather than each carrying a copy, the way they
share `Httpjson`: a shared support module under `plugins/` is still not a
plugin reaching into another plugin.
-/

import Sekreto.Text
import Sekreto.Core
import Sekreto.Provider

namespace Sekreto

/-- What a finished child process left behind. -/
structure Ran where
  out : String
  why : String
  status : Nat

/-- `IO.Process.output`, but for the bytes: that one fails where a child
prints what is not UTF-8. -/
private def finished (args : IO.Process.SpawnArgs) : IO (UInt32 × ByteArray × ByteArray) := do
  let child ← IO.Process.spawn { args with stdout := .piped, stderr := .piped, stdin := .null }
  let out ← IO.asTask child.stdout.readBinToEnd Task.Priority.dedicated
  let why ← child.stderr.readBinToEnd
  let status ← child.wait
  return (status, ← IO.ofExcept out.get, why)

/-- Run a child to completion and collect both its streams.

The child's stdin is closed (so a CLI prompting for a passphrase sees EOF
instead of hanging) and stdout and stderr are drained CONCURRENTLY.
Draining them one after the other deadlocks the moment the child writes
more than one pipe buffer - 64 KiB on Linux - to stderr, and secretspec's
box-drawn diagnostics reach that size. Nothing here sets a timeout, so that
hang would be permanent.

A binary that is not there is a store that could not answer, never a
miss: Lean reports it as exit 255 with the message below rather than as a
failure of the call itself. -/
def runcmd (command : String) (args : List String)
    (env : List (String × Option String) := []) : IO Ran := do
  let (code, out, complaint) ← tryCatch
    (finished { cmd := command, args := args.toArray, env := env.toArray })
    (fun err => fail ("sekreto: cannot run " ++ command ++ ": " ++ why err))

  let status := code.toNat
  let said := (astext complaint).trim

  if 255 == status && hasText said "could not execute external process" then
    fail ("sekreto: cannot run " ++ command ++ ": " ++ said)

  return { out := astext out, why := said, status := status }

end Sekreto
