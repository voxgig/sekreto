// RUN: make test
// RUN-SOME: make test ONLY=minivault
module Voxgig.Sekreto.Test.Main

open System
open System.IO
open Voxgig.Sekreto
open Voxgig.Sekreto.Test
open Voxgig.Sekreto.Test.Suite

let private whole (args: string[]) : int =
    only <- Array.tryHead args

    // No store is asked through a proxy, so every case runs with one that is
    // not there.
    for name in [ "http_proxy"; "https_proxy"; "all_proxy"; "HTTP_PROXY"; "HTTPS_PROXY"; "ALL_PROXY" ] do
        Environment.SetEnvironmentVariable(name, "http://127.0.0.1:1")

    for name in [ "no_proxy"; "NO_PROXY" ] do
        Environment.SetEnvironmentVariable(name, null)

    try
        Corpus.run ()
        Core.run ()
        Seam.run ()
        Stores.run ()
        Transport.run ()
        Vault.run ()
    finally
        Directory.Delete(folder, true)

    printfn "\n%d passed, %d failed" passcount failcount
    if 0 = failcount then 0 else 1

[<EntryPoint>]
let main args =
    match args with
    | [| Core.ENVPROBE; name |] ->
        printfn "%A" ((Providers.envprovider "").Lookup name)
        0
    | _ -> whole args
