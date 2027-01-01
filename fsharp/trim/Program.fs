module Voxgig.Sekreto.Trim.Program

open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins

[<EntryPoint>]
let main _ =
    let vault =
        Spec(Json.map [ "kind", "hashicorp"; "addr", "https://vault.example.com"; "token", "t" ])

    let secrets =
        Sekreto
            { SekretoOptions.Default with
                Plugins = [ Hashicorp.plugin ]
                Providers = [ vault ] }

    printfn "%O" secrets
    0
