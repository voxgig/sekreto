/// The shared corpus: every group of spec/sekreto.json.
module Voxgig.Sekreto.Test.Corpus

open System.Collections.Generic
open System.IO
open Voxgig.Omni
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

let private at (key: string) (value: obj) : obj =
    match value with
    | :? Dictionary<string, obj> as map when map.ContainsKey key -> map[key]
    | _ -> null

let private text (key: string) (value: obj) : string =
    match at key value with
    | :? string as text -> text
    | _ -> null

let private items (key: string) (value: obj) : obj list =
    match at key value with
    | :? List<obj> as items -> List.ofSeq items
    | _ -> []

let private texts (values: string list) : obj =
    Json.list [ for value in values -> value ]

/// Every plugin, to every chain: what a missing one does is a case of Seam.
let private chainof (vin: obj) : Sekreto =
    let methods = items "refuse" vin

    Sekreto
        { Providers = [ for entry in items "chain" vin -> Spec(entry :?> ProviderSpec) ]
          Plugins = Plugins.all
          Cache = false
          Refuse =
            if methods.IsEmpty then
                None
            else
                Some(fun verb url ->
                    if List.contains (box verb) methods then
                        Some(exn ("refused " + verb + " " + url))
                    else
                        None) }

let private signed (vin: obj) : obj =
    Sigv4.sigv4
        { Method = text "method" vin
          Url = text "url" vin
          Headers =
            match at "headers" vin with
            | :? Dictionary<string, obj> as headers -> [ for KeyValue(name, value) in headers -> name, string value ]
            | _ -> []
          Body = text "body" vin
          Service = text "service" vin
          Region = text "region" vin
          KeyId = text "keyid" vin
          Secret = text "secret" vin
          Session = text "session" vin
          DateTime = text "datetime" vin }
    |> List.map (fun (name, value) -> name, box value)
    |> Json.map
    |> box

let private GROUPS: (string * Flags * (obj -> obj)) list =
    [ "validname", Flags.NoNull, (fun name -> Names.validname (name :?> string))
      "envkey", Flags.Default, (fun vin -> Names.envkey (text "name" vin) (text "prefix" vin))
      "vaultref",
      Flags.Default,
      (fun name ->
          let ref = Names.vaultref (name :?> string)
          Json.map [ "path", ref.Path; "field", ref.Field ])
      "flatname", Flags.Default, (fun vin -> Names.flatname (text "name" vin) (text "sep" vin))
      "awsparam", Flags.Default, (fun vin -> Names.awsparam (text "name" vin) (text "prefix" vin))
      "parsedotenv",
      Flags.Default,
      (fun text -> Json.map [ for KeyValue(key, value) in Dotenv.parsedotenv (text :?> string) -> key, value ])
      "resolve", Flags.Default, (fun vin -> (chainof vin).Get(text "name" vin))
      "nulloption", Flags.NoNull, (fun vin -> (chainof vin).Get(text "name" vin))
      "trysecret", Flags.Default, (fun vin -> (chainof vin).TryGet(text "name" vin) |> Option.toObj |> box)
      "sources", Flags.Default, (fun vin -> texts ((chainof vin).Sources()))
      "stores", Flags.Default, (fun vin -> texts ((chainof vin).Stores()))
      "getfrom", Flags.Default, (fun vin -> (chainof vin).GetFrom(text "store" vin, text "name" vin))
      "tryfrom",
      Flags.Default,
      (fun vin -> (chainof vin).TryFrom(text "store" vin, text "name" vin) |> Option.toObj |> box)
      "sigv4", Flags.Default, signed
      "redact", Flags.Default, (fun vin -> Redact.redact (text "text" vin) (List.map string (items "values" vin))) ]

let run () : unit =
    let file = Path.Combine(repofolder "spec", "sekreto.json")
    let pack = (Runner.makeRunner file Voxgig.Omni.Provider.Empty).Run "sekreto"

    for group, flags, subject in GROUPS do
        testcase ("corpus: " + group) (fun () ->
            pack.RunSetFlags(pack.Set group, flags, (fun args -> subject args[0])))

    testcase "corpus: no group is left out" (fun () ->
        let known = Set [ for group, _, _ in GROUPS -> group ]
        equal known (Set (pack.Spec :?> Dictionary<string, obj>).Keys))
