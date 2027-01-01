/// The seam between the core and its plugins. A chain can name only a kind that
/// it was passed, which the corpus cannot show: it passes every one.
module Voxgig.Sekreto.Test.Seam

open System
open System.IO
open System.Reflection
open System.Reflection.Metadata
open System.Reflection.PortableExecutable
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

let private PLUGINS =
    [ "awsparams"
      "awssecrets"
      "azuresecrets"
      "boru"
      "doppler"
      "gcpsecrets"
      "hashicorp"
      "infisical"
      "minivault"
      "onepassword"
      "secretspec" ]

let private ALL = List.sort ([ "dotenv"; "env"; "file"; "memory" ] @ PLUGINS)

let private namesof (definitions: Definition list) : string list = definitions |> List.map _.Name

let private passed (plugins: Definition list) (providers: ProviderEntry list) : Sekreto =
    Sekreto
        { SekretoOptions.Default with
            Plugins = plugins
            Providers = providers }

let private memory (options: (string * obj) list) (values: (string * obj) list) : ProviderEntry =
    spec "memory" (("values", Json.map values) :: options)

/// The refs of a chain's providers, each of which has to be live.
let private refs (secrets: Sekreto) : string list =
    [ for KeyValue(ref, status) in secrets.Host().List() do
          equal Status.Live status
          ref ]

let private kinds () : unit =
    testcase "seam: the full set holds every plugin kind, and the core the rest" (fun () ->
        equal PLUGINS (List.sort (namesof Plugins.all))
        equal PLUGINS (List.sort Providers.KINDS.Plugin)
        equal Providers.KINDS.Builtin (namesof Providers.BUILTINS))

    testcase "seam: every kind builds from a spec" (fun () ->
        let options: (string * obj) list =
            [ "addr", "http://127.0.0.1:8200"
              "token", "t"
              "dir", folder
              "file", newpath ""
              "values", Json.map []
              "passphrase", "p" ]

        let secrets = passed Plugins.all [ for kind in ALL -> spec kind options ]
        equal ALL (secrets.Stores())
        equal ALL (refs secrets))

    testcase "seam: one plugin is enough for a chain that names only it" (fun () ->
        let prod =
            spec "hashicorp" [ "name", "prod"; "addr", "https://vault.example.com"; "token", "t" ]

        let secrets = passed [ Hashicorp.plugin ] [ memory [] [ "API_TOKEN", "tok01" ]; prod ]
        equal [ "memory"; "prod" ] (secrets.Stores())
        equal [ "memory"; "hashicorp:https://vault.example.com/secret" ] (secrets.Sources())
        equal "tok01" (secrets.Get "api.token")
        equal [ "hashicorp$prod"; "memory" ] (refs secrets)
        equal [ "dotenv"; "env"; "file"; "hashicorp"; "memory" ] (List.ofSeq (secrets.Catalog().Names())))

    testcase "seam: a kind that was not passed is refused, and the message names the fix" (fun () ->
        let unknown kind known hint =
            "sekreto: unknown provider kind: " + kind + " (available: " + known + ")" + hint

        let doppler () = passed [ Hashicorp.plugin ] [ spec "doppler" [ "token", "t" ] ]
        let hint = " - doppler is a sekreto plugin, not built in: pass it in the plugins option"
        refused (unknown "doppler" "dotenv, env, file, hashicorp, memory" hint) doppler

        // A kind that nobody has is a slip, and has no such fix.
        let known = "dotenv, env, file, memory"
        refused (unknown "vualt" known "") (fun () -> passed [] [ spec "vualt" [] ])
        refused (unknown "undefined" known "") (fun () -> passed [] [ Spec(Json.map []) ])
        refused (unknown "null" known "") (fun () -> passed [] [ Spec(Json.map [ "kind", null ]) ])
        refused (unknown "5" known "") (fun () -> passed [] [ Spec(Json.map [ "kind", 5 ]) ]))

    testcase "seam: a repeated store name keeps the store, and numbers the instance" (fun () ->
        let pair = [ "name", box "pair" ]

        let secrets =
            passed
                []
                [ memory [] []
                  memory [] [ "API_TOKEN", "second" ]
                  memory pair []
                  memory pair [ "API_TOKEN", "pair2" ] ]

        equal [ "memory"; "pair" ] (secrets.Stores())
        equal [ "memory"; "memory$1"; "memory$2"; "memory$pair" ] (refs secrets)
        equal "second" (secrets.GetFrom("memory", "api.token"))
        equal "pair2" (secrets.GetFrom("pair", "api.token")))

    testcase "seam: a store name has to be a valid tag" (fun () ->
        for name, shown in [ box "my store", "my store"; box "a$b", "a$b"; box 5, "5"; box true, "true" ] do
            refused ("sekreto: invalid store name: " + shown) (fun () -> passed [] [ memory [ "name", name ] [] ])

        for name in [ null; box ""; box 0; box "memory" ] do
            equal [ "memory" ] ((passed [] [ memory [ "name", name ] [] ]).Stores()))

let private defining () : unit =
    testcase "seam: a SekretoError that a plugin raises comes out as it is" (fun () ->
        let stated = [ "addr", box "http://127.0.0.1:1"; "token", "t"; "kv", 3 ]

        refused "sekreto: hashicorp: unsupported kv version: 3" (fun () ->
            passed [ Hashicorp.plugin ] [ spec "hashicorp" stated ]))

    testcase "seam: any other error is the plugin host's report of it" (fun () ->
        let broken = Providers.providerplugin "broken" (fun _ -> raise (ArgumentException "boom"))

        match raised (fun () -> passed [ broken ] [ spec "broken" [] ]) with
        | :? PluginError as err ->
            equal "plugin_define_failed" err.Code
            holds "boom" err.Message
        | err -> failwithf "expected a PluginError, got %O" err)

    testcase "seam: a kind of one's own is one call, and may take the place of a built-in one" (fun () ->
        let shouting (kind: string) =
            Providers.providerplugin kind (fun spec ->
                let values = spec["values"] :?> ProviderSpec

                { Lookup = fun name -> Some(string values[name.ToUpperInvariant()])
                  Describe = fun () -> kind })

        let values = Json.map [ "API.TOKEN", "loud"; "API_TOKEN", "plain" ]

        for kind in [ "shouting"; "memory" ] do
            let secrets = passed [ shouting kind ] [ spec kind [ "values", values ] ]
            equal "loud" (secrets.Get "api.token")
            equal [ kind ] (refs secrets))

    testcase "seam: a plugin written by hand goes by the names that the documents give" (fun () ->
        let made (define: Instance -> unit) : Sekreto =
            let own = { Definition.Named "mystore" with Define = define }
            passed [ own ] [ spec "mystore" [] ]

        let secrets =
            made (fun inst ->
                inst.Export("provider", { Lookup = Some; Describe = fun () -> "mystore" })
                inst.Export("admin", "the store itself"))

        equal "api.token" (secrets.Get "api.token")
        equal (box "the store itself") (secrets.Host().Exports "mystore/admin")

        let refusing (cause: obj) () =
            made (fun _ -> raise (PluginError("sekreto_error", "no", Json.map [ "cause", cause ], null)))

        refused "sekreto: mystore: no" (refusing "sekreto: mystore: no")

        match raised (refusing 5) with
        | :? PluginError as err -> equal "sekreto_error" err.Code
        | err -> failwithf "expected a PluginError, got %O" err)

    testcase "seam: a closed chain has no stores, and still hides what it found" (fun () ->
        let secrets = passed [] [ memory [] [ "API_TOKEN", "tok01" ] ]
        equal "tok01" (secrets.Get "api.token")
        secrets.Close()
        equal [] (refs secrets)
        equal [] (secrets.Stores())
        equal None (secrets.TryGet "api.token")
        equal "token=[redacted]" (secrets.Redact "token=tok01"))

/// The types that an assembly names, by which alone its code can reach them.
/// The assemblies that it names say less: one of them, `netstandard`, passes
/// on every type of the platform.
let private named (assembly: Assembly) : (string * string) list =
    use file = new PEReader(File.OpenRead assembly.Location)
    let metadata = file.GetMetadataReader()

    [ for handle in metadata.TypeReferences do
          let found = metadata.GetTypeReference handle
          metadata.GetString found.Namespace, metadata.GetString found.Name ]

/// The namespaces that the core may use. A type inside another has none.
let private PLAIN =
    Set
        [ ""
          "System"
          "System.Collections"
          "System.Collections.Generic"
          "System.Diagnostics.CodeAnalysis"
          "System.Globalization"
          "System.IO"
          "System.Reflection"
          "System.Runtime.CompilerServices"
          "System.Runtime.Versioning"
          "System.Text"
          "System.Text.RegularExpressions"
          "System.Threading"
          "Voxgig.Plugin"
          "Voxgig.Sekreto" ]

/// What an assembly names beyond those. `System.Diagnostics` has the compiler's
/// marks for a debugger, and it has `Process`.
let private beyond (assembly: Assembly) : string list =
    [ for space, name in named assembly do
          let mark = "System.Diagnostics" = space && name.StartsWith "Debugg"

          if not (mark || PLAIN.Contains space || space.StartsWith "Microsoft.FSharp.") then
              space + "." + name ]

let private references () : unit =
    testcase "core: it names no type that opens a socket, runs a program or encrypts" (fun () ->
        equal [] (beyond typeof<Sekreto>.Assembly))

    testcase "core: its plugins name them all" (fun () ->
        let found = beyond typeof<Vault>.Assembly

        for name in
            [ "System.Diagnostics.Process"
              "System.Net.Http.HttpClient"
              "System.Security.Cryptography.AesGcm" ] do
            equal true (List.contains name found))

/// A vault that gives an approle a token, and has `api.token`.
let private vault () : Server =
    serving
        [ "POST /v1/auth/approle/login", 200, """{"auth":{"client_token":"tok","lease_duration":0}}"""
          "GET /v1/secret/data/api", 200, """{"data":{"data":{"token":"S3"}}}""" ]

let private refusing () : unit =
    let approle (server: Server) =
        let auth = Json.map [ "method", "approle"; "roleid", "r"; "secretid", "s" ]
        spec "hashicorp" [ "addr", server.Addr; "auth", auth ]

    let asking (refuse: Refuse) (providers: ProviderEntry list) : Sekreto =
        Sekreto
            { SekretoOptions.Default with
                Plugins = Plugins.all
                Providers = providers
                Refuse = Some refuse }

    testcase "refuse: it is asked before every request, the login included" (fun () ->
        use server = vault ()
        let asked = Collections.Generic.List<string>()

        let secrets =
            [ approle server ]
            |> asking (fun verb url ->
                asked.Add(verb + " " + url)
                None)

        equal "S3" (secrets.Get "api.token")

        equal
            [ "POST " + server.Addr + "/v1/auth/approle/login"
              "GET " + server.Addr + "/v1/secret/data/api" ]
            (List.ofSeq asked)

        equal [ "POST /v1/auth/approle/login"; "GET /v1/secret/data/api" ] (server.Seen |> List.map _.Line))

    testcase "refuse: a refusal sends nothing, and raises the very error" (fun () ->
        use server = vault ()
        let blocked = InvalidOperationException "blocked"

        let secrets =
            [ approle server; memory [] [ "API_TOKEN", "weaker" ] ]
            |> asking (fun verb _ -> if "GET" = verb then None else Some blocked)

        for call in
            [ (fun () -> Some(secrets.Get "api.token"))
              (fun () -> secrets.TryGet "api.token")
              (fun () -> secrets.TryFrom("hashicorp", "api.token")) ] do
            equal true (Object.ReferenceEquals(blocked, raised call))

        equal [] server.Seen)

    testcase "refuse: an error that it raises itself is no store that cannot be reached" (fun () ->
        let secrets =
            [ spec "hashicorp" [ "addr", "http://127.0.0.1:1"; "token", "t" ] ]
            |> asking (fun _ _ -> raise (ArgumentException "thrown"))

        match raised (fun () -> secrets.Get "api.token") with
        | :? ArgumentException as err -> equal "thrown" err.Message
        | err -> failwithf "expected an ArgumentException, got %O" err)

    testcase "refuse: a provider built by hand has it among its options" (fun () ->
        use server = vault ()
        let by = SekretoError "by hand"
        let refuse: Refuse = fun _ _ -> Some by
        let provider = Hashicorp.provider (Json.map [ "addr", server.Addr; "token", "t"; "refuse", refuse ])
        let secrets = chain [ Live provider ]
        equal true (Object.ReferenceEquals(by, raised (fun () -> secrets.Get "api.token")))
        equal [] server.Seen)

let run () : unit =
    kinds ()
    defining ()
    references ()
    refusing ()
