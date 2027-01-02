/// The core, where the corpus does not reach: files, the environment, caching,
/// printing, and what .NET does differently.
module Voxgig.Sekreto.Test.Core

open System
open System.Collections.Generic
open System.IO
open System.Reflection
open System.Text
open System.Text.Json
open System.Threading.Tasks
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

/// The argument with which this program says what its own environment holds.
[<Literal>]
let ENVPROBE = "--env"

let private names () : unit =
    testcase "names: letter case is not the culture's" (fun () ->
        inculture "tr-TR" (fun () -> equal "API_ID" (Names.envkey "api.id" "")))

    testcase "names: no name is not a name" (fun () ->
        equal false (Names.validname null)
        refused "sekreto: invalid name: " (fun () -> Names.checkname null))

    testcase "names: every character of a name, and those beside them" (fun () ->
        equal true (Names.validname "abcdefghijklmnopqrstuvwxyz_0123456789")

        for name in [ "a`"; "a{"; "a/"; "a:"; "a^" ] do
            equal false (Names.validname name))

    testcase "names: letters and digits are ASCII's" (fun () ->
        for name in [ "api.tokén"; "api.\u0663"; "api.ı"; "ａpi" ] do
            equal false (Names.validname name))

let private dotenv () : unit =
    let values (text: string) = Map.toList (Dotenv.parsedotenv text)

    testcase "dotenv: white space is JavaScript's" (fun () ->
        equal [ "A", "1" ] (values "\ufeffA=1\u00a0\r\n")
        equal [ "A", "\u00851" ] (values "A=\u00851"))

    testcase "dotenv: a quoted value is not trimmed, and the last line counts" (fun () ->
        equal [ "A", " 1 " ] (values "A=0\nexport A = ' 1 '")
        equal [ "A", "\"" ] (values "A=\"")
        equal [ "A", "a\nb\\x\\" ] (values "A=\"a\\nb\\x\\\\\"")
        equal [ "A", "a\tb\rc\"d" ] (values "A=\"a\\tb\\rc\\\"d\""))

    testcase "dotenv: a home folder is a value" (fun () -> equal [ "A", "~/x~" ] (values " A = ~/x~ \n"))

    testcase "dotenv: a line without a key states nothing" (fun () ->
        equal [] (values "=x\n = y\nexport =z\nA\n#B=1"))

    // .NET compares by the culture where it is not told otherwise, and a culture
    // passes over a soft hyphen.
    testcase "dotenv: what only looks like export is of the key" (fun () ->
        equal [ "ex\u00adport A", "1" ] (values "ex\u00adport A=1"))

    testcase "dotenv: no text has no values" (fun () -> equal [] (values null))

let private addresses () : unit =
    let allowed =
        [ "https://vault.example.com:8200"
          "http://[::1]:8200"
          "http://[::1]/"
          "http://[::1]"
          "http://127.0.0.1:8200"
          "http://localhost:8200"
          "http://localhost"
          "http://localhost/v1/secret"
          "http://localhost?a=1"
          "http://localhost#a"
          "http://LOCALHOST:8200"
          // An @ after the authority is no user.
          "http://localhost:8200/v1/a@b"
          "https://vault.example.com?user=a@b" ]

    let plain = "sekreto: refusing to send a token in plaintext to "
    let user = "sekreto: refusing an address with embedded credentials: "

    let turned =
        [ "http://vault.example.com:8200", plain + "http://vault.example.com:8200 (use https)"
          "http://10.0.0.5:8200", plain + "http://10.0.0.5:8200 (use https)"
          "http://localhost.evil.example.com", plain + "http://localhost.evil.example.com (use https)"
          "http://[::ffff:127.0.0.1]:8200", plain + "http://[::ffff:127.0.0.1]:8200 (use https)"
          "http://0177.0.0.1:8200", plain + "http://0177.0.0.1:8200 (use https)"
          "http://2130706433:8200", plain + "http://2130706433:8200 (use https)"
          // A client that ends the host at the backslash dials this machine.
          "http://localhost\\.evil.example.com/", plain + "http://localhost\\.evil.example.com/ (use https)"
          "http://localhost:8200@evil.example.com/", user + "http://[redacted]@evil.example.com/"
          "http://127.0.0.1@evil.example.com/", user + "http://[redacted]@evil.example.com/"
          "http://a@127.0.0.1@evil.example.com/", user + "http://[redacted]@evil.example.com/"
          "http://user:pass@localhost:8200/", user + "http://[redacted]@localhost:8200/"
          "https://user:pass@vault.example.com/", user + "https://[redacted]@vault.example.com/"
          "ftp://user:pass@127.0.0.1/", "sekreto: not an http(s) address: ftp://[redacted]@127.0.0.1/"
          "127.0.0.1:8200", "sekreto: not an http(s) address: 127.0.0.1:8200"
          "HTTP://localhost", "sekreto: not an http(s) address: HTTP://localhost"
          "ht\u00adtps://v", "sekreto: not an http(s) address: ht\u00adtps://v"
          "", "sekreto: not an http(s) address: "
          "http://[::1", "sekreto: not a valid http(s) address: http://[::1" ]

    testcase "addr: what a credential may be sent to" (fun () -> List.iter Addr.checkaddr allowed)

    testcase "addr: what it may not, and no message shows a password" (fun () ->
        for addr, message in turned do
            refused message (fun () -> Addr.checkaddr addr))

    testcase "addr: what passes for this machine is no other to the client" (fun () ->
        for addr in
            [ "http://[::1]evil.example.com/"
              "http://[::1].evil.example.com/"
              "http://[::1]\\evil.example.com/"
              "http://[::1]\n.evil.example.com/"
              "http://[::1]]:80"
              "http://localhost:evil.example.com/"
              "http://localhost:80.evil.example.com/"
              "http://localhost:80\\evil.example.com/"
              "http://localhost:80\tevil.example.com/"
              "http://127.0.0.1:80:evil.example.com/"
              "http://127.0.0.1:/evil.example.com/" ] do
            Addr.checkaddr addr

            match Uri.TryCreate(addr, UriKind.Absolute) with
            | true, url -> equal (addr, true) (addr, url.IsLoopback)
            | _ -> ())

let private files () : unit =
    let file (dir: string) = Providers.fileprovider dir ""

    testcase "file: one line break at the end is not the secret's" (fun () ->
        let dir = Directory.CreateDirectory(newpath "").FullName

        for text, secret in
            [ "a\n", "a"
              "a\r\n", "a"
              "a\n\n", "a\n"
              "a\r", "a\r"
              "a", "a"
              "", ""
              "\ufeffa", "\ufeffa" ] do
            File.WriteAllBytes(Path.Combine(dir, "API_TOKEN"), Encoding.UTF8.GetBytes text)
            equal (Some secret) ((file dir).Lookup "api.token"))

    testcase "file: no file, no folder, and a file for a folder are a miss" (fun () ->
        equal None ((file folder).Lookup "api.token")
        equal None ((file (newpath "")).Lookup "api.token")
        equal None ((file (newfile "")).Lookup "api.token"))

    testcase "file: a store that cannot tell is an error" (fun () ->
        let dir = Directory.CreateDirectory(newpath "").FullName
        let inner = (Directory.CreateDirectory(Path.Combine(dir, "API_TOKEN"))).FullName
        let message = refusal (fun () -> (file dir).Lookup "api.token")
        holds ("sekreto: file provider cannot read " + inner + ": ") message)

    testcase "dotenv: the file is read once, and a failure is not kept" (fun () ->
        let path = newpath ""
        let provider = Providers.dotenvprovider path "APP_"
        Directory.CreateDirectory path |> ignore
        let message = refusal (fun () -> provider.Lookup "api.token")
        holds ("sekreto: dotenv provider cannot read " + path + ": ") message
        Directory.Delete path

        File.WriteAllText(path, "APP_API_TOKEN=one")
        equal (Some "one") (provider.Lookup "api.token")
        File.WriteAllText(path, "APP_API_TOKEN=two")
        equal (Some "one") (provider.Lookup "api.token"))

    testcase "dotenv: without the file there are no secrets" (fun () ->
        equal None ((Providers.dotenvprovider (newpath "") "").Lookup "api.token"))

    testcase "files: a spec states the file or the folder, and the prefix" (fun () ->
        let file = newfile "API_TOKEN=none\nAPP_API_TOKEN=one"
        let dir = Directory.CreateDirectory(newpath "").FullName
        File.WriteAllText(Path.Combine(dir, "APP_API_TOKEN"), "two")

        let secrets =
            chain
                [ spec "dotenv" [ "file", file; "prefix", "APP_" ]
                  spec "file" [ "dir", dir; "prefix", "APP_" ] ]

        equal ("one", "two") (secrets.GetFrom("dotenv", "api.token"), secrets.GetFrom("file", "api.token"))
        equal [ "dotenv:" + file; "file:" + dir ] (secrets.Sources())
        equal [ "dotenv:.env" ] ((chain [ spec "dotenv" [] ]).Sources()))

    testcase "env: a variable, under its prefix" (fun () ->
        withenv [ "SEKRETOTEST_API_TOKEN", "tok01" ] (fun () ->
            let secrets = chain [ spec "env" [ "prefix", "SEKRETOTEST_" ] ]
            equal (Some "tok01") (secrets.TryGet "api.token")
            equal None (secrets.TryGet "db.pass")
            equal [ "env:SEKRETOTEST_" ] (secrets.Sources())))

    // .NET 8 drops a variable that a program sets to an empty text, so another
    // program has to be given one.
    testcase "env: an empty variable is an empty secret" (fun () ->
        let own = Assembly.GetEntryAssembly().Location
        let answer = Child.ask "test" "dotnet" [ own; ENVPROBE; "api.token" ] [ "API_TOKEN", "" ] (fun _ -> false)
        equal (Some "Some \"\"") answer)

/// A provider that counts what it is asked.
let private counted (store: string) (answer: string -> string option) : Provider * List<string> =
    let asked = List<string>()

    let lookup name =
        lock asked (fun () -> asked.Add name)
        answer name

    { Lookup = lookup
      Describe = fun () -> store + ":counted" },
    asked

let private chains () : unit =
    testcase "chain: a secret is read once, from the chain and from a store apart" (fun () ->
        let one, asked = counted "one" (fun _ -> Some "first")

        let secrets =
            Sekreto
                { SekretoOptions.Default with
                    Providers = [ Live one ] }

        equal [ "one" ] (secrets.Stores())
        equal "first" (secrets.Get "api.token")
        equal "first" (secrets.Get "api.token")
        equal 1 asked.Count
        equal "first" (secrets.GetFrom("one", "api.token"))
        equal "first" (secrets.GetFrom("one", "api.token"))
        equal 2 asked.Count
        secrets.Refresh()
        equal "first" (secrets.Get "api.token")
        equal 3 asked.Count)

    testcase "chain: without a cache each read asks, and is hidden all the same" (fun () ->
        let mutable turn = 0

        let one, _ =
            counted "one" (fun _ ->
                turn <- turn + 1
                Some("value" + string turn))

        let secrets = chain [ Live one ]
        equal "value1" (secrets.Get "api.token")
        equal "value2" (secrets.Get "api.token")
        equal "[redacted] [redacted] value3" (secrets.Redact "value1 value2 value3"))

    testcase "chain: a miss goes on, is not kept, and a failure stops it" (fun () ->
        let mutable first = None
        let one, _ = counted "one" (fun _ -> first)
        let two, asked = counted "two" (fun name -> if "db.pass" = name then failwith "broken" else Some "second")

        let secrets =
            Sekreto
                { SekretoOptions.Default with
                    Providers = [ Live one; Live two ] }

        equal None (secrets.TryFrom("one", "api.token"))
        refused "sekreto: unknown secret: one:api.token" (fun () -> secrets.GetFrom("one", "api.token"))
        equal "second" (secrets.Get "api.token")
        equal "broken" (raised (fun () -> secrets.TryGet "db.pass")).Message
        first <- Some "late"
        equal (Some "late") (secrets.TryFrom("one", "api.token"))
        equal [ "api.token"; "db.pass" ] (List.ofSeq asked))

    testcase "chain: a null from a provider is a miss" (fun () ->
        let one, _ = counted "one" (fun _ -> Some null)
        let secrets = chain [ Live one ]
        equal None (secrets.TryGet "api.token")
        equal false (secrets.Has "api.token"))

    testcase "chain: an unknown store is named before the name is looked at" (fun () ->
        let secrets = chain [ spec "memory" [] ]
        refused "sekreto: unknown store: none" (fun () -> secrets.TryFrom("none", "Bad Name"))
        refused "sekreto: invalid name: Bad Name" (fun () -> secrets.TryFrom("memory", "Bad Name"))
        refused "sekreto: unknown secret: api.token" (fun () -> secrets.Get "api.token")
        refused "sekreto: unknown secret: memory:api.token" (fun () -> secrets.GetFrom("memory", "api.token")))

    testcase "chain: several secrets at once, and whether there is one" (fun () ->
        let values = Json.map [ "API_TOKEN", "tok01"; "DB_PASS", "hunter2"; "PORT", 8080; "NONE", null ]
        let secrets = chain [ spec "memory" [ "values", values ] ]
        equal (Map [ "api.token", "tok01"; "db.pass", "hunter2" ]) (secrets.All [ "api.token"; "db.pass" ])
        equal "8080" (secrets.Get "port")
        equal (true, false) (secrets.Has "api.token", secrets.Has "none")
        equal (true, false) (secrets.HasIn("memory", "db.pass"), secrets.HasIn("memory", "none"))
        refused "sekreto: unknown secret: none" (fun () -> secrets.All [ "api.token"; "none" ]))

    testcase "chain: a value that is no text is as JavaScript writes it, in any culture" (fun () ->
        let values: (string * obj * string) list =
            [ "a", 2.5, "2.5"
              "b", 2.5m, "2.5"
              "c", 2.5f, "2.5"
              "i", 0.1f, "0.10000000149011612"
              "j", 0.1m, "0.1"
              "d", 1e21, "1e+21"
              "e", infinity, "Infinity"
              "f", -infinity, "-Infinity"
              "g", nan, "NaN"
              "h", false, "false" ]

        let held = Json.map [ for name, value, _ in values -> name.ToUpperInvariant(), value ]

        for culture in [ ""; "en-US"; "de-DE"; "fa-IR" ] do
            inculture culture (fun () ->
                let secrets = chain [ spec "memory" [ "values", held ] ]
                equal [ for _, _, text in values -> text ] [ for name, _, _ in values -> secrets.Get name ]))

    testcase "chain: no options are an empty chain" (fun () ->
        let secrets = Sekreto()
        equal ([], []) (secrets.Stores(), secrets.Sources())
        equal None (secrets.TryGet "api.token"))

    testcase "chain: an option of another type is refused or read as JavaScript has it" (fun () ->
        refused "sekreto: memory: the values are not a map" (fun () -> chain [ spec "memory" [ "values", "text" ] ])
        refused "sekreto: refuse is not a function of a method and a URL" (fun () ->
            chain [ spec "hashicorp" [ "refuse", "yes" ] ])

        for prefix, source in [ box 5, "memory:5"; box 0, "memory"; null, "memory" ] do
            equal [ source ] ((chain [ spec "memory" [ "prefix", prefix ] ]).Sources()))

let private printing () : unit =
    testcase "printing: nothing that prints a chain shows a credential" (fun () ->
        let entry = spec "hashicorp" [ "addr", "https://v"; "token", "hvs-in-a-spec"; "name", "prod" ]
        let secrets = chain [ entry; spec "memory" [ "values", Json.map [ "API_TOKEN", "a-secret-value" ] ] ]

        // The first store would be asked over the network.
        equal "a-secret-value" (secrets.GetFrom("memory", "api.token"))

        for text in [ string secrets; sprintf "%A" secrets; sprintf "%O" secrets ] do
            equal "Sekreto { stores: [ prod, memory ] }" text

        equal "{}" (JsonSerializer.Serialize secrets)
        equal "Spec hashicorp" (string entry)
        equal "[Spec hashicorp]" (sprintf "%A" [ entry ])
        equal "Live memory:APP_" (string (Live(Providers.memoryprovider (Json.map []) "APP_"))))

    testcase "redact: the longest value first, and none shorter than four" (fun () ->
        equal "x [redacted] abc" (Redact.redact "x abcdef abc" [ null; "abc"; "abcd"; "abcdef" ])
        equal "" (Redact.redact null [ "abcd" ])
        equal "abcd" (Redact.redact "abcd" null))

let private together () : unit =
    testcase "threads: many reads at once lose no value to hide" (fun () ->
        let one, _ = counted "one" (fun name -> Some("value-of-" + name))

        let secrets =
            Sekreto
                { SekretoOptions.Default with
                    Providers = [ Live one ] }

        let read (index: int) =
            let name = "n" + string index
            equal ("value-of-" + name) (secrets.Get name)
            equal "[redacted]" (secrets.Redact("value-of-" + name))

            if 0 = index % 50 then
                secrets.Refresh()

        Parallel.For(0, 2000, read) |> ignore
        equal "[redacted]" (secrets.Redact "value-of-n1999"))

let run () : unit =
    names ()
    dotenv ()
    addresses ()
    files ()
    chains ()
    printing ()
    together ()
