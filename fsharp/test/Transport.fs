/// How a store is asked: over HTTP, or as a program.
module Voxgig.Sekreto.Test.Transport

open System
open System.Diagnostics
open System.IO
open System.Net
open System.Net.Sockets
open System.Text
open System.Threading
open System.Threading.Tasks
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

let private get (url: string) : Answer = Http.fetchjson "GET" url [] None None

/// What this gives on a thread of its own while the program holds every thread of
/// .NET's pool, in twenty seconds at most.
let private withoutpool (ask: unit -> 'a) : 'a =
    let mutable most = 0
    let mutable ports = 0
    ThreadPool.GetMaxThreads(&most, &ports)
    let all = Environment.ProcessorCount
    use release = new ManualResetEventSlim()
    use held = new CountdownEvent(all)

    let hold () =
        held.Signal() |> ignore
        release.Wait()

    equal true (ThreadPool.SetMaxThreads(all, ports))
    let busy = [| for _ in 1..all -> Task.Run hold |]

    try
        equal true (held.Wait 20000)
        let asked = Task.Factory.StartNew(ask, TaskCreationOptions.LongRunning)
        equal true (asked.Wait 20000)
        asked.Result
    finally
        release.Set()
        Task.WaitAll busy
        ThreadPool.SetMaxThreads(most, ports) |> ignore

/// A server that says the same to every request.
let private saying (bytes: byte[]) : Server =
    new Server(fun _ stream -> stream.Write(ReadOnlySpan bytes))

let private answers () : unit =
    testcase "http: no redirect is followed" (fun () ->
        use other = serving []

        for status in [ 301; 302; 303; 307; 308 ] do
            use server = saying (response status [ "location: " + other.Addr + "/a" ] "{}")

            refused ("sekreto: cannot reach " + server.Addr + "/a: unexpected redirect") (fun () ->
                get (server.Addr + "/a?token=x"))

        equal [] other.Seen)

    testcase "http: any other status is an answer, and its body may be no JSON" (fun () ->
        for status, body, read in [ 300, "{}", "{}"; 404, "", "null"; 500, "oops", "null"; 503, "[1]", "[1]" ] do
            use server = saying (response status [] body)
            let answer = get server.Addr
            equal (status, read) (answer.Status, Json.text answer.Body))

    testcase "http: a 200 that is no JSON is an error" (fun () ->
        for body in [ ""; "oops"; "{}x"; "{'a':1}"; "\ufeff\ufeff{}" ] do
            use server = saying (response 200 [] body)

            refused ("sekreto: malformed response from " + server.Addr + "/a") (fun () ->
                get (server.Addr + "/a?token=x")))

    testcase "http: a byte order mark is not of the JSON" (fun () ->
        use server = saying (response 200 [] "\ufeff[1]")
        equal "[1]" (Json.text (get server.Addr).Body))

    testcase "http: a body of 8 MiB is read, and no more" (fun () ->
        let most = 8 * 1024 * 1024
        let text (size: int) = "\"" + String('a', size - 2) + "\""
        let endless (body: string) = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n" + body)

        for said in [ response 200 []; endless ] do
            use server = saying (said (text most))
            equal (most - 2) (string (get server.Addr).Body).Length
            use server = saying (said (text (most + 1)))

            refused ("sekreto: oversized response from " + server.Addr + "/a") (fun () ->
                get (server.Addr + "/a?token=x")))

    testcase "http: a store has so long for its whole answer" (fun () ->
        let over = new ManualResetEventSlim()
        let send (stream: Stream) (text: string) = stream.Write(ReadOnlySpan(Encoding.ASCII.GetBytes text))
        let silent (_: Request) (_: Stream) = over.Wait 5000 |> ignore

        // One states no length, so nothing but the limit says that it is not whole.
        let stalling (header: string) (_: Request) (stream: Stream) =
            send stream ("HTTP/1.1 200 OK\r\n" + header + "\r\n{}")
            over.Wait 5000 |> ignore

        let dripping (_: Request) (stream: Stream) =
            send stream "HTTP/1.1 200 OK\r\n\r\n"

            for _ in 1..250 do
                if not (over.Wait 20) then
                    send stream " "

        for answer in [ silent; stalling "content-length: 9\r\n"; stalling ""; dripping ] do
            over.Reset()
            use server = new Server(answer)
            let clock = Stopwatch.StartNew()

            refused ("sekreto: cannot reach " + server.Addr + "/a: no answer in 0.2 seconds") (fun () ->
                Http.fetchwithin 0.2 "GET" (server.Addr + "/a?token=x") [] None None)

            over.Set()

            if 1500L < clock.ElapsedMilliseconds then
                failwith ("it took " + string clock.ElapsedMilliseconds + " ms"))

    testcase "http: a store is asked again where a program holds every thread of the pool" (fun () ->
        use listener = new TcpListener(IPAddress.Loopback, 0)
        listener.Start()

        // .NET makes a connection on the pool, so the second request uses the first's.
        let serve () =
            use client = listener.AcceptTcpClient()
            use stream = client.GetStream()

            for _ in 1..2 do
                request stream |> ignore
                Thread.Sleep 100
                stream.Write(ReadOnlySpan(Encoding.ASCII.GetBytes "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"))

        Thread(serve, IsBackground = true).Start()
        let ask () = (get ("http://" + string listener.LocalEndpoint)).Status
        equal (200, 200) (ask (), withoutpool ask))

    testcase "http: a store that is not there" (fun () ->
        let message = refusal (fun () -> get "http://127.0.0.1:1/a?token=x")
        holds "sekreto: cannot reach http://127.0.0.1:1/a: " message
        lacks "token" message)

let private requests () : unit =
    testcase "http: a header value that no header can hold is not sent, and not shown" (fun () ->
        use server = serving []

        for part in [ "\nx-other: 1"; "\r\n\r\n"; "\u0000"; "☃"; "\u007f" ] do
            let call () =
                Http.fetchjson "GET" server.Addr [ "x-vault-token", "hvs.SEC" + part + "RET" ] None None

            refused
                ("sekreto: cannot reach "
                 + server.Addr
                 + ": the header x-vault-token has a character that no header can hold")
                call

        equal [] server.Seen)

    testcase "http: a header value is sent as a browser would" (fun () ->
        use server = serving []
        let token = "c \u0080~ÿé"
        let headers = [ "x-vault-token", "\t " + token + "\r\n"; "content-type", "application/json" ]
        equal 404 (Http.fetchjson "GET" server.Addr headers None None).Status
        equal 404 (Http.fetchjson "POST" server.Addr headers (Some "é") None).Status

        for request, body in List.zip server.Seen [ ""; "é" ] do
            equal (token, body) (request.Headers["x-vault-token"], request.Body)
            equal "application/json" request.Headers["content-type"])

    testcase "http: no cookie is kept" (fun () ->
        use server = saying (response 200 [ "set-cookie: a=b; path=/" ] "{}")
        get server.Addr |> ignore
        get server.Addr |> ignore
        equal [ false; false ] [ for request in server.Seen -> request.Headers.ContainsKey "cookie" ])

    testcase "http: encode is JavaScript's encodeURIComponent" (fun () ->
        equal "a%20b%2Fc%3F%26%3D%2B%25%C3%A9%F0%9F%94%91-_.!~*'()" (Http.encode "a b/c?&=+%é🔑-_.!~*'()"))

let private tokens () : unit =
    testcase "token: it is used until a minute before its end, and for a second at least" (fun () ->
        let now = double (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
        let zeros = String('0', 2000)

        let leased: (obj * double) list =
            [ 3600, 3540.0
              "120", 60.0
              "120.5", 60.5
              61, 1.0
              30, 1.0
              0, infinity
              -5, infinity
              null, infinity
              "soon", infinity
              1e30, 1e30
              true, 1.0
              Json.list [ "3600" ], 3540.0
              Json.list [], infinity
              // The canonical's own table of texts.
              " 3600 ", 3540.0
              "\t3600\n", 3540.0
              "\u00a03600", 3540.0
              "3600\u3000", 3540.0
              "\ufeff3600", 3540.0
              "\u20283600", 3540.0
              "\u00853600", infinity
              "3600\u0085", infinity
              "\u200b3600", infinity
              "0x10", 1.0
              "0X1F4", 440.0
              " 0x1f4 ", 440.0
              "0o1750", 940.0
              "0b1111101000", 940.0
              "-0x10", infinity
              "+0x10", infinity
              "0x", infinity
              "0x1p10", infinity
              "0o8", infinity
              "0b2", infinity
              "1e3", 940.0
              "1E3", 940.0
              "1e+3", 940.0
              "1e-3", 1.0
              "1e", infinity
              "e3", infinity
              ".5e4", 4940.0
              "5000.", 4940.0
              "5.e3", 4940.0
              ".", infinity
              "0.5", 1.0
              "+3600", 3540.0
              "-3600", infinity
              "+", infinity
              "+ 3600", infinity
              "--3600", infinity
              "Infinity", infinity
              "+Infinity", infinity
              "-Infinity", infinity
              "infinity", infinity
              "inf", infinity
              "nan", infinity
              "NaN", infinity
              "1_000", infinity
              "1000d", infinity
              "1000f", infinity
              "1000n", infinity
              "1000L", infinity
              "\u0661\u0660\u0660\u0660", infinity
              "\uff11\uff10\uff10\uff10", infinity
              "", infinity
              "   ", infinity
              "1,000", infinity
              "1000,5", infinity
              "3600abc", infinity
              "36 00", infinity
              "1e400", infinity
              "1e30", 1e30
              "1000000000000000000000000000000", 1e30
              "00500", 440.0
              "0", infinity
              "-0", infinity
              "true", infinity
              "null", infinity
              // An exponent far out, and a text that a pattern could read for ever.
              $"0.{zeros}36e2004", 3540.0
              $"0x{zeros}e10", 3540.0
              $"0x1{zeros}", infinity
              $"{String('1', 200000)}x", infinity ]

        for lease, seconds in leased do
            inculture "de-DE" (fun () ->
                let token = Token.Leased "t" lease
                let left = (token.Until - now) / 1000.0
                let slack = 1e-12 * seconds
                equal (lease, true) (lease, (left = seconds || (seconds - slack <= left && left < seconds + 5.0 + slack)))))

    testcase "token: one that ran out is asked for again" (fun () ->
        let mutable logins = 0

        let source (until: double) =
            logins <- 0

            Token.Source(fun () ->
                logins <- logins + 1
                { Text = "t" + string logins; Until = until })

        let lasting = source infinity
        equal ("t1", "t1") (lasting (), lasting ())
        let over = source 0.0
        equal ("t1", "t2") (over (), over ()))

let private children () : unit =
    let ask (command: string) = Child.ask "store" command [] [] (fun _ -> false)
    let run (lines: string list) = ask (script lines)

    testcase "child: much on its standard error does not hold it up" (fun () ->
        equal (Some "S") (run [ "head -c 300000 /dev/zero >&2"; "echo S" ]))

    testcase "child: one that closes its standard error is not at its end" (fun () ->
        equal (Some "S") (run [ "exec 2>&-"; "sleep 0.2"; "echo S" ]))

    testcase "child: it is read where a program holds every thread of the pool" (fun () ->
        equal (Some "S") (withoutpool (fun () -> run [ "sleep 0.2"; "echo why >&2"; "echo S" ])))

    testcase "child: its standard input is at its end" (fun () -> equal (Some "S") (run [ "cat"; "echo S" ]))

    testcase "child: one line break at the end is not the secret's" (fun () ->
        for printed, secret in [ "S", "S"; "S\\n", "S"; "S\\n\\n", "S\n"; "S\\r\\n", "S\r"; "", "" ] do
            equal (Some secret) (run [ "printf '" + printed + "'" ]))

    testcase "child: one that is killed has not answered" (fun () ->
        refused "sekreto: store error: exit 137" (fun () -> run [ "echo S"; "kill -9 $$" ]))

    testcase "child: one that prints without end is stopped" (fun () ->
        for lines in [ [ "yes" ]; [ "yes >&2" ] ] do
            let command = script lines

            refused ("sekreto: cannot run " + command + ": it wrote more than 1 MiB") (fun () -> ask command))

    testcase "child: a bare name is looked for on PATH alone" (fun () ->
        let command = script [ "echo S" ]
        let name = Path.GetFileName command
        let saved = Environment.CurrentDirectory
        Environment.CurrentDirectory <- folder

        try
            refused ("sekreto: cannot run " + name + ": not found on PATH") (fun () -> ask name)
            equal (Some "S") (ask ("./" + name))
            let path = Environment.GetEnvironmentVariable "PATH"

            // A file that cannot be run is passed over.
            let other = Directory.CreateDirectory(newpath "").FullName
            File.WriteAllText(Path.Combine(other, name), "")
            withenv [ "PATH", other + "::" + folder + ":" + path ] (fun () -> equal (Some "S") (ask name))

            // To a shell, an empty entry is the current folder.
            withenv [ "PATH", other + "::" + path ] (fun () ->
                refused ("sekreto: cannot run " + name + ": not found on PATH") (fun () -> ask name))
        finally
            Environment.CurrentDirectory <- saved)

    testcase "child: a program that is not there" (fun () ->
        let command = newpath ""
        holds ("sekreto: cannot run " + command + ": ") (refusal (fun () -> ask command)))

let run () : unit =
    answers ()
    requests ()
    tokens ()
    children ()
