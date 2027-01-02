/// The harness, and the chains, files and servers of the tests.
///
/// No third-party test framework, as in omni's own F# port: a check that fails
/// raises, and the program ends with the number of cases that did.
module Voxgig.Sekreto.Test.Suite

open System
open System.Collections.Concurrent
open System.Globalization
open System.IO
open System.Net
open System.Net.Sockets
open System.Text
open System.Threading
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins

let mutable only: string option = None
let mutable passcount = 0
let mutable failcount = 0

let testcase (name: string) (body: unit -> unit) : unit =
    if only |> Option.forall name.Contains then
        try
            body ()
            passcount <- passcount + 1
            printfn "ok   - %s" name
        with err ->
            failcount <- failcount + 1
            printfn "FAIL - %s\n%O" name err

let equal (want: 'a) (got: 'a) : unit =
    if want <> got then
        failwithf "expected %A, got %A" want got

let holds (part: string) (text: string) : unit =
    if not (text.Contains part) then
        failwithf "expected [%s] in: %s" part text

let lacks (part: string) (text: string) : unit =
    if text.Contains part then
        failwithf "expected no [%s] in: %s" part text

/// The error that a call raises.
let raised (call: unit -> 'a) : exn =
    let outcome =
        try
            Ok(call ())
        with err ->
            Error err

    match outcome with
    | Error err -> err
    | Ok got -> failwithf "expected an error, got %A" got

/// The message of the SekretoError that a call raises.
let refusal (call: unit -> 'a) : string =
    match raised call with
    | :? SekretoError as err -> err.Message
    | err -> failwithf "expected a SekretoError, got %O" err

let refused (message: string) (call: unit -> 'a) : unit = equal message (refusal call)

// --- chains

let spec (kind: string) (options: (string * obj) list) : ProviderEntry =
    Spec(Json.map (("kind", kind) :: options))

/// A chain that may name every kind, and reads each secret anew.
let chain (providers: ProviderEntry list) : Sekreto =
    Sekreto
        { SekretoOptions.Default with
            Plugins = Plugins.all
            Providers = providers
            Cache = false }

// --- files

let folder: string =
    (Directory.CreateTempSubdirectory "sekreto-fsharp-").FullName

/// A path that nothing is at yet.
let newpath (name: string) : string =
    Path.Combine(folder, Guid.NewGuid().ToString "N" + name)

let newfile (text: string) : string =
    let file = newpath ""
    File.WriteAllText(file, text)
    file

/// A shell script that can be run.
let script (lines: string list) : string =
    let file = newfile (String.Join("\n", "#!/bin/sh" :: lines) + "\n")
    File.SetUnixFileMode(file, UnixFileMode.UserRead ||| UnixFileMode.UserWrite ||| UnixFileMode.UserExecute)
    file

/// A folder of this repository, found from the test program upwards.
let repofolder (path: string) : string =
    let rec up (dir: DirectoryInfo) =
        if isNull dir then
            failwithf "sekreto: %s not found" path

        let found = Path.Combine(dir.FullName, path)
        if Directory.Exists found then found else up dir.Parent

    up (DirectoryInfo AppContext.BaseDirectory)

// --- the surroundings

let withenv (variables: (string * string) list) (body: unit -> unit) : unit =
    let before = [ for name, _ in variables -> name, Environment.GetEnvironmentVariable name ]
    let set = List.iter (fun (name: string, value: string) -> Environment.SetEnvironmentVariable(name, value))
    set variables

    try
        body ()
    finally
        set before

let inculture (name: string) (body: unit -> unit) : unit =
    let saved = CultureInfo.CurrentCulture
    CultureInfo.CurrentCulture <- CultureInfo name

    try
        body ()
    finally
        CultureInfo.CurrentCulture <- saved

// --- servers

type Request =
    { Line: string
      Headers: Map<string, string>
      Body: string }

/// The next request of a connection.
let request (stream: Stream) : Request =
    use bytes = new MemoryStream()

    let rec until (ends: string) : string =
        let text = Encoding.Latin1.GetString(bytes.ToArray())

        if text.EndsWith(ends, StringComparison.Ordinal) then
            text
        else
            match stream.ReadByte() with
            | -1 -> text
            | next ->
                bytes.WriteByte(byte next)
                until ends

    let lines = (until "\r\n\r\n").Split "\r\n" |> List.ofArray

    let headers =
        Map
            [ for line in lines.Tail do
                  match line.Split(": ", 2) with
                  | [| name; value |] -> name.ToLowerInvariant(), value
                  | _ -> () ]

    let body = Array.zeroCreate (headers |> Map.tryFind "content-length" |> Option.map int |> Option.defaultValue 0)
    stream.ReadExactly(Span body)

    { Line = lines.Head.Replace(" HTTP/1.1", "")
      Headers = headers
      Body = Encoding.UTF8.GetString body }

/// The bytes of a whole response.
let response (status: int) (headers: string list) (body: string) : byte[] =
    let body = Encoding.UTF8.GetBytes body

    let head =
        [ "HTTP/1.1 " + string status + " Said"; "content-length: " + string body.Length; "connection: close" ]
        @ headers

    Array.append (Encoding.ASCII.GetBytes(String.Join("\r\n", head) + "\r\n\r\n")) body

/// A server on this machine that answers each request as it is told to, each on a
/// thread of its own: a client may open a connection and then never use it.
type Server(answer: Request -> Stream -> unit) =
    let listener = new TcpListener(IPAddress.Loopback, 0)
    let seen = ConcurrentQueue<Request>()

    let serve (client: TcpClient) =
        use client = client
        use stream = client.GetStream()

        // A client that has read enough hangs up.
        try
            let request = request stream

            if "" <> request.Line then
                seen.Enqueue request
                answer request stream
        with :? IOException ->
            ()

    // Stopping the listener ends the wait, or refuses the next.
    let accept () =
        try
            while true do
                let client = listener.AcceptTcpClient()
                Thread((fun () -> serve client), IsBackground = true).Start()
        with
        | :? SocketException
        | :? InvalidOperationException -> ()

    do
        listener.Start()
        Thread(accept, IsBackground = true).Start()

    member _.Addr = "http://" + string listener.LocalEndpoint
    member _.Seen = List.ofSeq seen

    interface IDisposable with
        member _.Dispose() = listener.Stop()

/// A server that gives each of these requests its answer, and any other a 404.
let serving (answers: (string * int * string) list) : Server =
    new Server(fun request stream ->
        let status, body =
            answers
            |> List.tryPick (fun (line, status, body) -> if line = request.Line then Some(status, body) else None)
            |> Option.defaultValue (404, "{}")

        stream.Write(ReadOnlySpan(response status [] body)))
