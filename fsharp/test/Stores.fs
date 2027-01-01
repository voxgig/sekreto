/// The store clients: what each asks of its store, and what it makes of the
/// answers.
module Voxgig.Sekreto.Test.Stores

open System
open System.Collections.Generic
open System.Globalization
open System.IO
open System.Threading
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins
open Voxgig.Sekreto.Test.Suite

type private Outcome =
    | Found of string
    | Missing
    | Fails of string

/// What the kind makes of a lookup of `api.token`.
let private outcome (kind: string) (options: (string * obj) list) : Outcome =
    let secrets = chain [ spec kind options ]

    try
        match secrets.TryGet "api.token" with
        | Some secret -> Found secret
        | None -> Missing
    with :? SekretoError as err ->
        Fails err.Message

let private recent (stamp: string) : bool =
    let style = DateTimeStyles.AssumeUniversal ||| DateTimeStyles.AdjustToUniversal
    let time = DateTime.ParseExact(stamp, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture, style)
    abs (DateTime.UtcNow - time).TotalMinutes < 5.0

/// An AWS signature reads `signed` where it is right for what arrived, and now.
let private authorized (request: Request) (stated: string) : string =
    match stated.Split([| '='; '/'; ',' |]) with
    | [| "AWS4-HMAC-SHA256 Credential"; keyid; _; region; service; _; _; _; _; _ |] ->
        let signature =
            Sigv4.sigv4
                { Method = "POST"
                  Url = "http://" + request.Headers["host"] + "/"
                  Headers = [ for name in [ "content-type"; "x-amz-target" ] -> name, request.Headers[name] ]
                  Body = request.Body
                  Service = service
                  Region = region
                  KeyId = keyid
                  Secret = "SECRET"
                  Session = request.Headers |> Map.tryFind "x-amz-security-token" |> Option.defaultValue ""
                  DateTime = request.Headers["x-amz-date"] }

        if ("authorization", stated) = signature.Head && recent request.Headers["x-amz-date"] then
            "signed for " + service + " in " + region + " by " + keyid
        else
            stated
    | _ -> stated

/// All that a client sent, but for what the address and the day decide.
let private sent (request: Request) : string =
    let headers =
        [ for KeyValue(name, value) in request.Headers do
              match name with
              | "host"
              | "content-length"
              | "x-amz-date" -> ()
              | "authorization" -> name + ": " + authorized request value
              | _ -> name + ": " + value ]

    String.Join("\n", request.Line :: headers @ [ if "" <> request.Body then request.Body ])

/// A conversation: each request that the client has to send, with the answer
/// that it gets, and what comes of them. `{addr}` is the server's address.
let private told
    (kind: string)
    (what: string)
    (options: (string * obj) list)
    (turns: (string * int * string) list)
    (wanted: Outcome)
    : unit =
    testcase (kind + ": " + what) (fun () ->
        let answers = Queue turns

        use server =
            new Server(fun _ stream ->
                let _, status, body = answers.Dequeue()
                stream.Write(ReadOnlySpan(response status [] body)))

        let here (text: string) = text.Replace("{addr}", server.Addr)

        let options =
            [ for name, value in options ->
                  name,
                  match value with
                  | :? string as text -> box (here text)
                  | _ -> value ]

        let got = outcome kind options

        equal [ for asked, _, _ in turns -> here asked ] (List.map sent server.Seen)

        match wanted with
        | Fails message -> equal (Fails(here message)) got
        | _ -> equal wanted got)

/// One that fails or misses before it asks anything.
let private untold (kind: string) (what: string) (options: (string * obj) list) (wanted: Outcome) : unit =
    told kind what options [] wanted

let private hashicorp () : unit =
    let told = told "hashicorp"
    let untold = untold "hashicorp"
    let stated: (string * obj) list = [ "addr", "{addr}"; "token", "t" ]
    let read = "GET /v1/secret/data/api\nx-vault-token: t"

    told "a field, in the second version" stated [ read, 200, """{"data":{"data":{"token":"S","n":1}}}""" ] (Found "S")

    told
        "a field, in the first version, of a mount and a namespace"
        [ "addr", "{addr}/"; "token", "t"; "kv", 1; "mount", "kv"; "vaultnamespace", "team" ]
        [ "GET /v1/kv/api\nx-vault-namespace: team\nx-vault-token: t", 200, """{"data":{"token":"S"}}""" ]
        (Found "S")

    for body, secret in
        [ """{"data":{"data":{"token":1e21}}}""", "1e+21"
          """{"data":{"data":{"token":false}}}""", "false"
          """{"data":{"data":{"token":""}}}""", ""
          """{"data":{"data":{"token":[1,null,"a"]}}}""", "1,,a"
          """{"data":{"data":{"token":{}}}}""", "[object Object]" ] do
        told ("a value that is no text, " + secret) stated [ read, 200, body ] (Found secret)

    told "no such path" stated [ read, 404, """{"errors":[]}""" ] Missing

    for body in
        [ "{}"
          "null"
          "[]"
          """{"data":{"data":null}}"""
          """{"data":{"data":{"other":"S"}}}"""
          """{"data":{"data":{"token":null}}}""" ] do
        told ("no such field, " + body) stated [ read, 200, body ] Missing

    told
        "a refusal is no miss"
        stated
        [ read, 403, "{}" ]
        (Fails "sekreto: hashicorp error: 403: {addr}/v1/secret/data/api")

    let approle =
        Json.map [ "method", "approle"; "roleid", "r"; "secretid", "s\"" ]

    let login = "POST /v1/auth/approle/login\ncontent-type: text/plain; charset=utf-8\n"
    let asked = login + """{"role_id":"r","secret_id":"s\""}"""

    told
        "an approle login"
        [ "addr", "{addr}"; "auth", approle ]
        [ asked, 200, """{"auth":{"client_token":"t","lease_duration":3600}}"""
          read, 200, """{"data":{"data":{"token":"S"}}}""" ]
        (Found "S")

    told
        "a login under a mount and a namespace"
        [ "addr", "{addr}"
          "vaultnamespace", "team"
          "auth", Json.map [ "method", "kubernetes"; "mount", "k8s"; "role", "r"; "jwt", "j" ] ]
        [ "POST /v1/auth/k8s/login\ncontent-type: text/plain; charset=utf-8\nx-vault-namespace: team\n"
          + """{"role":"r","jwt":"j"}""",
          200,
          """{"auth":{"client_token":"t"}}"""
          "GET /v1/secret/data/api\nx-vault-namespace: team\nx-vault-token: t", 404, "{}" ]
        Missing

    told
        "a Kubernetes login with the token of a file"
        [ "addr", "{addr}"; "auth", Json.map [ "method", "kubernetes"; "jwtfile", newfile " j\n" ] ]
        [ "POST /v1/auth/kubernetes/login\ncontent-type: text/plain; charset=utf-8\n" + """{"role":"","jwt":"j"}""",
          200,
          """{"auth":{"client_token":"t"}}"""
          read, 404, "{}" ]
        Missing

    for status, body in [ 403, "{}"; 200, "{}"; 200, """{"auth":{"client_token":""}}""" ] do
        told
            ("a login without a token, " + string status + " " + body)
            [ "addr", "{addr}"; "auth", approle ]
            [ asked, status, body ]
            (Fails("sekreto: hashicorp login failed: " + string status + ": {addr}/v1/auth/approle/login"))

    let nofile = newpath ""

    for auth, message in
        [ null, "no token and no auth method"
          Json.map [ "method", "ldap" ], "unknown auth method: ldap"
          Json.map [], "unknown auth method: undefined"
          Json.map [ "method", "kubernetes"; "jwtfile", nofile ], "cannot read jwt file " + nofile ] do
        untold message [ "addr", "{addr}"; "auth", auth ] (Fails("sekreto: hashicorp: " + message))

    // Where the tests run in a pod, there is one.
    let mounted = "/var/run/secrets/kubernetes.io/serviceaccount/token"

    if not (File.Exists mounted) then
        untold
            "the token of a pod, where no file is stated"
            [ "addr", "{addr}"; "auth", Json.map [ "method", "kubernetes" ] ]
            (Fails("sekreto: hashicorp: cannot read jwt file " + mounted))

    for kv, version in [ box 2, 2; box 2.0, 2; box 1uy, 1; null, 2; box 0, 2 ] do
        testcase ("hashicorp: version " + string version + " as " + sprintf "%A" kv) (fun () ->
            use server = serving []
            equal Missing (outcome "hashicorp" [ "addr", server.Addr; "token", "t"; "kv", kv ])
            let path = if 1 = version then "/v1/secret/api" else "/v1/secret/data/api"
            equal [ "GET " + path ] (server.Seen |> List.map _.Line))

    for kv, shown in [ box 3, "3"; box "2", "2"; box true, "true"; box 1.5, "1.5" ] do
        testcase ("hashicorp: no version " + sprintf "%A" kv) (fun () ->
            refused ("sekreto: hashicorp: unsupported kv version: " + shown) (fun () ->
                chain [ spec "hashicorp" [ "kv", kv ] ]))

let private boru () : unit =
    let stated: (string * obj) list =
        [ "addr", "{addr}/"; "token", "t"; "mount", "kv"; "namespace", "prod" ]

    let read = "GET /v1/kv/data/prod/api.token\nx-vault-token: t"
    told "boru" "a value from its server" stated [ read, 200, """{"data":{"data":{"value":"S"}}}""" ] (Found "S")
    told "boru" "no such value" stated [ read, 404, "{}" ] Missing
    told "boru" "an answer without one" stated [ read, 200, """{"data":{"data":{"token":"S"}}}""" ] Missing

    told
        "boru"
        "a failure of its server"
        stated
        [ read, 500, "oops" ]
        (Fails "sekreto: boru serve error: 500: {addr}/v1/kv/data/prod/api.token")

    let command (lines: string list) (options: (string * obj) list) =
        outcome "boru" (("command", script lines) :: options)

    testcase "boru: a value from its command" (fun () ->
        let lines = [ """printf '%s|' "$@" "$BORU_HOME"; echo; echo""" ]
        equal (Found "vault|get|--reveal|api.token||\n") (command lines [])

        equal
            (Found "vault|get|--reveal|prod:api.token|/vaults|\n")
            (command lines [ "namespace", "prod"; "home", "/vaults" ]))

    testcase "boru: only an alias that it does not know is a miss" (fun () ->
        equal Missing (command [ "echo 'boru: no alias named api.token' >&2"; "exit 1" ] [])

        equal
            (Fails "sekreto: boru vault error: vault is locked")
            (command [ "echo hidden"; "echo ' vault is locked ' >&2"; "exit 1" ] [])

        equal (Fails "sekreto: boru vault error: exit 3") (command [ "exit 3" ] []))

let private secretspec () : unit =
    let command (lines: string list) (options: (string * obj) list) =
        outcome "secretspec" (("command", script lines) :: options)

    testcase "secretspec: a value from its command" (fun () ->
        let lines = [ """printf '%s|' "$@" """ ]
        equal (Found "get|API_TOKEN|--reason|sekreto|") (command lines [])

        let options: (string * obj) list =
            [ "file", "/spec.toml"; "backend", "keyring"; "profile", "prod"; "reason", "a test"; "prefix", "APP_" ]

        equal
            (Found "--file|/spec.toml|get|APP_API_TOKEN|--provider|keyring|--profile|prod|--reason|a test|")
            (command lines options))

    testcase "secretspec: only a secret that it does not find is a miss" (fun () ->
        equal Missing (command [ "echo \"Error: Secret 'API_TOKEN' not found\" >&2"; "exit 1" ] [])

        equal
            (Fails "sekreto: secretspec error: Error: Secret 'OTHER' not found")
            (command [ "echo \"Error: Secret 'OTHER' not found\" >&2"; "exit 1" ] []))

let private aws () : unit =
    let stated: (string * obj) list =
        [ "addr", "{addr}"; "region", "eu-west-1"; "keyid", "AKID"; "secret", "SECRET" ]

    let asked service target extra body =
        "POST /\nauthorization: signed for "
        + service
        + " in eu-west-1 by AKID\ncontent-type: application/x-amz-json-1.1\n"
        + extra
        + "x-amz-target: "
        + target
        + "\n"
        + body

    let secret = asked "secretsmanager" "secretsmanager.GetSecretValue" "" """{"SecretId":"api"}"""
    let secrets what status body = told "awssecrets" what stated [ secret, status, body ]
    secrets "a field of a JSON secret" 200 """{"SecretString":"{\"token\":\"S\"}"}""" (Found "S")
    secrets "a field that is not there" 200 """{"SecretString":"{\"other\":\"S\"}"}""" Missing
    secrets "a text has the field value alone" 200 """{"SecretString":"S"}""" Missing
    secrets "bytes have the field value alone" 200 """{"SecretBinary":"Uw=="}""" Missing
    secrets "neither" 200 "{}" Missing
    secrets "no such secret" 400 """{"__type":"com.amazonaws#ResourceNotFoundException"}""" Missing

    for status, body in
        [ 400, """{"__type":"ParameterNotFound"}"""
          400, "{}"
          403, """{"__type":"ResourceNotFoundException"}""" ] do
        secrets
            ("another failure, " + string status + " " + body)
            status
            body
            (Fails("sekreto: aws secretsmanager error: " + string status))

    testcase "awssecrets: the secret that is no JSON object is the field value" (fun () ->
        for answer, outcome in
            [ """{"SecretString":"S"}""", Ok "S"
              """{"SecretString":"[1]"}""", Ok "[1]"
              """{"SecretString":"{\"value\":5}"}""", Ok "5"
              """{"SecretBinary":" w6\nk= "}""", Ok "é"
              """{"SecretBinary":"w6k"}""", Error "sekreto: aws secretsmanager: undecodable secret" ] do
            use server = serving [ "POST /", 200, answer ]

            let secrets =
                chain
                    [ spec "awssecrets" [ "addr", server.Addr; "region", "r"; "keyid", "AKID"; "secret", "SECRET" ] ]

            match outcome with
            | Ok secret -> equal secret (secrets.Get "token")
            | Error message -> refused message (fun () -> secrets.Get "token"))

    let parameter name =
        asked
            "ssm"
            "AmazonSSM.GetParameter"
            "x-amz-security-token: SESSION\n"
            ("{\"Name\":\"" + name + "\",\"WithDecryption\":true}")

    let session = ("session", box "SESSION") :: stated

    told
        "awsparams"
        "a parameter, with a session"
        session
        [ parameter "/api/token", 200, """{"Parameter":{"Value":"S"}}""" ]
        (Found "S")

    told
        "awsparams"
        "no such parameter, under a prefix"
        (("prefix", "/app") :: session)
        [ parameter "/app/api/token", 400, """{"__type":"ParameterNotFound"}""" ]
        Missing

    told
        "awsparams"
        "another failure"
        session
        [ parameter "/api/token", 400, """{"__type":"ResourceNotFoundException"}""" ]
        (Fails "sekreto: aws ssm error: 400")

    // The environment of the tests may have its own.
    let bare =
        [ for name in
              [ "AWS_REGION"
                "AWS_DEFAULT_REGION"
                "AWS_ACCESS_KEY_ID"
                "AWS_SECRET_ACCESS_KEY"
                "AWS_SESSION_TOKEN" ] -> name, null ]

    withenv bare (fun () ->
        untold
            "awssecrets"
            "no region"
            [ "keyid", "AKID"; "secret", "SECRET" ]
            (Fails "sekreto: aws: no region (set region or AWS_REGION)")

        for half in [ "keyid"; "secret" ] do
            untold
                "awsparams"
                ("no credentials, but for the " + half)
                [ "region", "r"; half, "AKID" ]
                (Fails "sekreto: aws: no credentials (set keyid/secret or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)"))

    let variables =
        [ "AWS_REGION", ""
          "AWS_DEFAULT_REGION", "eu-west-1"
          "AWS_ACCESS_KEY_ID", "AKID"
          "AWS_SECRET_ACCESS_KEY", "SECRET"
          "AWS_SESSION_TOKEN", "SESSION" ]

    // Where it is another year.
    inculture "th-TH" (fun () ->
        withenv variables (fun () ->
            told
                "awsparams"
                "a region and credentials of the environment"
                [ "addr", "{addr}" ]
                [ parameter "/api/token", 200, """{"Parameter":{"Value":"S"}}""" ]
                (Found "S")))

    testcase "aws: nothing that prints a request to sign shows what signs it" (fun () ->
        let input =
            { Method = "POST"
              Url = "https://ssm.eu-west-1.amazonaws.com/"
              Headers = []
              Body = "{}"
              Service = "ssm"
              Region = "eu-west-1"
              KeyId = "AKID"
              Secret = "SECRET"
              Session = "SESSION"
              DateTime = "20150830T123600Z" }

        for text in [ string input; sprintf "%A" input ] do
            equal "Sigv4Input POST https://ssm.eu-west-1.amazonaws.com/" text)

    testcase "aws: a request is signed alike in any culture" (fun () ->
        let input =
            { Method = "options"
              Url = "https://iam.amazonaws.com/?b=2&a&c=%7E%20x&a="
              Headers = [ "X-ID", " 1  2 ~~ 3 ~" ]
              Body = ""
              Service = "iam"
              Region = "us-east-1"
              KeyId = "AKID"
              Secret = "SECRET"
              Session = ""
              DateTime = "20150830T123600Z" }

        inculture "tr-TR" (fun () ->
            equal
                [ "authorization",
                  "AWS4-HMAC-SHA256 Credential=AKID/20150830/us-east-1/iam/aws4_request, "
                  + "SignedHeaders=host;x-amz-date;x-id, "
                  + "Signature=f2ae856b803a3244045881bd6d4755e3ef95210bd2c0a3002b6d02bd93fc1729"
                  "x-amz-date", "20150830T123600Z" ]
                (Sigv4.sigv4 input)))

let private gcpsecrets () : unit =
    let told = told "gcpsecrets"
    let untold = untold "gcpsecrets"
    let stated: (string * obj) list = [ "addr", "{addr}"; "token", "t"; "project", "p" ]
    let read = "GET /v1/projects/p/secrets/api_token/versions/latest:access\nauthorization: Bearer t"
    told "a secret" stated [ read, 200, """{"payload":{"data":"w6kK"}}""" ] (Found "é\n")
    told "no such secret" stated [ read, 404, "{}" ] Missing
    told "an answer without one" stated [ read, 200, """{"payload":{"data":5}}""" ] Missing

    told
        "a secret that is not base64"
        stated
        [ read, 200, """{"payload":{"data":"S!"}}""" ]
        (Fails "sekreto: gcp: undecodable secret")

    told
        "a refusal"
        stated
        [ read, 403, "{}" ]
        (Fails "sekreto: gcp error: 403: {addr}/v1/projects/p/secrets/api_token/versions/latest:access")

    untold "no project" [ "addr", "{addr}"; "token", "t" ] (Fails "sekreto: gcp: no project")

    let metadata =
        "GET /computeMetadata/v1/instance/service-accounts/default/token\nmetadata-flavor: Google"

    withenv [ "GOOGLE_OAUTH_ACCESS_TOKEN", null; "GCE_METADATA_HOST", null ] (fun () ->
        let machine: (string * obj) list = [ "addr", "{addr}"; "metadataaddr", "{addr}/"; "project", "p" ]

        told
            "the token of the machine's account"
            machine
            [ metadata, 200, """{"access_token":"t","expires_in":3599}"""; read, 404, "{}" ]
            Missing

        for status in [ 200; 404 ] do
            told
                ("no token from the machine, " + string status)
                machine
                [ metadata, status, "{}" ]
                (Fails "sekreto: gcp: no token and metadata server did not answer"))

    withenv [ "GOOGLE_OAUTH_ACCESS_TOKEN", "t" ] (fun () ->
        told "a token of the environment" [ "addr", "{addr}"; "project", "p" ] [ read, 404, "{}" ] Missing)

    testcase "gcpsecrets: a metadata server of the environment" (fun () ->
        use server = serving []

        withenv [ "GOOGLE_OAUTH_ACCESS_TOKEN", null; "GCE_METADATA_HOST", server.Addr.Substring 7 ] (fun () ->
            equal
                (Fails "sekreto: gcp: no token and metadata server did not answer")
                (outcome "gcpsecrets" [ "project", "p" ])

            equal [ metadata ] (List.map sent server.Seen)))

let private azuresecrets () : unit =
    let told = told "azuresecrets"
    let untold = untold "azuresecrets"
    let read = "GET /secrets/api-token?api-version=7.4\nauthorization: Bearer t"
    let stated: (string * obj) list = [ "vault", "{addr}"; "token", "t" ]
    told "a secret" stated [ read, 200, """{"value":"S"}""" ] (Found "S")
    told "no such secret" stated [ read, 404, "{}" ] Missing
    told "an answer without one" stated [ read, 200, """{"value":null}""" ] Missing
    told "a refusal" stated [ read, 401, "{}" ] (Fails "sekreto: azure error: 401: {addr}/secrets/api-token")

    told
        "another version of the API"
        (("apiversion", "2025-07-01") :: stated)
        [ "GET /secrets/api-token?api-version=2025-07-01\nauthorization: Bearer t", 404, "{}" ]
        Missing

    untold "no vault" [ "token", "t" ] (Fails "sekreto: azure: no vault")

    let client: (string * obj) list =
        [ "vault", "{addr}/"; "loginaddr", "{addr}/"; "tenant", "ten"; "clientid", "a b"; "clientsecret", "s&'" ]

    let login =
        "POST /ten/oauth2/v2.0/token\ncontent-type: application/x-www-form-urlencoded\n"
        + "grant_type=client_credentials&client_id=a%20b&client_secret=s%26'"
        + "&scope=https%3A%2F%2Fvault.azure.net%2F.default"

    told
        "a client's login"
        client
        [ login, 200, """{"access_token":"t","expires_in":"3599"}"""; read, 404, "{}" ]
        Missing

    told "a login without a token" client [ login, 200, "{}" ] (Fails "sekreto: azure login failed: 200")
    told "a login refused" client [ login, 401, "{}" ] (Fails "sekreto: azure login failed: 401")

    untold
        "a login in the open"
        [ "vault", "{addr}"
          "loginaddr", "http://login.example.com"
          "tenant", "t"
          "clientid", "i"
          "clientsecret", "s" ]
        (Fails "sekreto: refusing to send a token in plaintext to http://login.example.com (use https)")

    let identity =
        "GET /metadata/identity/oauth2/token?api-version=2018-02-01"
        + "&resource=https%3A%2F%2Fvault.azure.net\nmetadata: true"

    // A client without its secret is none.
    let machine: (string * obj) list =
        [ "vault", "{addr}"; "imdsaddr", "{addr}/"; "tenant", "ten"; "clientid", "i" ]

    told "the machine's identity" machine [ identity, 200, """{"access_token":"t"}"""; read, 404, "{}" ] Missing

    told
        "no identity"
        machine
        [ identity, 400, "{}" ]
        (Fails "sekreto: azure: no token, no client credentials, and IMDS did not answer")

let private onepassword () : unit =
    let told = told "onepassword"
    let stated: (string * obj) list = [ "addr", "{addr}/"; "token", "t"; "vault", "dev" ]
    let asked (path: string) = "GET /v1/vaults" + path + "\nauthorization: Bearer t"
    let vaults = asked "", 200, """[null,{"id":"v0","name":"prod"},{"id":"v1","name":"dev"}]"""
    let find = asked "/v1/items?filter=title%20eq%20%22api.token%22"
    let found = find, 200, """[{"id":"i1"},{"id":"i2"}]"""
    let item = asked "/v1/items/i1"

    for what, fields, outcome in
        [ "the password", """[{"label":"value","value":"L"},{"purpose":"PASSWORD","value":"S"}]""", Found "S"
          "the field that is labelled value", """[null,{"label":"value","value":"S"}]""", Found "S"
          "a password without a value", """[{"label":"value","value":"L"},{"purpose":"PASSWORD"}]""", Missing
          "no such field", """[{"label":"other","value":"L"}]""", Missing
          "no fields", "null", Missing ] do
        told what stated [ vaults; found; item, 200, "{\"fields\":" + fields + "}" ] outcome

    told "no such item" stated [ vaults; find, 200, "[]" ] Missing

    told
        "a vault by its id"
        [ "addr", "{addr}"; "token", "t"; "vault", "v1" ]
        [ vaults; find, 200, "[]" ]
        Missing

    told
        "no such vault"
        [ "addr", "{addr}"; "token", "t"; "vault", "none" ]
        [ vaults ]
        (Fails "sekreto: onepassword: no vault named none")

    told "no list of vaults" stated [ asked "", 403, "{}" ] (Fails "sekreto: onepassword error: 403: listing vaults")
    told "no list" stated [ asked "", 200, "{}" ] (Fails "sekreto: onepassword error: 200: listing vaults")

    told
        "no list of items"
        stated
        [ vaults; find, 500, "{}" ]
        (Fails "sekreto: onepassword error: 500: finding api.token")

    told
        "an item that cannot be read"
        stated
        [ vaults; found; item, 404, "{}" ]
        (Fails "sekreto: onepassword error: 404: reading api.token")

    untold "onepassword" "no address" [ "token", "t"; "vault", "v" ] (Fails "sekreto: onepassword: no addr")
    untold "onepassword" "no vault" [ "addr", "{addr}"; "token", "t" ] (Fails "sekreto: onepassword: no vault")

let private doppler () : unit =
    let told = told "doppler"
    let download = "GET /v3/configs/config/secrets/download?format=json"
    let stated: (string * obj) list = [ "addr", "{addr}/"; "token", "t" ]
    told "a secret" stated [ download + "\nauthorization: Bearer t", 200, """{"API_TOKEN":"S"}""" ] (Found "S")

    told
        "of a project and a config"
        (("project", "a b") :: ("config", "prd") :: stated)
        [ download + "&project=a%20b&config=prd\nauthorization: Bearer t", 200, """{"API_TOKEN":null}""" ]
        Missing

    for status, body in [ 401, "{}"; 200, "null"; 200, "5"; 200, "[]" ] do
        told
            ("no secrets, " + string status + " " + body)
            stated
            [ download + "\nauthorization: Bearer t", status, body ]
            (Fails("sekreto: doppler error: " + string status))

let private infisical () : unit =
    let told = told "infisical"
    let untold = untold "infisical"

    let stated: (string * obj) list =
        [ "addr", "{addr}/"; "token", "t"; "project", "w 1"; "environment", "prod" ]

    let read =
        "GET /api/v3/secrets/raw/API_TOKEN?workspaceId=w%201&environment=prod&secretPath=%2F\nauthorization: Bearer t"

    told "a secret" stated [ read, 200, """{"secret":{"secretValue":"S"}}""" ] (Found "S")
    told "no such secret" stated [ read, 404, "{}" ] Missing
    told "an answer without one" stated [ read, 200, "{}" ] Missing
    told "a refusal" stated [ read, 403, "{}" ] (Fails "sekreto: infisical error: 403")

    told
        "under a path"
        (("path", "/app/db") :: stated)
        [ read.Replace("%2F", "%2Fapp%2Fdb"), 404, "{}" ]
        Missing

    let machine: (string * obj) list =
        [ "addr", "{addr}"; "clientid", "i"; "clientsecret", "s"; "project", "w 1"; "environment", "prod" ]

    let login =
        "POST /api/v1/auth/universal-auth/login\ncontent-type: application/json\n"
        + """{"clientId":"i","clientSecret":"s"}"""

    told "a login" machine [ login, 200, """{"accessToken":"t","expiresIn":7200}"""; read, 404, "{}" ] Missing
    told "a login without a token" machine [ login, 200, "{}" ] (Fails "sekreto: infisical login failed: 200")

    for half in [ "clientid"; "clientsecret" ] do
        untold
            ("no credentials, but for the " + half)
            [ "addr", "{addr}"; half, "i"; "project", "w"; "environment", "prod" ]
            (Fails "sekreto: infisical: no token and no client credentials")

    for left in [ "project"; "environment" ] do
        untold
            ("no " + left)
            (stated |> List.filter (fun (name, _) -> left <> name))
            (Fails "sekreto: infisical: no project/environment")

let private every () : unit =
    let refuse: Refuse = fun verb url -> Some(exn (verb + " " + url))

    testcase "stores: the address that each asks where none is stated" (fun () ->
        let none: (string * obj) list = []
        let keys: (string * obj) list = [ "keyid", "AKID"; "secret", "SECRET" ]
        let token = ("token", box "t")
        let client: (string * obj) list = [ "tenant", "ten"; "clientid", "i"; "clientsecret", "s" ]

        let variables =
            [ "AWS_REGION", "cn-north-1"
              "AWS_DEFAULT_REGION", "eu-west-1"
              "GOOGLE_OAUTH_ACCESS_TOKEN", null
              "GCE_METADATA_HOST", null ]

        withenv variables (fun () ->
            for kind, options, asked in
                [ "awssecrets", keys, "POST https://secretsmanager.cn-north-1.amazonaws.com.cn/"
                  "awsparams", ("region", "eu-west-1") :: keys, "POST https://ssm.eu-west-1.amazonaws.com/"
                  "gcpsecrets",
                  [ "project", "p" ],
                  "GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
                  "gcpsecrets",
                  [ "project", "p"; token ],
                  "GET https://secretmanager.googleapis.com/v1/projects/p/secrets/api_token/versions/latest:access"
                  "azuresecrets",
                  [ "vault", "httpvault"; token ],
                  "GET https://httpvault.vault.azure.net/secrets/api-token?api-version=7.4"
                  "azuresecrets",
                  [ "vault", "https://corp.example.com"; token ],
                  "GET https://corp.example.com/secrets/api-token?api-version=7.4"
                  "azuresecrets",
                  [ "vault", "corp" ],
                  "GET http://169.254.169.254/metadata/identity/oauth2/token"
                  + "?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net"
                  "azuresecrets",
                  ("vault", "corp") :: client,
                  "POST https://login.microsoftonline.com/ten/oauth2/v2.0/token"
                  "doppler", none, "GET https://api.doppler.com/v3/configs/config/secrets/download?format=json"
                  "infisical",
                  [ "project", "p"; "environment", "e"; token ],
                  "GET https://app.infisical.com/api/v3/secrets/raw/API_TOKEN"
                  + "?workspaceId=p&environment=e&secretPath=%2F" ] do
                let secrets = chain [ spec kind (("refuse", refuse) :: options) ]
                equal asked (raised (fun () -> secrets.TryGet "api.token")).Message))

    testcase "stores: no credential to an address in the open" (fun () ->
        for kind in
            [ "hashicorp"
              "boru"
              "awssecrets"
              "awsparams"
              "gcpsecrets"
              "azuresecrets"
              "onepassword"
              "doppler"
              "infisical" ] do
            let addr = if "azuresecrets" = kind then "vault" else "addr"
            let others = [ "token"; "region"; "keyid"; "secret"; "project"; "environment"; "vault" ]

            let stated: (string * obj) list = [ "refuse", refuse; addr, "http://store.example.com" ]

            let options =
                [ for name in others do
                      if addr <> name then
                          name, box "x" ]

            let secrets = chain [ spec kind (stated @ options) ]

            refused "sekreto: refusing to send a token in plaintext to http://store.example.com (use https)" (fun () ->
                secrets.TryGet "api.token"))

    testcase "stores: what each is called in the list of sources" (fun () ->
        let none: (string * string) list = []

        for source, kind, options in
            [ "hashicorp:a/secret", "hashicorp", [ "addr", "a" ]
              "hashicorp:a/kv", "hashicorp", [ "addr", "a"; "mount", "kv" ]
              "boru", "boru", none
              "boru:n", "boru", [ "namespace", "n" ]
              "boru:a", "boru", [ "addr", "a/"; "namespace", "n" ]
              "secretspec", "secretspec", none
              "secretspec:b", "secretspec", [ "backend", "b" ]
              "awssecrets:r", "awssecrets", [ "region", "r" ]
              "awsparams:r/p", "awsparams", [ "region", "r"; "prefix", "/p" ]
              "gcpsecrets:p", "gcpsecrets", [ "project", "p" ]
              "azuresecrets:v", "azuresecrets", [ "vault", "v" ]
              "onepassword:v", "onepassword", [ "vault", "v" ]
              "doppler", "doppler", [ "config", "c" ]
              "doppler:p/c", "doppler", [ "project", "p"; "config", "c" ]
              "infisical:p/e", "infisical", [ "project", "p"; "environment", "e" ]
              "minivault:f", "minivault", [ "file", "f"; "passphrase", "p" ] ] do
            let options = [ for name, text in options -> name, box text ]
            equal [ source ] ((chain [ spec kind options ]).Sources()))

    testcase "stores: a program goes by its own name, and keeps the environment" (fun () ->
        let bin = (Directory.CreateDirectory(newpath "")).FullName

        for name in [ "boru"; "secretspec" ] do
            File.Move(script [ "echo \"$1 $BORU_HOME\"" ], Path.Combine(bin, name))

        let path = bin + ":" + Environment.GetEnvironmentVariable "PATH"

        withenv [ "PATH", path; "BORU_HOME", "/vaults" ] (fun () ->
            equal (Found "vault /vaults") (outcome "boru" [])
            equal (Found "get /vaults") (outcome "secretspec" [])))

let private once () : unit =
    testcase "stores: a login, a vault's id and a download are asked for once" (fun () ->
        use server =
            serving
                [ "POST /v1/auth/approle/login", 200, """{"auth":{"client_token":"t"}}"""
                  "GET /v1/vaults", 200, """[{"id":"v1","name":"dev"}]"""
                  "GET /v1/vaults/v1/items?filter=title%20eq%20%22api.token%22", 200, "[]"
                  "GET /v1/vaults/v1/items?filter=title%20eq%20%22db.pass%22", 200, "[]"
                  "GET /v3/configs/config/secrets/download?format=json", 200, "{}" ]

        let at (options: (string * obj) list) = ("addr", box server.Addr) :: options

        let secrets =
            chain
                [ spec "hashicorp" (at [ "auth", Json.map [ "method", "approle" ] ])
                  spec "onepassword" (at [ "vault", "dev" ])
                  spec "doppler" (at []) ]

        equal (None, None) (secrets.TryGet "api.token", secrets.TryGet "db.pass")

        let asked = server.Seen |> List.countBy _.Line |> List.filter (fun (_, times) -> 1 <> times)
        equal [] asked
        equal 7 server.Seen.Length)

    testcase "stores: a login that ran out is asked for again" (fun () ->
        let logins =
            [ "POST /v1/auth/approle/login", 200, """{"auth":{"client_token":"t","lease_duration":1}}"""
              "GET /computeMetadata/v1/instance/service-accounts/default/token",
              200,
              """{"access_token":"t","expires_in":1}"""
              "POST /ten/oauth2/v2.0/token", 200, """{"access_token":"t","expires_in":"1"}"""
              "GET /metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net",
              200,
              """{"access_token":"t","expires_in":"1"}"""
              "POST /api/v1/auth/universal-auth/login", 200, """{"accessToken":"t","expiresIn":1}""" ]

        use server = serving logins
        let addr = box server.Addr

        withenv [ "GOOGLE_OAUTH_ACCESS_TOKEN", null ] (fun () ->
            let secrets =
                chain
                    [ spec "hashicorp" [ "addr", addr; "auth", Json.map [ "method", "approle" ] ]
                      spec "gcpsecrets" [ "addr", addr; "metadataaddr", addr; "project", "p" ]
                      spec
                          "azuresecrets"
                          [ "vault", addr
                            "loginaddr", addr
                            "tenant", "ten"
                            "clientid", "i"
                            "clientsecret", "s" ]
                      spec "azuresecrets" [ "vault", addr; "imdsaddr", addr ]
                      spec
                          "infisical"
                          [ "addr", addr
                            "clientid", "i"
                            "clientsecret", "s"
                            "project", "p"
                            "environment", "e" ] ]

            let asked () =
                equal None (secrets.TryGet "api.token")
                [ for line, _, _ in logins -> server.Seen |> List.filter (fun seen -> line = seen.Line) |> List.length ]

            equal [ 1; 1; 1; 1; 1 ] (asked ())
            Thread.Sleep 1100
            equal [ 2; 2; 2; 2; 2 ] (asked ())))

    testcase "stores: a failure is not kept" (fun () ->
        let answers = Queue [ 500, "{}"; 200, """{"API_TOKEN":"S"}""" ]

        use server =
            new Server(fun _ stream ->
                let status, body = answers.Dequeue()
                stream.Write(ReadOnlySpan(response status [] body)))

        let secrets = chain [ spec "doppler" [ "addr", server.Addr ] ]
        refused "sekreto: doppler error: 500" (fun () -> secrets.TryGet "api.token")
        equal "S" (secrets.Get "api.token"))

    testcase "stores: an invalid name is asked of no store" (fun () ->
        use server = serving []

        for kind in Providers.KINDS.Plugin do
            let file = newpath ""

            let options: (string * obj) list =
                [ "addr", server.Addr
                  "vault", "v"
                  "project", "p"
                  "file", file
                  "passphrase", "p" ]

            refused "sekreto: invalid name: ../etc" (fun () -> (chain [ spec kind options ]).TryGet "../etc")
            equal false (File.Exists file)

        equal [] server.Seen)

let run () : unit =
    hashicorp ()
    boru ()
    secretspec ()
    aws ()
    gcpsecrets ()
    azuresecrets ()
    onepassword ()
    doppler ()
    infisical ()
    every ()
    once ()
