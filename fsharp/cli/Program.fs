/// A small app that needs a secret: it reads `api.token` and calls an API that
/// asks for it.
///
/// Usage: dotnet SekretoCli.dll <url> [--source <source>] [--store <name>]
module Voxgig.Sekreto.Cli.Program

open System
open System.Collections.Generic
open System.Globalization
open System.Text
open System.Text.RegularExpressions
open Voxgig.Plugin
open Voxgig.Sekreto
open Voxgig.Sekreto.Plugins

let private LANG = "fsharp"

/// The options of each source, with the variable that states each one.
let private SOURCES: Map<string, (string * string) list> =
    Map
        [ "env", [ "prefix", "SEKRETO_PREFIX" ]
          "dotenv", [ "file", "SEKRETO_DOTENV" ]
          "file", [ "dir", "SEKRETO_FILEDIR" ]
          "hashicorp",
          [ "addr", "VAULT_ADDR"
            "token", "VAULT_TOKEN"
            "mount", "VAULT_MOUNT"
            "vaultnamespace", "VAULT_NAMESPACE" ]
          "boru", [ "command", "BORU_COMMAND"; "namespace", "BORU_NAMESPACE"; "home", "BORU_HOME" ]
          "boruwire", [ "addr", "BORU_ADDR"; "token", "BORU_TOKEN"; "namespace", "BORU_NAMESPACE" ]
          "awssecrets", [ "region", "AWS_REGION"; "addr", "AWS_ENDPOINT" ]
          "awsparams", [ "region", "AWS_REGION"; "addr", "AWS_ENDPOINT"; "prefix", "AWS_PARAM_PREFIX" ]
          "gcpsecrets", [ "project", "GCP_PROJECT"; "addr", "GCP_ADDR"; "metadataaddr", "GCP_METADATA_ADDR" ]
          "azuresecrets",
          [ "vault", "AZURE_VAULT"
            "token", "AZURE_TOKEN"
            "tenant", "AZURE_TENANT"
            "clientid", "AZURE_CLIENT_ID"
            "clientsecret", "AZURE_CLIENT_SECRET"
            "loginaddr", "AZURE_LOGIN_ADDR"
            "imdsaddr", "AZURE_IMDS_ADDR" ]
          "onepassword", [ "addr", "OP_CONNECT_HOST"; "token", "OP_CONNECT_TOKEN"; "vault", "OP_VAULT" ]
          "doppler",
          [ "token", "DOPPLER_TOKEN"
            "project", "DOPPLER_PROJECT"
            "config", "DOPPLER_CONFIG"
            "addr", "DOPPLER_ADDR" ]
          "infisical",
          [ "addr", "INFISICAL_ADDR"
            "token", "INFISICAL_TOKEN"
            "clientid", "INFISICAL_CLIENT_ID"
            "clientsecret", "INFISICAL_CLIENT_SECRET"
            "project", "INFISICAL_PROJECT"
            "environment", "INFISICAL_ENV"
            "path", "INFISICAL_PATH" ]
          "secretspec",
          [ "command", "SECRETSPEC_COMMAND"
            "file", "SECRETSPEC_FILE"
            "profile", "SECRETSPEC_PROFILE"
            "backend", "SECRETSPEC_PROVIDER"
            "reason", "SECRETSPEC_REASON" ]
          "minivault",
          [ "file", "SEKRETO_VAULT_FILE"
            "vaultkey", "SEKRETO_VAULT_KEY"
            "passphrase", "SEKRETO_VAULT_PASSPHRASE" ] ]

let private variable (name: string) : string =
    string (Environment.GetEnvironmentVariable name)

let private stated (options: (string * string) list) : (string * obj) list =
    [ for option, name in options -> option, variable name ]

/// JavaScript's `parseInt`: what follows the digits is dropped, and no digits
/// are no number.
let private kvof (text: string) : obj =
    let found = Regex.Match(text, @"^[\t-\r\p{Z}\uFEFF]*([+-]?[0-9]+)")

    if found.Success then
        Double.Parse(found.Groups[1].Value, CultureInfo.InvariantCulture)
    else
        null

let private authof (httpmethod: string) : obj =
    if "" = httpmethod then
        null
    else
        Json.map (
            ("method", httpmethod)
            :: stated
                [ "role", "VAULT_ROLE"
                  "jwtfile", "VAULT_JWT_FILE"
                  "roleid", "VAULT_ROLE_ID"
                  "secretid", "VAULT_SECRET_ID" ]
        )

let private specof (source: string) : ProviderEntry =
    // The same vault, through its server.
    let kind = if "boruwire" = source then "boru" else source
    let spec = Json.map (("kind", kind) :: stated SOURCES[source])

    match source with
    | "file" when "" = variable "SEKRETO_FILEDIR" -> spec["dir"] <- "/run/secrets"
    | "hashicorp" ->
        spec["kv"] <- kvof (variable "VAULT_KV")
        spec["auth"] <- authof (variable "VAULT_AUTH")
    | _ -> ()

    Spec spec

/// The store of one source, or the chain an app would have: what a developer
/// sets first, and the shared vaults last.
let private chainfor (source: string) : ProviderEntry list =
    if SOURCES.ContainsKey source then
        [ specof source ]
    else
        List.map specof [ "env"; "dotenv"; "hashicorp"; "boru" ]

/// SEKRETO_REFUSE lists the methods that no request may have.
let private refusing () : Refuse option =
    Option.ofObj (Environment.GetEnvironmentVariable "SEKRETO_REFUSE")
    |> Option.map (fun listed ->
        let methods = listed.Split ',' |> Array.map _.Trim()

        fun verb url ->
            if Array.contains verb methods then
                Some(Exception("refused " + verb + " " + url))
            else
                None)

/// What follows an argument, where it is there.
let private following (args: string array) (name: string) : string option =
    Array.tryFindIndex ((=) name) args
    |> Option.bind (fun index -> Array.tryItem (index + 1) args)

let private call (url: string) (source: string) (store: string) (secrets: Sekreto) (token: string) : int =
    let headers = [ "authorization", "Bearer " + token; "x-sekreto-lang", LANG ]
    let res = Http.fetchjson "GET" url headers None None

    match res.Status, res.Body with
    | 200, (:? ProviderSpec as body) ->
        [ "ok", box true
          "lang", LANG
          "source", source
          "store", store
          "caller", body.GetValueOrDefault "caller" ]
        |> Json.map
        |> Json.text
        |> printfn "%s"

        0
    | _, body ->
        eprintfn "sekreto-cli: %s" (secrets.Redact(Json.text body))
        1

[<EntryPoint>]
let main args =
    // Whatever the locale is, or is not.
    Console.OutputEncoding <- UTF8Encoding false

    let given = Array.tryHead args |> Option.filter (fun url -> "" <> url)
    let url = defaultArg given "http://127.0.0.1:8099/whoami"
    let source = defaultArg (following args "--source") "chain"
    let store = defaultArg (following args "--store") ""

    let failed (code: int) (err: exn) : int =
        eprintfn "sekreto-cli: %s" err.Message
        code

    try
        let secrets =
            Sekreto
                { SekretoOptions.Default with
                    Plugins = Plugins.all
                    Providers = chainfor source
                    Refuse = refusing () }

        let token =
            if "" = store then
                secrets.Get "api.token"
            else
                secrets.GetFrom(store, "api.token")

        try
            call url source store secrets token
        with err ->
            failed 1 err
    with err ->
        failed 2 err
