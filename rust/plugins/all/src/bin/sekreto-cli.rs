
use std::env;
use std::process;
use std::rc::Rc;

use voxgig_sekreto::{AuthSpec, Options, ProviderSpec, Refuse, Sekreto, SekretoError};
use voxgig_sekreto_httpjson::{http, json};
use voxgig_sekreto_plugins::all;

const LANG: &str = "rust";

/// JavaScript's white space, which is not Unicode's.
fn jsspace(ch: char) -> bool {
    matches!(
        ch,
        '\t'..='\r'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// VAULT_KV as the canonical's parseInt(text, 10) reads it: the version,
/// or as JSON the number that a u32 cannot hold.
fn kvof(text: &str) -> (u32, String) {
    let rest = text.trim_start_matches(jsspace);
    let (negative, rest) = match rest.strip_prefix('-') {
        Some(left) => (true, left),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let size = digits.trim_start_matches('0');

    if size.is_empty() {
        return (0, String::new());
    }

    match size.parse::<u32>() {
        Ok(kv) if !negative => (kv, String::new()),
        _ => (0, format!("{}{}", if negative { "-" } else { "" }, size)),
    }
}

fn envor(name: &str, fallback: &str) -> String {
    match env::var(name) {
        Ok(value) if !value.is_empty() => value,
        _ => fallback.to_string(),
    }
}

// SEKRETO_REFUSE: the methods this run refuses, comma-separated - how
// test/integration.sh drives the `refuse` option end to end.
fn refusing() -> Option<Refuse> {
    let listed = env::var("SEKRETO_REFUSE").ok()?;
    let methods: Vec<String> = listed
        .split(',')
        .map(|one| one.trim().to_string())
        .collect();

    Some(Rc::new(move |method: &str, url: &str| {
        if methods.iter().any(|one| one == method) {
            Err(SekretoError::new(format!("refused {} {}", method, url)))
        } else {
            Ok(())
        }
    }))
}

fn chainfor(source: &str) -> Vec<ProviderSpec> {
    let envspec = ProviderSpec {
        prefix: envor("SEKRETO_PREFIX", ""),
        ..ProviderSpec::of("env")
    };

    let dotenvspec = ProviderSpec {
        file: envor("SEKRETO_DOTENV", ".env"),
        ..ProviderSpec::of("dotenv")
    };

    let filespec = ProviderSpec {
        dir: envor("SEKRETO_FILEDIR", "/run/secrets"),
        ..ProviderSpec::of("file")
    };

    // VAULT_AUTH names a login method; without it the provider expects to
    // be handed VAULT_TOKEN.
    let vaultauth = match envor("VAULT_AUTH", "") {
        method if method.is_empty() => None,
        method => Some(AuthSpec {
            method,
            role: envor("VAULT_ROLE", ""),
            jwtfile: envor("VAULT_JWT_FILE", ""),
            roleid: envor("VAULT_ROLE_ID", ""),
            secretid: envor("VAULT_SECRET_ID", ""),
            ..Default::default()
        }),
    };

    let (vaultkv, vaultkvjson) = kvof(&envor("VAULT_KV", ""));

    let hashicorpspec = ProviderSpec {
        addr: envor("VAULT_ADDR", ""),
        token: envor("VAULT_TOKEN", ""),
        mount: envor("VAULT_MOUNT", ""),
        kv: vaultkv,
        kvjson: vaultkvjson,
        vaultnamespace: envor("VAULT_NAMESPACE", ""),
        auth: vaultauth,
        ..ProviderSpec::of("hashicorp")
    };

    let boruspec = ProviderSpec {
        command: envor("BORU_COMMAND", "boru"),
        namespace: envor("BORU_NAMESPACE", ""),
        home: envor("BORU_HOME", ""),
        ..ProviderSpec::of("boru")
    };

    // The same vault over its wire protocol (`boru vault serve`) instead
    // of the CLI: an address plus a capability token from `vault grant`.
    let boruwirespec = ProviderSpec {
        addr: envor("BORU_ADDR", ""),
        token: envor("BORU_TOKEN", ""),
        namespace: envor("BORU_NAMESPACE", ""),
        ..ProviderSpec::of("boru")
    };

    let awssecretsspec = ProviderSpec {
        region: envor("AWS_REGION", ""),
        addr: envor("AWS_ENDPOINT", ""),
        ..ProviderSpec::of("awssecrets")
    };

    let awsparamsspec = ProviderSpec {
        region: envor("AWS_REGION", ""),
        addr: envor("AWS_ENDPOINT", ""),
        prefix: envor("AWS_PARAM_PREFIX", ""),
        ..ProviderSpec::of("awsparams")
    };

    let gcpspec = ProviderSpec {
        project: envor("GCP_PROJECT", ""),
        addr: envor("GCP_ADDR", ""),
        metadataaddr: envor("GCP_METADATA_ADDR", ""),
        ..ProviderSpec::of("gcpsecrets")
    };

    let azurespec = ProviderSpec {
        vault: envor("AZURE_VAULT", ""),
        token: envor("AZURE_TOKEN", ""),
        tenant: envor("AZURE_TENANT", ""),
        clientid: envor("AZURE_CLIENT_ID", ""),
        clientsecret: envor("AZURE_CLIENT_SECRET", ""),
        loginaddr: envor("AZURE_LOGIN_ADDR", ""),
        imdsaddr: envor("AZURE_IMDS_ADDR", ""),
        ..ProviderSpec::of("azuresecrets")
    };

    let onepasswordspec = ProviderSpec {
        addr: envor("OP_CONNECT_HOST", ""),
        token: envor("OP_CONNECT_TOKEN", ""),
        vault: envor("OP_VAULT", ""),
        ..ProviderSpec::of("onepassword")
    };

    let dopplerspec = ProviderSpec {
        token: envor("DOPPLER_TOKEN", ""),
        project: envor("DOPPLER_PROJECT", ""),
        config: envor("DOPPLER_CONFIG", ""),
        addr: envor("DOPPLER_ADDR", ""),
        ..ProviderSpec::of("doppler")
    };

    // SecretSpec's own environment variables where it has them, so a
    // shell already set up for secretspec needs nothing further.
    let secretspecspec = ProviderSpec {
        command: envor("SECRETSPEC_COMMAND", "secretspec"),
        file: envor("SECRETSPEC_FILE", ""),
        profile: envor("SECRETSPEC_PROFILE", ""),
        backend: envor("SECRETSPEC_PROVIDER", ""),
        reason: envor("SECRETSPEC_REASON", ""),
        ..ProviderSpec::of("secretspec")
    };

    // The mini vault, read-only here: the CLI is an app that needs a
    // secret, and writing one is a separate act with its own API.
    let minivaultspec = ProviderSpec {
        file: envor("SEKRETO_VAULT_FILE", ""),
        vaultkey: envor("SEKRETO_VAULT_KEY", ""),
        passphrase: envor("SEKRETO_VAULT_PASSPHRASE", ""),
        ..ProviderSpec::of("minivault")
    };

    let infisicalspec = ProviderSpec {
        addr: envor("INFISICAL_ADDR", ""),
        token: envor("INFISICAL_TOKEN", ""),
        clientid: envor("INFISICAL_CLIENT_ID", ""),
        clientsecret: envor("INFISICAL_CLIENT_SECRET", ""),
        project: envor("INFISICAL_PROJECT", ""),
        environment: envor("INFISICAL_ENV", ""),
        path: envor("INFISICAL_PATH", ""),
        ..ProviderSpec::of("infisical")
    };

    match source {
        "env" => vec![envspec],
        "dotenv" => vec![dotenvspec],
        "file" => vec![filespec],
        "hashicorp" => vec![hashicorpspec],
        "boru" => vec![boruspec],
        "boruwire" => vec![boruwirespec],
        "awssecrets" => vec![awssecretsspec],
        "awsparams" => vec![awsparamsspec],
        "gcpsecrets" => vec![gcpspec],
        "azuresecrets" => vec![azurespec],
        "onepassword" => vec![onepasswordspec],
        "doppler" => vec![dopplerspec],
        "infisical" => vec![infisicalspec],
        "secretspec" => vec![secretspecspec],
        "minivault" => vec![minivaultspec],
        // The default: the chain an app would actually ship with - local
        // overrides first, shared vaults last.
        _ => vec![envspec, dotenvspec, hashicorpspec, boruspec],
    }
}

fn run() -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();

    let url = args
        .first()
        .cloned()
        .unwrap_or_else(|| "http://127.0.0.1:8099/whoami".to_string());

    let source = match args.iter().position(|arg| "--source" == arg) {
        Some(at) if at + 1 < args.len() => args[at + 1].clone(),
        _ => "chain".to_string(),
    };

    // --store names a store outright: the secret must come from that one, not
    // from whichever provider happens to answer first.
    let store = match args.iter().position(|arg| "--store" == arg) {
        Some(at) if at + 1 < args.len() => args[at + 1].clone(),
        _ => String::new(),
    };

    let mut secrets = match Sekreto::new(Options {
        plugins: all(),
        providers: chainfor(&source),
        refuse: refusing(),
        ..Default::default()
    }) {
        Ok(secrets) => secrets,
        Err(err) => {
            eprintln!("sekreto-cli: {}", err);
            return 2;
        }
    };

    let found = if store.is_empty() {
        secrets.get("api.token")
    } else {
        secrets.getfrom(&store, "api.token")
    };

    let token = match found {
        Ok(token) => token,
        Err(err) => {
            eprintln!("sekreto-cli: {}", err);
            return 2;
        }
    };

    let bearer = format!("Bearer {}", token);

    let response = match http::getwith(
        &url,
        &[("Authorization", &bearer), ("X-Sekreto-Lang", LANG)],
    ) {
        Ok(response) => response,
        Err(err) => {
            eprintln!("sekreto-cli: {}", secrets.redact(&err));
            return 1;
        }
    };

    if 200 != response.status {
        // Never print the token itself, even when the call fails.
        eprintln!("sekreto-cli: {}", secrets.redact(&response.body));
        return 1;
    }

    let caller = json::parse(&response.body)
        .and_then(|body| body.get("caller").map(|value| value.text()))
        .unwrap_or_default();

    // Assembled field by field: the shared JSON model sorts map keys, and
    // every port must print the same bytes.
    println!(
        "{{\"ok\":true,\"lang\":{},\"source\":{},\"store\":{},\"caller\":{}}}",
        json::quote(LANG),
        json::quote(&source),
        json::quote(&store),
        json::quote(&caller)
    );

    0
}

fn main() {
    process::exit(run());
}
