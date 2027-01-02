
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use voxgig_sekreto::voxgig_plugin::value::{parse, Value};
use voxgig_sekreto::{
    specof, AuthSpec, Options, ProviderSpec, Sekreto, SekretoError, BUILTIN_KINDS, PLUGIN_KINDS,
};
use voxgig_sekreto_plugins::{all, hashicorp};

const KINDS: [&str; 11] = [
    "awsparams",
    "awssecrets",
    "azuresecrets",
    "boru",
    "doppler",
    "gcpsecrets",
    "hashicorp",
    "infisical",
    "minivault",
    "onepassword",
    "secretspec",
];

fn sorted(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list
}

fn here() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_full_set_holds_every_kind() {
    let names = sorted(all().iter().map(|one| one.name.clone()).collect());
    assert_eq!(KINDS.to_vec(), names);

    // ...and the core's list of what ships as a plugin says the same. It
    // is what tells a typo from a plugin nobody passed in, so a kind added
    // on one side and not the other would give the wrong advice.
    assert_eq!(
        KINDS.to_vec(),
        sorted(PLUGIN_KINDS.iter().map(|k| k.to_string()).collect())
    );
}

// Naming a kind is not enough: a kind can be in the catalog and still fail
// to build. Construction is what the CLI does before any network.
#[test]
fn every_kind_builds_from_a_spec() {
    let mut every: Vec<String> = BUILTIN_KINDS.iter().map(|k| k.to_string()).collect();
    every.extend(KINDS.iter().map(|k| k.to_string()));
    let every = sorted(every);

    let chain: Vec<ProviderSpec> = every
        .iter()
        .map(|kind| ProviderSpec {
            addr: "http://127.0.0.1:8200".to_string(),
            token: "t".to_string(),
            dir: "/tmp".to_string(),
            file: "/tmp/.env".to_string(),
            passphrase: "p".to_string(),
            ..ProviderSpec::of(kind)
        })
        .collect();

    let secrets = Sekreto::new(Options {
        plugins: all(),
        providers: chain,
        ..Default::default()
    })
    .expect("every kind builds");

    assert_eq!(every, secrets.stores());
    assert_eq!(every, secrets.host().list().keys());

    for entry in secrets.host().list().keys() {
        assert_eq!(
            Some("live"),
            secrets.host().list().get(entry.as_str()).as_str(),
            "{} is not live",
            entry
        );
    }
}

#[test]
fn the_cli_passes_the_full_set() {
    let src = std::fs::read_to_string(here().join("src/bin/sekreto-cli.rs")).expect("the CLI");

    assert!(src.contains("use voxgig_sekreto_plugins::all;"), "{}", src);
    assert!(src.contains("plugins: all(),"), "{}", src);
}

// --- what a consumer sees ----------------------------------------------

#[test]
fn one_plugin_is_enough_for_a_chain_that_names_only_it() {
    let mut secrets = Sekreto::new(Options {
        plugins: vec![hashicorp::plugin()],
        providers: vec![
            ProviderSpec {
                values: BTreeMap::from([("API_TOKEN".to_string(), "tok01".to_string())]),
                ..ProviderSpec::of("memory")
            },
            ProviderSpec {
                name: "prod".to_string(),
                addr: "https://vault.example.com".to_string(),
                token: "t".to_string(),
                ..ProviderSpec::of("hashicorp")
            },
        ],
        ..Default::default()
    })
    .expect("one plugin is enough");

    assert_eq!(vec!["memory", "prod"], secrets.stores());
    assert_eq!(
        vec!["memory", "hashicorp:https://vault.example.com/secret"],
        secrets.sources()
    );
    assert_eq!("tok01", secrets.get("api.token").unwrap());

    // The plugin host is what the chain is made of, and it reads like the
    // chain: the kind, or kind$store for a named store.
    assert_eq!(vec!["hashicorp$prod", "memory"], secrets.host().list().keys());
    assert_eq!(
        vec!["dotenv", "env", "file", "hashicorp", "memory"],
        secrets.catalog().names()
    );

    // ...and a kind that was not passed in is refused, naming the fix.
    let err = Sekreto::new(Options {
        plugins: vec![hashicorp::plugin()],
        providers: vec![ProviderSpec {
            token: "t".to_string(),
            ..ProviderSpec::of("doppler")
        }],
        ..Default::default()
    })
    .err()
    .expect("doppler was not passed in");

    assert_eq!(
        "sekreto: unknown provider kind: doppler \
         (available: dotenv, env, file, hashicorp, memory)"
            .to_string()
            + " - doppler is a sekreto plugin, not built in: pass it in the plugins option",
        err.message()
    );
}

// A provider that refuses its own configuration returns a SekretoError
// from inside the plugin's `define`. The spec pins that message byte for
// byte, so it must come back out of the host as itself - not wrapped as
#[test]
fn a_refusal_comes_back_out_as_itself() {
    let err = Sekreto::new(Options {
        plugins: vec![hashicorp::plugin()],
        providers: vec![ProviderSpec {
            addr: "http://127.0.0.1:1".to_string(),
            token: "t".to_string(),
            kv: 3,
            ..ProviderSpec::of("hashicorp")
        }],
        ..Default::default()
    })
    .err()
    .expect("kv: 3 is not a KV version");

    assert_eq!("sekreto: hashicorp: unsupported kv version: 3", err.message());
    assert!(
        matches!(err, voxgig_sekreto::ChainError::Sekreto(_)),
        "{:?}",
        err
    );
}

// A document's `iterations` is none given, a count a stretch runs, or
// `u32::MAX`, which the vault refuses.
#[test]
fn a_documents_round_count_is_a_count_or_none() {
    let cases = [
        ("null", 0),
        ("0", 0),
        ("\"\"", 0),
        ("false", 0),
        ("1", 1),
        ("1000", 1000),
        ("1000.0", 1000),
        ("2147483647", 2147483647),
        ("1.5", u32::MAX),
        ("\"5\"", u32::MAX),
        ("\"five\"", u32::MAX),
        ("true", u32::MAX),
        ("[1000]", u32::MAX),
        ("{\"a\":1}", u32::MAX),
        ("-1", u32::MAX),
        ("2147483648", u32::MAX),
        ("4294967297", u32::MAX),
        ("1e21", u32::MAX),
    ];

    let absent = specof(&parse("{\"kind\":\"minivault\"}").expect("absent"));
    assert_eq!(0, absent.iterations, "absent");

    for (written, want) in cases {
        let document = format!("{{\"kind\":\"minivault\",\"iterations\":{}}}", written);
        let read = specof(&parse(&document).expect(written));

        assert_eq!(want, read.iterations, "iterations: {}", written);
    }
}

// A document's kv reaches the store's check as it was written, by `specof`
// and by `kvjson` alike. Read as a u32 on the way, "two" and 1.5 passed for
// none given, and 4294967297 for version 1.
#[test]
fn a_documents_kv_is_judged_as_written() {
    let cases = [
        ("1", ""),
        ("2", ""),
        ("1.0", ""),
        ("null", ""),
        ("0", ""),
        ("\"\"", ""),
        ("false", ""),
        ("3", "3"),
        ("1.5", "1.5"),
        ("\"two\"", "two"),
        ("\"1\"", "1"),
        ("true", "true"),
        ("-1", "-1"),
        ("4294967297", "4294967297"),
        ("[1]", "[1]"),
        ("{\"a\":1}", "{\"a\":1}"),
    ];

    for (written, refused) in cases {
        let document = format!(
            "{{\"kind\":\"hashicorp\",\"addr\":\"http://127.0.0.1:1\",\"token\":\"t\",\"kv\":{}}}",
            written
        );
        let read = specof(&parse(&document).expect(written));
        let set = ProviderSpec {
            addr: "http://127.0.0.1:1".to_string(),
            token: "t".to_string(),
            kvjson: written.to_string(),
            ..ProviderSpec::of("hashicorp")
        };

        for spec in [read, set] {
            let got = Sekreto::new(Options {
                plugins: vec![hashicorp::plugin()],
                providers: vec![spec],
                ..Default::default()
            })
            .err()
            .map(|err| err.message())
            .unwrap_or_default();

            let wanted = if refused.is_empty() {
                String::new()
            } else {
                format!("sekreto: hashicorp: unsupported kv version: {}", refused)
            };

            assert_eq!(wanted, got, "kv: {}", written);
        }
    }
}

#[test]
fn a_kvjson_that_is_not_json_is_refused_as_written() {
    for written in ["1 2", "2]", "[1}", "1,", "nullx", "falsey", "\u{a0}1"] {
        let got = Sekreto::new(Options {
            plugins: vec![hashicorp::plugin()],
            providers: vec![ProviderSpec {
                addr: "http://127.0.0.1:1".to_string(),
                token: "t".to_string(),
                kvjson: written.to_string(),
                ..ProviderSpec::of("hashicorp")
            }],
            ..Default::default()
        })
        .err()
        .map(|err| err.message());

        let want = format!("sekreto: hashicorp: unsupported kv version: {}", written);
        assert_eq!(Some(want), got);
    }
}

// Options can hold a number that JSON has no text for. An infinite kv is
// no version, and NaN is none given, as the address asked shows.
#[test]
fn an_infinite_kv_is_no_version() {
    let cases = [
        (f64::INFINITY, "sekreto: hashicorp: unsupported kv version: Infinity"),
        (f64::NEG_INFINITY, "sekreto: hashicorp: unsupported kv version: -Infinity"),
        (f64::NAN, "asked http://127.0.0.1:1/v1/secret/data/api"),
    ];

    for (held, want) in cases {
        let document = "{\"kind\":\"hashicorp\",\"addr\":\"http://127.0.0.1:1\",\"token\":\"t\"}";
        let mut options = parse(document).expect(document);
        options.set("kv", Value::Num(held));

        let got = Sekreto::new(Options {
            plugins: vec![hashicorp::plugin()],
            providers: vec![specof(&options)],
            refuse: Some(Rc::new(|_, url| Err(SekretoError::new(format!("asked {}", url))))),
            ..Default::default()
        })
        .and_then(|mut secrets| Ok(secrets.get("api.token")?))
        .err()
        .map(|err| err.message())
        .unwrap_or_default();

        assert_eq!(want, got, "kv: {}", held);
    }
}

#[test]
fn a_jwt_file_that_is_not_utf8_is_read() {
    let file = std::env::temp_dir().join(format!("sekreto-jwt-{}", std::process::id()));
    std::fs::write(&file, b"a.jwt\xFF\n").expect("a jwt file");

    let err = Sekreto::new(Options {
        plugins: vec![hashicorp::plugin()],
        providers: vec![ProviderSpec {
            addr: "https://vault.test".to_string(),
            auth: Some(AuthSpec {
                method: "kubernetes".to_string(),
                role: "r".to_string(),
                jwtfile: file.display().to_string(),
                ..Default::default()
            }),
            ..ProviderSpec::of("hashicorp")
        }],
        refuse: Some(Rc::new(|_, url| Err(SekretoError::new(format!("asked {}", url))))),
        ..Default::default()
    })
    .and_then(|mut secrets| Ok(secrets.get("api.token")?))
    .err()
    .expect("no store is asked");

    std::fs::remove_file(&file).expect("the file goes");
    assert_eq!("asked https://vault.test/v1/auth/kubernetes/login", err.message());
}

// --- what each crate actually links ------------------------------------

// The dependency list of one plugin crate, as its manifest declares it.
fn depsof(crate_dir: &str) -> Vec<String> {
    let manifest = here().join("..").join(crate_dir).join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
        .unwrap_or_else(|_| panic!("no manifest at {}", manifest.display()));

    let mut out = Vec::new();
    let mut inside = false;

    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = "[dependencies]" == line;
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(line.split('=').next().unwrap_or("").trim().to_string());
    }

    sorted(out)
}

// One plugin depends on itself, the core, the host library and - only if
// it dials one - the shared HTTP client. It never depends on another
// plugin, and it never names a TLS crate directly.
#[test]
fn one_plugin_links_only_what_it_needs() {
    assert_eq!(
        vec![
            "voxgig_plugin",
            "voxgig_sekreto",
            "voxgig_sekreto_httpjson"
        ],
        depsof("hashicorp")
    );

    // secretspec reads its own CLI and nothing else, so it takes no HTTP
    // client - and therefore no TLS anywhere in its closure. If that ever
    // stops being true it is a real change, not a tidy-up.
    assert_eq!(vec!["voxgig_plugin", "voxgig_sekreto"], depsof("secretspec"));

    assert_eq!(
        vec!["rustls", "voxgig_sekreto", "webpki-roots"],
        depsof("httpjson")
    );

    for kind in ["hashicorp", "boru", "aws", "gcpsecrets", "azuresecrets",
                 "onepassword", "doppler", "infisical", "secretspec"] {
        for named in depsof(kind) {
            assert!(
                !named.starts_with("rustls") && !named.starts_with("webpki"),
                "{} names a TLS crate directly - it belongs in httpjson",
                kind
            );
            assert!(
                named.starts_with("voxgig_"),
                "{} depends on {}, which is not a voxgig crate",
                kind,
                named
            );
        }
    }
}

// The full set is BUILT, not held: `all()` is a function returning fresh
// one kind calls that kind's own crate and links nothing else.
#[test]
fn the_full_set_is_built_on_demand() {
    let first = all();
    let second = all();

    assert_eq!(11, first.len());
    assert_eq!(11, second.len());

    // Each plugin crate is its own directory with its own manifest, which
    // is what makes "depend on one" a thing a consumer can actually do.
    for kind in ["hashicorp", "boru", "aws", "gcpsecrets", "azuresecrets",
                 "onepassword", "doppler", "infisical", "secretspec", "minivault",
                 "httpjson"] {
        let manifest = here().join("..").join(kind).join("Cargo.toml");
        assert!(
            Path::new(&manifest).exists(),
            "no crate at {}",
            manifest.display()
        );
    }
}
