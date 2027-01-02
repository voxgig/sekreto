#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;

use voxgig_sekreto::{Options, ProviderSpec, Sekreto};

/// Bytes, and the text that the canonical port reads from them.
const TEXTS: &[(&[u8], &str)] = &[
    (b"tok-\xC3\xA9\xE2\x98\x83\xF0\x9F\x98\x80", "tok-\u{E9}\u{2603}\u{1F600}"),
    (b"tok-\xFF", "tok-\u{FFFD}"),
    (b"tok-\xE9-end", "tok-\u{FFFD}-end"),
    (b"tok-\xE2\x98", "tok-\u{FFFD}"),
    (b"tok-\xE2\x98-end", "tok-\u{FFFD}-end"),
    (b"tok-\xF0\x9F\x98", "tok-\u{FFFD}"),
    (b"tok-\x80", "tok-\u{FFFD}"),
    (b"tok-\xC0\xAF", "tok-\u{FFFD}\u{FFFD}"),
    (b"tok-\xED\xA0\x80", "tok-\u{FFFD}\u{FFFD}\u{FFFD}"),
    (b"tok-\xE0\x80\xAF", "tok-\u{FFFD}\u{FFFD}\u{FFFD}"),
    (b"tok-\xF4\x90\x80\x80", "tok-\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}"),
    (b"tok-\xF5\x80\x80\x80", "tok-\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}"),
];

fn answer(spec: ProviderSpec) -> String {
    let weaker = ProviderSpec {
        name: "weaker".to_string(),
        values: [("API_TOKEN".to_string(), "weaker".to_string())].into(),
        ..ProviderSpec::of("memory")
    };
    let mut secrets = Sekreto::new(Options {
        providers: vec![spec, weaker],
        ..Default::default()
    })
    .expect("a chain of built-ins");

    secrets
        .get("api.token")
        .unwrap_or_else(|err| err.message)
}

#[test]
fn a_text_that_is_not_utf8_is_read_as_the_canonical_reads_it() {
    let dir = std::env::temp_dir().join(format!("sekreto-text-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("a folder");
    let here = dir.to_str().expect("a path").to_string();

    for (raw, want) in TEXTS {
        fs::write(dir.join("API_TOKEN"), raw).expect("a secret file");
        // The byte in the comment must not cost the file its key.
        let lines = [b"# cl\xE9\nAPI_TOKEN=".as_slice(), raw, b"\n".as_slice()].concat();
        fs::write(dir.join(".env"), lines).expect("a .env file");
        std::env::set_var("SEKRETO_TEXT_API_TOKEN", OsStr::from_bytes(raw));

        let file = ProviderSpec {
            dir: here.clone(),
            ..ProviderSpec::of("file")
        };
        let dotenv = ProviderSpec {
            file: format!("{}/.env", here),
            ..ProviderSpec::of("dotenv")
        };
        let env = ProviderSpec {
            prefix: "SEKRETO_TEXT_".to_string(),
            ..ProviderSpec::of("env")
        };

        assert_eq!(*want, answer(file), "file: {:x?}", raw);
        assert_eq!(*want, answer(dotenv), "dotenv: {:x?}", raw);
        assert_eq!(*want, answer(env), "env: {:x?}", raw);
    }

    fs::remove_dir_all(&dir).expect("the folder goes");
}
