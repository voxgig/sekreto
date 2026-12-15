use voxgig_sekreto_minivault::*;

fn main() {
    let mut args = std::env::args().skip(1);
    let base = args
        .next()
        .unwrap_or_else(|| "test/fixture/minivault-rs.skmv".to_string());
    let path = args
        .next()
        .unwrap_or_else(|| "test/fixture/minivault-rs-rekey.skmv".to_string());

    if std::path::Path::new(&path).exists() {
        panic!("exists: {}", path);
    }
    std::fs::copy(&base, &path).expect("copy");

    for (key, passphrase) in [
        ("master", "fixture-master"),
        ("reader", "fixture-reader"),
        ("writer", "fixture-writer"),
    ] {
        openvault(&VaultOptions {
            file: path.clone(),
            key: key.to_string(),
            passphrase: passphrase.to_string(),
            ..Default::default()
        })
        .expect("openvault")
        .rekey(passphrase, &RekeyOptions { iterations: 1000 })
        .expect(key);
    }

    let size = std::fs::metadata(&path).expect("stat").len();
    println!("{}: {} bytes", path, size);
}
