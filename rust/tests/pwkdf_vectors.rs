use hpqc::pwkdf::{Params, schemes};

fn derive(params: &Params, passphrase: &[u8], salt: &[u8], len: usize) -> String {
    let kdf = schemes::by_name("Argon2id").unwrap();
    let mut out = vec![0u8; len];
    kdf.derive(passphrase, salt, params, &mut out).unwrap();
    hex::encode(out)
}

/// The Argon2 reference implementation's vectors use 8-byte salts, below
/// the 16 bytes hpqc requires, so these come from Go's
/// `golang.org/x/crypto/argon2.IDKey`, an implementation independent of the
/// Rust crate. `IDKey(password, salt, time, memory, threads, keyLen)`.
#[test]
fn argon2id_matches_go() {
    let p = |s| Params::parse(s).unwrap();
    // IDKey(bytes.Repeat({1}, 32), bytes.Repeat({2}, 16), 3, 32, 4, 32)
    assert_eq!(
        derive(&p("m=32,t=3,p=4"), &[1; 32], &[2; 16], 32),
        "03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e"
    );
    // IDKey("", "0123456789abcdef", 1, 64, 1, 64)
    assert_eq!(
        derive(&p("m=64,t=1,p=1"), b"", b"0123456789abcdef", 64),
        "5d200bc2543c549efb25adca2bc6cbcc6f8e36b2e8b0ee61f57b6f4c516625fe\
         c831b5c581e6c7ea5f98c3608697b8d47f8fbf81a28ec0a8fa09f230d84f5d00"
    );
}

/// The `rfc9106-low-memory` profile, 64 MiB.
#[test]
fn argon2id_low_memory_profile_matches_go() {
    let kdf = schemes::by_name("Argon2id").unwrap();
    let params = kdf.profile("rfc9106-low-memory").unwrap();
    // IDKey("correct horse battery staple", "0123456789abcdef", 3, 65536, 4, 32)
    assert_eq!(
        derive(
            &params,
            b"correct horse battery staple",
            b"0123456789abcdef",
            32
        ),
        "efb51f9a76584f6dd6a4f7942a1a2f6ae5a6e4ec5142ff674dfd5d27eb45e446"
    );
}

/// Parameters travel as text next to the scheme name.
#[test]
fn params_survive_a_header() {
    let kdf = schemes::by_name("Argon2id").unwrap();
    let header = format!("{} {}", kdf.name(), kdf.default_params());
    assert_eq!(header, "Argon2id m=2097152,t=1,p=4");
    let (name, params) = header.split_once(' ').unwrap();
    let params = Params::parse(params).unwrap();
    assert_eq!(params, kdf.default_params());
    schemes::by_name(name)
        .unwrap()
        .check_params(&params)
        .unwrap();
}
