mod common;

use hpqc::kem::schemes;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Checks `bytes` against the field `<field>_hex`, or `<field>_sha256_hex`
/// for a large key.
fn check_key(c: &Value, field: &str, bytes: &[u8]) {
    let name = common::str(c, "name");
    if c.get(format!("{field}_hex")).is_some() {
        assert_eq!(
            bytes,
            common::hex(c, &format!("{field}_hex")),
            "{name} {field}"
        );
    } else {
        assert_eq!(
            Sha256::digest(bytes).to_vec(),
            common::hex(c, &format!("{field}_sha256_hex")),
            "{name} {field}"
        );
    }
}

/// Key derivation, encodings and decapsulation of every registered KEM
/// against Go's.
#[test]
fn kem_schemes_match_go() {
    let Some(v) = common::load("testvectors/kem/schemes.json") else {
        return;
    };
    for c in common::cases(&v) {
        let name = common::str(c, "name");
        if common::MISSING_KEMS.contains(&name) {
            continue;
        }
        let scheme = schemes::by_name(common::str(c, "scheme")).unwrap();
        let sk = scheme.derive_key(&common::hex(c, "seed_hex")).unwrap();
        let pk = sk.public_key();
        check_key(c, "public_key", &pk.to_bytes());
        check_key(c, "private_key", &sk.to_bytes());

        let ct = common::hex(c, "ciphertext_hex");
        let ss = scheme.decapsulate(&*sk, &ct).unwrap();
        assert_eq!(*ss, common::hex(c, "shared_secret_hex"), "{name}");

        let parsed = scheme.private_key_from_bytes(&sk.to_bytes()).unwrap();
        assert_eq!(*scheme.decapsulate(&*parsed, &ct).unwrap(), *ss, "{name}");
        let pk2 = scheme.public_key_from_bytes(&pk.to_bytes()).unwrap();
        let (ct2, ss2) = scheme.encapsulate(&*pk2, &mut common::rng()).unwrap();
        assert_eq!(scheme.decapsulate(&*parsed, &ct2).unwrap(), ss2, "{name}");
    }
}
