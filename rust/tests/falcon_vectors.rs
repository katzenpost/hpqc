//! Falcon and its Ed25519 hybrids against hpqc's Go implementation, both
//! ways: Go's vectors here, and vectors from here that Go checks
//! (`sign/schemes/falcon_rust_test.go`).

mod common;

use std::convert::Infallible;

use hpqc::hash::hkdf_blake2b;
use hpqc::rand_core::{TryCryptoRng, TryRng};
use hpqc::sign::ed25519::ed25519_dalek::SigningKey;
use hpqc::sign::schemes;
use serde_json::{Value, json};

/// The Go generator's `deterministicReader`, HKDF-BLAKE2b-512 of a label
/// and a vector name. The Go Falcon vectors are what PQClean makes when it
/// reads its randomness from it.
struct HkdfRng {
    stream: Vec<u8>,
    pos: usize,
}

impl HkdfRng {
    fn new(label: &str, name: &str) -> Self {
        let mut stream = vec![0; 1024];
        let secret = format!("hpqc-vector-seed-{label}");
        hkdf_blake2b(secret.as_bytes(), &[], name.as_bytes(), &mut stream).unwrap();
        Self { stream, pos: 0 }
    }

    fn bytes(label: &str, name: &str, n: usize) -> Vec<u8> {
        let mut out = vec![0; n];
        Self::new(label, name).fill(&mut out);
        out
    }

    fn fill(&mut self, dst: &mut [u8]) {
        dst.copy_from_slice(&self.stream[self.pos..self.pos + dst.len()]);
        self.pos += dst.len();
    }
}

impl TryRng for HkdfRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for HkdfRng {}

/// Given PQClean's random bytes, key generation and signing make Go's keys
/// and signatures byte for byte, and Go's signatures verify.
#[test]
fn falcon_padded_512_matches_go() {
    let Some(v) = common::load("testvectors/primitives/falcon_padded_512.json") else {
        return;
    };
    let scheme = schemes::by_name("Falcon-padded-512").unwrap();
    for c in common::cases(&v) {
        let name = common::str(c, "name");
        let (pk, msg, sig) = (
            common::hex(c, "public_key_hex"),
            common::hex(c, "message_hex"),
            common::hex(c, "signature_hex"),
        );
        let rng = &mut HkdfRng::new("falcon_padded_512", name);
        let sk = scheme.generate_key(rng);
        assert_eq!(sk.public_key().to_bytes(), pk, "{name}");
        assert_eq!(scheme.sign(&*sk, &msg, rng).unwrap(), sig, "{name}");

        let pk = scheme.public_key_from_bytes(&pk).unwrap();
        scheme.verify(&*pk, &msg, &sig).unwrap();
        let mut bad = sig.clone();
        bad[0] ^= 0xff;
        assert!(scheme.verify(&*pk, &msg, &bad).is_err(), "{name}");
    }
}

/// The hybrids' keys and signatures are the Go generator's: Falcon's half
/// then Ed25519's.
#[test]
fn falcon_hybrids_match_go() {
    for (primitive, name) in [
        ("falcon_padded_512_ed25519", "Falcon-padded-512-Ed25519"),
        ("falcon_padded_1024_ed25519", "Falcon-padded-1024-Ed25519"),
    ] {
        let Some(v) = common::load(&format!("testvectors/primitives/{primitive}.json")) else {
            return;
        };
        let hybrid = schemes::by_name(name).unwrap();
        let falcon = schemes::by_name(name.strip_suffix("-Ed25519").unwrap()).unwrap();
        for c in common::cases(&v) {
            let vname = common::str(c, "name");
            let (pk, msg, sig) = (
                common::hex(c, "public_key_hex"),
                common::hex(c, "message_hex"),
                common::hex(c, "signature_hex"),
            );
            let rng = &mut HkdfRng::new(&format!("{primitive}_falcon"), vname);
            let falcon_key = falcon.generate_key(rng);
            let ed25519_seed = HkdfRng::bytes(&format!("{primitive}_ed25519"), vname, 32);
            let ed25519_key = SigningKey::from_bytes(&ed25519_seed.try_into().unwrap());
            let sk = hybrid
                .private_key_from_bytes(
                    &[&falcon_key.to_bytes()[..], &ed25519_key.to_keypair_bytes()].concat(),
                )
                .unwrap();
            assert_eq!(sk.public_key().to_bytes(), pk, "{name}/{vname}");
            assert_eq!(hybrid.sign(&*sk, &msg, rng).unwrap(), sig, "{name}/{vname}");

            let pk = hybrid.public_key_from_bytes(&pk).unwrap();
            hybrid.verify(&*pk, &msg, &sig).unwrap();
            for i in [0, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[i] ^= 0xff;
                assert!(hybrid.verify(&*pk, &msg, &bad).is_err(), "{name}/{vname}");
            }
        }
    }
}

const RUST_VECTORS: &str = "testvectors/sign/falcon_rust.json";

fn rust_vectors() -> Value {
    let messages: [(&str, Vec<u8>); 3] = [
        ("vec_1_empty_msg", vec![]),
        (
            "vec_2_short_ascii",
            b"the quick brown fox jumps over the lazy dog".to_vec(),
        ),
        ("vec_3_one_kilobyte", (0..1024).map(|i| i as u8).collect()),
    ];
    let mut vectors = Vec::new();
    for name in [
        "Falcon-padded-512",
        "Falcon-padded-1024",
        "Falcon-padded-512-Ed25519",
        "Falcon-padded-1024-Ed25519",
    ] {
        let scheme = schemes::by_name(name).unwrap();
        for (case, msg) in &messages {
            let vname = format!("{name}/{case}");
            let seed = HkdfRng::bytes("falcon_rust_seed", &vname, scheme.seed_size());
            let sk = scheme.derive_key(&seed).unwrap();
            let sig = scheme
                .sign(&*sk, msg, &mut HkdfRng::new("falcon_rust_sign", &vname))
                .unwrap();
            vectors.push(json!({
                "name": vname,
                "scheme": name,
                "seed_hex": hex::encode(&seed),
                "public_key_hex": hex::encode(sk.public_key().to_bytes()),
                "private_key_hex": hex::encode(&*sk.to_bytes()),
                "message_hex": hex::encode(msg),
                "signature_hex": hex::encode(&sig),
            }));
        }
    }
    json!({
        "format_version": 1,
        "generator": "github.com/katzenpost/hpqc/rust/tests/falcon_vectors.rs",
        "primitive": "falcon_rust",
        "description": "Falcon keys and signatures made by the Rust implementation, for Go to read. The keys are sign::Scheme::derive_key(seed), which Go lacks: PQClean has no seeded key generation. Signatures are randomized; each vector's signing randomness is HKDF-BLAKE2b-512 with the secret \"hpqc-vector-seed-falcon_rust_sign\" and the vector name as info, so the file is deterministic. Regenerate with HPQC_WRITE_VECTORS=1 cargo test --test falcon_vectors.",
        "vectors": vectors,
    })
}

/// The Rust-made vectors Go checks are what this implementation makes, and
/// they verify here too.
#[test]
fn rust_vectors_are_current() {
    let ours = rust_vectors();
    if std::env::var_os("HPQC_WRITE_VECTORS").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(RUST_VECTORS);
        let text = serde_json::to_string_pretty(&ours).unwrap() + "\n";
        std::fs::write(path, text).unwrap();
    }
    let Some(file) = common::load(RUST_VECTORS) else {
        return;
    };
    assert_eq!(file, ours, "regenerate {RUST_VECTORS}");
    for c in common::cases(&file) {
        let scheme = schemes::by_name(common::str(c, "scheme")).unwrap();
        let pk = scheme
            .public_key_from_bytes(&common::hex(c, "public_key_hex"))
            .unwrap();
        let sk = scheme
            .private_key_from_bytes(&common::hex(c, "private_key_hex"))
            .unwrap();
        assert_eq!(sk.public_key().to_bytes(), pk.to_bytes());
        scheme
            .verify(
                &*pk,
                &common::hex(c, "message_hex"),
                &common::hex(c, "signature_hex"),
            )
            .unwrap();
    }
}
