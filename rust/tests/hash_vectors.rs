mod common;

use hpqc::hash::{Blake2Xb, blake2b_256};

#[test]
fn blake2b_256_matches_go() {
    let Some(v) = common::load("testvectors/primitives/blake2b_256.json") else {
        return;
    };
    for c in common::cases(&v) {
        let digest = blake2b_256(&common::hex(c, "key_hex"), &common::hex(c, "msg_hex")).unwrap();
        assert_eq!(
            digest.to_vec(),
            common::hex(c, "digest_hex"),
            "{}",
            common::str(c, "name")
        );
    }
}

#[test]
fn blake2xb_matches_go() {
    let Some(v) = common::load("testvectors/primitives/blake2b_xof.json") else {
        return;
    };
    for c in common::cases(&v) {
        let size = match c["xof_size"].as_u64().unwrap() {
            0 => None,
            n => Some(n as u32),
        };
        let mut xof = Blake2Xb::new(size, &common::hex(c, "key_hex")).unwrap();
        xof.update(&common::hex(c, "msg_hex"));
        let mut out = vec![0; c["length"].as_u64().unwrap() as usize];
        xof.finalize_xof().read(&mut out).unwrap();
        assert_eq!(out, common::hex(c, "out_hex"), "{}", common::str(c, "name"));
    }
}

fn check_scheme(name: &str, input: &[u8], digest: &[u8]) {
    let scheme = hpqc::hash::schemes::by_name(name).unwrap();
    assert_eq!(scheme.hash(input), digest, "{name}");
    let mut hasher = scheme.hasher();
    for chunk in input.chunks(3) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), digest, "{name}");
}

/// The registered hashes against the vectors shared with Go.
#[test]
fn hash_schemes_match_go() {
    for (name, file, input, output) in [
        ("BLAKE2b-512", "blake2b_512", "input_hex", "output_hex"),
        ("SHA-512", "sha512", "input_hex", "output_hex"),
        ("SHA-512/256", "sha512_256", "input_hex", "output_hex"),
        ("BLAKE2b-256", "blake2b_256", "msg_hex", "digest_hex"),
    ] {
        let Some(v) = common::load(&format!("testvectors/primitives/{file}.json")) else {
            return;
        };
        for c in common::cases(&v) {
            if c.get("key_hex").is_some_and(|k| k != "") {
                continue;
            }
            check_scheme(name, &common::hex(c, input), &common::hex(c, output));
        }
    }
}

/// FIPS 180-4 and FIPS 202 examples for "abc".
#[test]
fn hash_schemes_abc() {
    for (name, digest) in [
        (
            "SHA-256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "SHA3-256",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            "SHA3-512",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
    ] {
        check_scheme(name, b"abc", &hex::decode(digest).unwrap());
    }
}
