mod common;

use hpqc::hash::Blake2Xb;
use hpqc::kem::schemes;
use hpqc::rand_core::UnwrapErr;
use sha2::{Digest, Sha256};

/// Seeded key derivation, seeded encapsulation and implicit rejection
/// against Go's sntrup761.
#[test]
fn sntrup761_matches_go() {
    let Some(v) = common::load("testvectors/kem/sntrup761.json") else {
        return;
    };
    let scheme = schemes::by_name("sntrup761").unwrap();
    for c in common::cases(&v) {
        let name = common::str(c, "name");
        let sk = scheme.derive_key(&common::hex(c, "seed_hex")).unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.to_bytes(), common::hex(c, "public_key_hex"), "{name}");
        assert_eq!(
            Sha256::digest(&*sk.to_bytes()).to_vec(),
            common::hex(c, "private_key_sha256_hex"),
            "{name}"
        );

        // Go's EncapsulateDeterministically reads its randomness from
        // BLAKE2b-XOF("katzenpost-hpqc-sntrup761-encap" || seed).
        let mut xof = Blake2Xb::new(None, &[]).unwrap();
        xof.update(b"katzenpost-hpqc-sntrup761-encap")
            .update(&common::hex(c, "encapsulation_seed_hex"));
        let (ct, ss) = scheme
            .encapsulate(&*pk, &mut UnwrapErr(xof.finalize_xof()))
            .unwrap();
        assert_eq!(ct, common::hex(c, "ciphertext_hex"), "{name}");
        assert_eq!(*ss, common::hex(c, "shared_secret_hex"), "{name}");
        assert_eq!(scheme.decapsulate(&*sk, &ct).unwrap(), ss, "{name}");

        let rejected = scheme
            .decapsulate(&*sk, &common::hex(c, "rejected_ciphertext_hex"))
            .unwrap();
        assert_eq!(
            *rejected,
            common::hex(c, "rejected_shared_secret_hex"),
            "{name}"
        );
    }
}
