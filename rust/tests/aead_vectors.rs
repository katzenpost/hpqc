mod common;

use hpqc::aead::schemes;

const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start + i as u8).collect()
}

fn check(name: &str, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8], sealed: &[u8]) {
    let aead = schemes::by_name(name).unwrap();
    assert_eq!(
        aead.seal(key, nonce, plaintext, aad).unwrap(),
        sealed,
        "{name}"
    );
    assert_eq!(
        aead.open(key, nonce, sealed, aad).unwrap(),
        plaintext,
        "{name}"
    );
    let mut tampered = sealed.to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(aead.open(key, nonce, &tampered, aad).is_err(), "{name}");
}

/// RFC 8439 section 2.8.2.
#[test]
fn chacha20poly1305_rfc8439() {
    let sealed = hex::decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116\
         1ae10b594f09e26a7e902ecbd0600691",
    )
    .unwrap();
    check(
        "ChaCha20-Poly1305",
        &seq(0x80, 32),
        &hex::decode("070000004041424344454647").unwrap(),
        &hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap(),
        SUNSCREEN,
        &sealed,
    );
}

/// draft-irtf-cfrg-xchacha-03 appendix A.3.1.
#[test]
fn xchacha20poly1305_draft_a31() {
    let sealed = hex::decode(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e\
         c0875924c1c7987947deafd8780acf49",
    )
    .unwrap();
    check(
        "XChaCha20-Poly1305",
        &seq(0x80, 32),
        &seq(0x40, 24),
        &hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap(),
        SUNSCREEN,
        &sealed,
    );
}

/// RFC 8452 and the BACAP-shaped cases, shared with Go.
#[test]
fn aes256gcmsiv_matches_go() {
    let Some(v) = common::load("testvectors/primitives/aes_gcm_siv.json") else {
        return;
    };
    for c in common::cases(&v) {
        check(
            "AES-256-GCM-SIV",
            &common::hex(c, "key_hex"),
            &common::hex(c, "nonce_hex"),
            &common::hex(c, "aad_hex"),
            &common::hex(c, "plaintext_hex"),
            &common::hex(c, "ciphertext_hex"),
        );
    }
}

#[test]
fn random_nonce_follows_policy() {
    let rng = &mut common::rng();
    let x = schemes::by_name("XChaCha20-Poly1305").unwrap();
    assert_ne!(
        hpqc::aead::random_nonce(&*x, rng).unwrap(),
        hpqc::aead::random_nonce(&*x, rng).unwrap()
    );
    let c = schemes::by_name("ChaCha20-Poly1305").unwrap();
    assert!(hpqc::aead::random_nonce(&*c, rng).is_err());
}
