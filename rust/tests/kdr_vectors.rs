//! The KEM double ratchet's shared vectors, checked through the public API
//! alone, the way another implementation would check them: the KDFs from
//! their definitions over hpqc's hash functions, and the sessions by
//! replaying every event with the recorded randomness.

mod common;

use std::collections::HashMap;

use hpqc::Error;
use hpqc::hash::{Blake2Xb, blake2b_256, hkdf_blake2b};
use hpqc::kem::schemes;
use hpqc::protocols::kdr::{Config, Ratchet};
use hpqc::rand_core::{Infallible, TryCryptoRng, TryRng, UnwrapErr};
use serde_json::Value;

const SESSIONS: [&str; 10] = [
    "pingpong", "burst", "reorder", "late", "lost", "max_skip", "tamper", "replay", "expiry",
    "persist",
];

/// Gives back the recorded randomness, and nothing more.
struct Script {
    bytes: Vec<u8>,
    pos: usize,
}

impl TryRng for Script {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.pos + dst.len();
        assert!(
            end <= self.bytes.len(),
            "drew more randomness than recorded"
        );
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for Script {}

fn lp(x: &[u8]) -> Vec<u8> {
    [&u32::try_from(x.len()).unwrap().to_be_bytes()[..], x].concat()
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    hkdf_blake2b(ikm, salt, info, &mut out).unwrap();
    out
}

fn number(v: &Value, field: &str) -> u64 {
    v[field]
        .as_u64()
        .unwrap_or_else(|| panic!("missing {field}"))
}

fn error_name(e: &Error) -> &'static str {
    match e {
        Error::NotReady => "not_ready",
        Error::ChainExhausted => "chain_exhausted",
        Error::TooManySkipped => "too_many_skipped",
        Error::DuplicateMessage => "duplicate_message",
        Error::DecryptionFailed => "decryption_failed",
        Error::InvalidKey => "invalid_public_key",
        Error::LowOrderPoint => "low_order_point",
        Error::InvalidInput("ratchet message too short") => "short_message",
        Error::Unsupported("ratchet message version") => "unsupported_version",
        e => panic!("unexpected error {e:?}"),
    }
}

fn check_kdf(c: &Value) {
    let name = common::str(c, "name");
    match common::str(c, "function") {
        "KDF_INIT" => {
            let suite = common::str(c, "suite_id");
            let kem_name = common::str(c, "kem_name");
            assert_eq!(
                suite,
                format!("{kem_name}/HKDF-BLAKE2b-512/AES-256-GCM-SIV")
            );
            let he = c["header_encryption"].as_bool().unwrap();
            let info = [
                &b"hpqc-kdr-v1/init"[..],
                &lp(suite.as_bytes()),
                &[u8::from(he)],
                &lp(&common::hex(c, "associated_data_hex")),
            ]
            .concat();
            let okm = hkdf(&common::hex(c, "shared_secret_hex"), &[], &info, 96);
            assert_eq!(okm[..32], common::hex(c, "root_key_hex"), "{name}");
            assert_eq!(okm[32..64], common::hex(c, "header_key_a_hex"), "{name}");
            assert_eq!(okm[64..], common::hex(c, "next_header_key_b_hex"), "{name}");
        }
        "KDF_RK" => {
            let okm = hkdf(
                &common::hex(c, "shared_secret_hex"),
                &common::hex(c, "root_key_hex"),
                b"hpqc-kdr-v1/root",
                96,
            );
            assert_eq!(okm[..32], common::hex(c, "next_root_key_hex"), "{name}");
            assert_eq!(okm[32..64], common::hex(c, "chain_key_hex"), "{name}");
            assert_eq!(okm[64..], common::hex(c, "next_header_key_hex"), "{name}");
        }
        "KDF_CK" => {
            let mut ck = common::hex(c, "chain_key_hex");
            for step in c["steps"].as_array().unwrap() {
                let mk = blake2b_256(&ck, &[0x01]).unwrap();
                ck = blake2b_256(&ck, &[0x02]).unwrap().to_vec();
                assert_eq!(mk.to_vec(), common::hex(step, "message_key_hex"), "{name}");
                assert_eq!(ck, common::hex(step, "next_chain_key_hex"), "{name}");
            }
        }
        "KDF_MK" => {
            let okm = hkdf(
                &common::hex(c, "message_key_hex"),
                &[],
                b"hpqc-kdr-v1/message",
                44,
            );
            assert_eq!(okm[..32], common::hex(c, "key_hex"), "{name}");
            assert_eq!(okm[32..], common::hex(c, "nonce_hex"), "{name}");
        }
        "RATCHET_KEYS" => {
            let kem = schemes::by_name(common::str(c, "kem_name")).unwrap();
            let seed_len = kem.seed_size();
            let okm = hkdf(
                &common::hex(c, "r_hex"),
                &common::hex(c, "root_key_hex"),
                b"hpqc-kdr-v1/hedge",
                seed_len + 32,
            );
            let sk = kem.derive_key(&okm[..seed_len]).unwrap();
            assert_eq!(*sk.to_bytes(), common::hex(c, "private_key_hex"), "{name}");
            assert_eq!(
                sk.public_key().to_bytes(),
                common::hex(c, "public_key_hex"),
                "{name}"
            );
            let peer = kem.derive_key(&common::hex(c, "peer_seed_hex")).unwrap();
            assert_eq!(
                peer.public_key().to_bytes(),
                common::hex(c, "peer_public_key_hex"),
                "{name}"
            );
            let mut xof = Blake2Xb::new(None, &[]).unwrap();
            xof.update(&okm[seed_len..]);
            let mut coins = UnwrapErr(xof.finalize_xof());
            let (ct, ss) = kem.encapsulate(&*peer.public_key(), &mut coins).unwrap();
            assert_eq!(ct, common::hex(c, "ciphertext_hex"), "{name}");
            assert_eq!(*ss, common::hex(c, "shared_secret_hex"), "{name}");
            assert_eq!(*kem.decapsulate(&*peer, &ct).unwrap(), *ss, "{name}");
        }
        other => panic!("unknown function {other}"),
    }
}

#[test]
fn kdf_vectors() {
    let Some(v) = common::load("testvectors/kdr/kdf.json") else {
        return;
    };
    for c in common::cases(&v) {
        check_kdf(c);
    }
}

fn replay(c: &Value) {
    let name = common::str(c, "name");
    let kem = schemes::by_name(common::str(c, "kem_name")).unwrap();
    let config = Config {
        kem: kem.clone(),
        header_encryption: c["header_encryption"].as_bool().unwrap(),
        max_skip: u32::try_from(number(c, "max_skip")).unwrap(),
        max_skipped_total: usize::try_from(number(c, "max_skipped_total")).unwrap(),
        max_skipped_age: number(c, "max_skipped_age"),
    };
    let shared_secret: [u8; 32] = common::hex(c, "shared_secret_hex").try_into().unwrap();
    let ad = common::hex(c, "associated_data_hex");
    let responder_pk = common::hex(c, "responder_public_key_hex");
    let responder_key = kem
        .derive_key(&common::hex(c, "responder_seed_hex"))
        .unwrap();
    assert_eq!(
        responder_key.public_key().to_bytes(),
        responder_pk,
        "{name}"
    );
    let mut responder_key = Some(responder_key);

    let mut parties: [Option<Ratchet>; 2] = [None, None];
    let mut messages: HashMap<&str, Vec<u8>> = HashMap::new();
    for (i, e) in c["events"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name}, event {i}");
        let p = match common::str(e, "party") {
            "initiator" => 0,
            "responder" => 1,
            other => panic!("{at}: unknown party {other}"),
        };
        let mut rng = Script {
            bytes: common::hex(e, "rng_hex"),
            pos: 0,
        };
        let error = e.get("error").and_then(Value::as_str);
        match common::str(e, "op") {
            "init" => {
                let r = if p == 0 {
                    Ratchet::init_initiator(
                        config.clone(),
                        &shared_secret,
                        &ad,
                        &responder_pk,
                        &mut rng,
                    )
                } else {
                    Ratchet::init_responder(
                        config.clone(),
                        &shared_secret,
                        &ad,
                        responder_key.take().unwrap(),
                    )
                };
                parties[p] = Some(r.unwrap());
            }
            "encrypt" => {
                let r = parties[p].as_mut().unwrap();
                let result = r.encrypt(&common::hex(e, "plaintext_hex"), &mut rng);
                match error {
                    Some(error) => assert_eq!(error_name(&result.unwrap_err()), error, "{at}"),
                    None => {
                        let m = result.unwrap();
                        assert_eq!(m, common::hex(e, "message_hex"), "{at}");
                        messages.insert(common::str(e, "id"), m);
                    }
                }
            }
            "decrypt" => {
                let mut m = messages[common::str(e, "message")].clone();
                if let Some(t) = e.get("tamper") {
                    let offset = usize::try_from(number(t, "offset")).unwrap();
                    for (j, b) in common::hex(t, "xor_hex").into_iter().enumerate() {
                        m[offset + j] ^= b;
                    }
                }
                if e.get("truncate").is_some() {
                    m.truncate(usize::try_from(number(e, "truncate")).unwrap());
                }
                let r = parties[p].as_mut().unwrap();
                let result = r.decrypt(&m, &mut rng);
                match error {
                    Some(error) => assert_eq!(error_name(&result.unwrap_err()), error, "{at}"),
                    None => assert_eq!(result.unwrap(), common::hex(e, "plaintext_hex"), "{at}"),
                }
            }
            "reload" => {
                let bytes = parties[p].take().unwrap().to_bytes().unwrap();
                parties[p] = Some(Ratchet::from_bytes(config.clone(), &bytes).unwrap());
            }
            other => panic!("{at}: unknown op {other}"),
        }
        assert_eq!(rng.pos, rng.bytes.len(), "{at}: recorded randomness unused");
        let state = parties[p].as_ref().unwrap().to_bytes().unwrap();
        assert_eq!(
            blake2b_256(&[], &state).unwrap().to_vec(),
            common::hex(e, "state_digest_hex"),
            "{at}"
        );
    }
}

#[test]
fn session_vectors() {
    for session in SESSIONS {
        let Some(v) = common::load(&format!("testvectors/kdr/session_{session}.json")) else {
            return;
        };
        for c in common::cases(&v) {
            replay(c);
        }
    }
}
