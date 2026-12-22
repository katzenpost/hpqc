use std::string::ToString;

use super::*;
use crate::hash::Blake2XbReader;
use crate::kem::schemes::by_name;
use crate::util::rng;

const SK: [u8; 32] = [7; 32];
const AD: &[u8] = b"alice and bob";

fn config(name: &str) -> Config {
    Config::new(by_name(name).unwrap())
}

fn pair(config: Config) -> (Ratchet, Ratchet) {
    let rng = &mut rng();
    let bob_key = config.kem.generate_key(rng);
    let bob_pk = bob_key.public_key().to_bytes();
    let alice = Ratchet::init_initiator(config.clone(), &SK, AD, &bob_pk, rng).unwrap();
    let bob = Ratchet::init_responder(config, &SK, AD, bob_key).unwrap();
    (alice, bob)
}

fn digest(r: &Ratchet) -> [u8; 32] {
    blake2b_256(&[], &r.to_bytes().unwrap()).unwrap()
}

fn send(r: &mut Ratchet, text: &str) -> Vec<u8> {
    r.encrypt(text.as_bytes(), &mut rng()).unwrap()
}

fn recv(r: &mut Ratchet, message: &[u8], text: &str) {
    assert_eq!(r.decrypt(message, &mut rng()).unwrap(), text.as_bytes());
}

/// Checks that `message` is refused and leaves the state unchanged, and
/// returns the error.
fn refused(r: &mut Ratchet, message: &[u8]) -> Error {
    let before = digest(r);
    let err = r.decrypt(message, &mut rng()).unwrap_err();
    assert_eq!(digest(r), before, "{err:?} changed the state");
    err
}

fn flipped(message: &[u8], offset: usize) -> Vec<u8> {
    let mut m = message.to_vec();
    m[offset] ^= 1;
    m
}

/// `pk` and `ct` of a plain header.
fn header_keys<'a>(r: &Ratchet, message: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let pk_len = r.config.kem.public_key_size();
    let ct_len = r.config.kem.ciphertext_size();
    (
        &message[PREFIX_LEN..PREFIX_LEN + pk_len],
        &message[PREFIX_LEN + pk_len..PREFIX_LEN + pk_len + ct_len],
    )
}

fn header_counters(message: &[u8]) -> (u32, u32) {
    let pn = u32::from_be_bytes(message[1..5].try_into().unwrap());
    let n = u32::from_be_bytes(message[5..9].try_into().unwrap());
    (pn, n)
}

#[test]
fn default_suite_both_directions() {
    let (mut alice, mut bob) = pair(Config::recommended().unwrap());
    assert_eq!(alice.config().kem.name(), DEFAULT_KEM);
    assert_eq!(alice.overhead(), 2361);
    for i in 0..3 {
        let m = send(&mut alice, &format!("to bob {i}"));
        assert_eq!(m.len(), alice.overhead() + 8);
        recv(&mut bob, &m, &format!("to bob {i}"));
        let m = send(&mut bob, &format!("to alice {i}"));
        recv(&mut alice, &m, &format!("to alice {i}"));
    }
}

#[test]
fn every_hybrid_suite() {
    for name in [
        "MLKEM512-X25519",
        "MLKEM1024-X25519",
        "MLKEM1024-X448",
        "x25519",
    ] {
        let (mut alice, mut bob) = pair(config(name));
        let kem = &alice.config.kem;
        assert_eq!(
            alice.overhead(),
            PREFIX_LEN + kem.public_key_size() + kem.ciphertext_size() + TAG_LEN,
        );
        for _ in 0..2 {
            let m = send(&mut alice, "ping");
            recv(&mut bob, &m, "ping");
            let m = send(&mut bob, "pong");
            recv(&mut alice, &m, "pong");
        }
    }
}

#[test]
fn ratchet_steps() {
    let rng = &mut rng();
    let config = config("x25519");
    let bob_key = config.kem.generate_key(rng);
    let bob_pk = bob_key.public_key().to_bytes();
    let mut alice = Ratchet::init_initiator(config.clone(), &SK, AD, &bob_pk, rng).unwrap();
    let mut bob = Ratchet::init_responder(config, &SK, AD, bob_key).unwrap();

    // One chain repeats its pk and ct.
    let a0 = send(&mut alice, "a0");
    let a1 = send(&mut alice, "a1");
    assert_eq!(header_keys(&alice, &a0), header_keys(&alice, &a1));
    assert_eq!(header_counters(&a0), (0, 0));
    assert_eq!(header_counters(&a1), (0, 1));
    recv(&mut bob, &a0, "a0");
    recv(&mut bob, &a1, "a1");
    assert_eq!(bob.steps, 1);

    // Bob's reply comes from a fresh key pair, encapsulating to Alice's.
    let rk = *bob.rk;
    let b0 = send(&mut bob, "b0");
    let (bob_new_pk, _) = header_keys(&bob, &b0);
    assert_ne!(bob_new_pk, &bob_pk[..]);
    assert_eq!(bob.rk[..], rk[..]);
    recv(&mut alice, &b0, "b0");
    assert_eq!(alice.steps, 1);
    assert_eq!(alice.pk_peer.as_deref(), Some(bob_new_pk));

    // And Alice's next chain from another.
    let a2 = send(&mut alice, "a2");
    let (alice_pk, alice_ct) = header_keys(&alice, &a0);
    let (next_pk, next_ct) = header_keys(&alice, &a2);
    assert_ne!(next_pk, alice_pk);
    assert_ne!(next_ct, alice_ct);
    assert_eq!(header_counters(&a2), (2, 0));
    let before = *bob.rk;
    recv(&mut bob, &a2, "a2");
    assert_ne!(bob.rk[..], before[..]);
    assert_eq!(bob.steps, 2);
}

#[test]
fn responder_cannot_send_first() {
    let (_, mut bob) = pair(config("x25519"));
    let before = digest(&bob);
    assert_eq!(
        bob.encrypt(b"too early", &mut rng()).unwrap_err(),
        Error::NotReady
    );
    assert_eq!(digest(&bob), before);
}

#[test]
fn chain_exhausted() {
    let (mut alice, _) = pair(config("x25519"));
    alice.ns = u32::MAX;
    assert_eq!(
        alice.encrypt(b"", &mut rng()).unwrap_err(),
        Error::ChainExhausted
    );
}

#[test]
fn out_of_order_and_lost() {
    let (mut alice, mut bob) = pair(config("x25519"));
    let m: Vec<_> = (0..6).map(|i| send(&mut alice, &format!("m{i}"))).collect();
    recv(&mut bob, &m[3], "m3");
    assert_eq!(bob.skipped.len(), 3);
    recv(&mut bob, &m[0], "m0");
    recv(&mut bob, &m[5], "m5");
    recv(&mut bob, &m[1], "m1");
    assert_eq!(bob.skipped.len(), 2);

    // A new chain of Alice's; m2 and m4 are still on their way.
    let r0 = send(&mut bob, "r0");
    recv(&mut alice, &r0, "r0");
    let n: Vec<_> = (0..3).map(|i| send(&mut alice, &format!("n{i}"))).collect();
    assert_eq!(header_counters(&n[0]), (6, 0));
    recv(&mut bob, &n[2], "n2");
    recv(&mut bob, &m[4], "m4");
    assert_eq!(bob.skipped.len(), 3);

    // n1 is late across another ratchet step, and m2 and n0 never arrive.
    let r1 = send(&mut bob, "r1");
    recv(&mut alice, &r1, "r1");
    let p0 = send(&mut alice, "p0");
    recv(&mut bob, &p0, "p0");
    recv(&mut bob, &n[1], "n1");
    let r2 = send(&mut bob, "r2");
    recv(&mut alice, &r2, "r2");
    assert_eq!(bob.skipped.len(), 2);
}

#[test]
fn skip_bound() {
    let (mut alice, bob) = pair(config("x25519"));
    let mut bob = Ratchet {
        config: Config {
            max_skip: 3,
            ..bob.config.clone()
        },
        ..bob
    };
    let m: Vec<_> = (0..6).map(|i| send(&mut alice, &format!("m{i}"))).collect();
    assert_eq!(refused(&mut bob, &m[4]), Error::TooManySkipped);
    recv(&mut bob, &m[3], "m3");
    recv(&mut bob, &m[5], "m5");
    recv(&mut bob, &m[4], "m4");

    // The rest of the previous chain counts too, through pn.
    let r = send(&mut bob, "r");
    recv(&mut alice, &r, "r");
    let n: Vec<_> = (0..6).map(|i| send(&mut alice, &format!("n{i}"))).collect();
    recv(&mut bob, &n[0], "n0");
    let r = send(&mut bob, "r");
    recv(&mut alice, &r, "r");
    let p = send(&mut alice, "p");
    assert_eq!(refused(&mut bob, &p), Error::TooManySkipped);
    recv(&mut bob, &n[1], "n1");
    assert_eq!(refused(&mut bob, &p), Error::TooManySkipped);
    recv(&mut bob, &n[2], "n2");
    recv(&mut bob, &p, "p");
    recv(&mut bob, &n[5], "n5");
}

#[test]
fn tampering() {
    for name in ["x25519", DEFAULT_KEM] {
        let (mut alice, mut bob) = pair(config(name));
        let pk_len = alice.config.kem.public_key_size();
        let header_len = alice.config.header_len();
        let a0 = send(&mut alice, "a0");
        let a1 = send(&mut alice, "a1");
        recv(&mut bob, &a0, "a0");
        let b0 = send(&mut bob, "b0");

        // a1 continues Bob's receiving chain; b0 is a ratchet step for
        // Alice.
        for (r, m) in [(&mut bob, &a1), (&mut alice, &b0)] {
            for offset in [
                4,
                8,
                PREFIX_LEN,
                PREFIX_LEN + pk_len,
                header_len,
                m.len() - 1,
            ] {
                refused(r, &flipped(m, offset));
            }
            let mut m2 = m.to_vec();
            m2[0] = 2;
            assert_eq!(
                refused(r, &m2),
                Error::Unsupported("ratchet message version")
            );
            for len in [0, 1, header_len, r.overhead() - 1] {
                assert_eq!(refused(r, &m[..len]), SHORT_MESSAGE);
            }
            assert_eq!(refused(r, &m[..m.len() - 1]), Error::DecryptionFailed);
            let mut longer = m.to_vec();
            longer.push(0);
            assert_eq!(refused(r, &longer), Error::DecryptionFailed);
        }
        recv(&mut bob, &a1, "a1");
        recv(&mut alice, &b0, "b0");

        if name == DEFAULT_KEM {
            // An ML-KEM coefficient of 4095 is not a valid key.
            let b1 = send(&mut bob, "b1");
            let mut bad = b1.clone();
            bad[PREFIX_LEN + 32] = 0xff;
            bad[PREFIX_LEN + 33] |= 0x0f;
            assert_eq!(refused(&mut alice, &bad), Error::InvalidKey);
            recv(&mut alice, &b1, "b1");
        }
    }
}

#[test]
fn x25519_low_order_ciphertext() {
    let (mut alice, mut bob) = pair(config("x25519"));
    let a0 = send(&mut alice, "a0");
    let mut bad = a0.clone();
    bad[PREFIX_LEN + 32..PREFIX_LEN + 64].fill(0);
    assert_eq!(refused(&mut bob, &bad), Error::LowOrderPoint);
    recv(&mut bob, &a0, "a0");
}

#[test]
fn duplicates() {
    let (mut alice, mut bob) = pair(config("x25519"));
    let a0 = send(&mut alice, "a0");
    recv(&mut bob, &a0, "a0");
    assert_eq!(refused(&mut bob, &a0), Error::DuplicateMessage);
    let a1 = send(&mut alice, "a1");
    let a2 = send(&mut alice, "a2");
    recv(&mut bob, &a2, "a2");
    recv(&mut bob, &a1, "a1");
    assert_eq!(refused(&mut bob, &a1), Error::DuplicateMessage);

    let b0 = send(&mut bob, "b0");
    recv(&mut alice, &b0, "b0");
    assert_eq!(refused(&mut alice, &b0), Error::DuplicateMessage);
    let a3 = send(&mut alice, "a3");
    recv(&mut bob, &a3, "a3");
    // From a chain Bob has moved past.
    assert_eq!(refused(&mut bob, &a0), Error::DecryptionFailed);
}

#[test]
fn skipped_keys_expire() {
    let (mut alice, bob) = pair(config("x25519"));
    let mut bob = Ratchet {
        config: Config {
            max_skipped_total: 3,
            max_skipped_age: 2,
            ..bob.config.clone()
        },
        ..bob
    };
    let a: Vec<_> = (0..6).map(|i| send(&mut alice, &format!("a{i}"))).collect();
    recv(&mut bob, &a[5], "a5");
    // Only the newest three of the five skipped keys are kept.
    assert_eq!(bob.skipped.len(), 3);
    assert_eq!(refused(&mut bob, &a[0]), Error::DuplicateMessage);
    assert_eq!(refused(&mut bob, &a[1]), Error::DuplicateMessage);
    recv(&mut bob, &a[2], "a2");

    // a3 and a4 were skipped at Bob's first step and outlive two more.
    fn turn(alice: &mut Ratchet, bob: &mut Ratchet) {
        let b = send(bob, "b");
        recv(alice, &b, "b");
        let m = send(alice, "x");
        recv(bob, &m, "x");
    }
    turn(&mut alice, &mut bob);
    turn(&mut alice, &mut bob);
    recv(&mut bob, &a[4], "a4");
    turn(&mut alice, &mut bob);
    assert!(bob.skipped.is_empty());
    assert_eq!(refused(&mut bob, &a[3]), Error::DecryptionFailed);
}

fn he_config(name: &str) -> Config {
    Config {
        header_encryption: true,
        ..config(name)
    }
}

#[test]
fn header_encryption() {
    let (mut alice, mut bob) = pair(he_config("x25519"));
    assert_eq!(alice.overhead(), NONCE_LEN + 9 + 64 + TAG_LEN + TAG_LEN);
    let a: Vec<_> = (0..4).map(|i| send(&mut alice, &format!("a{i}"))).collect();
    // Headers are sealed, under a fresh nonce each.
    assert_ne!(a[0][..NONCE_LEN], a[1][..NONCE_LEN]);
    for m in &a {
        assert!(!m.windows(32).any(|w| w == &alice.pk_self[..]));
    }
    recv(&mut bob, &a[2], "a2");
    recv(&mut bob, &a[0], "a0");
    assert_eq!(refused(&mut bob, &a[0]), Error::DuplicateMessage);
    for offset in [0, NONCE_LEN, NONCE_LEN + 5, a[1].len() - 1] {
        assert_eq!(
            refused(&mut bob, &flipped(&a[1], offset)),
            Error::DecryptionFailed
        );
    }

    let b0 = send(&mut bob, "b0");
    recv(&mut alice, &b0, "b0");
    let n0 = send(&mut alice, "n0");
    recv(&mut bob, &n0, "n0");
    recv(&mut bob, &a[3], "a3");
    let b1 = send(&mut bob, "b1");
    let b2 = send(&mut bob, "b2");
    recv(&mut alice, &b2, "b2");
    let n1 = send(&mut alice, "n1");
    recv(&mut bob, &n1, "n1");
    recv(&mut bob, &a[1], "a1");
    recv(&mut alice, &b1, "b1");
    assert!(bob.skipped.is_empty());
    assert!(alice.skipped.is_empty());
}

#[test]
fn header_encryption_default_suite() {
    let (mut alice, mut bob) = pair(Config {
        header_encryption: true,
        ..Config::recommended().unwrap()
    });
    assert_eq!(alice.overhead(), 2389);
    for _ in 0..2 {
        let m = send(&mut alice, "ping");
        recv(&mut bob, &m, "ping");
        let m = send(&mut bob, "pong");
        recv(&mut alice, &m, "pong");
    }
}

#[test]
fn modes_do_not_mix() {
    let rng = &mut rng();
    let plain = config("x25519");
    let bob_key = plain.kem.generate_key(rng);
    let bob_pk = bob_key.public_key().to_bytes();
    let mut alice = Ratchet::init_initiator(he_config("x25519"), &SK, AD, &bob_pk, rng).unwrap();
    let mut bob = Ratchet::init_responder(plain, &SK, AD, bob_key).unwrap();
    let m = send(&mut alice, "hello");
    refused(&mut bob, &m);
}

fn reload(r: &Ratchet) -> Ratchet {
    let bytes = r.to_bytes().unwrap();
    let restored = Ratchet::from_bytes(r.config.clone(), &bytes).unwrap();
    assert_eq!(*restored.to_bytes().unwrap(), *bytes);
    restored
}

#[test]
fn state_round_trip() {
    for config in [config("x25519"), he_config("x25519"), config(DEFAULT_KEM)] {
        let (alice, bob) = pair(config);
        let (mut alice, mut bob) = (reload(&alice), reload(&bob));
        let a: Vec<_> = (0..3).map(|i| send(&mut alice, &format!("a{i}"))).collect();
        recv(&mut bob, &a[2], "a2");
        let (mut alice, mut bob) = (reload(&alice), reload(&bob));
        assert_eq!(bob.skipped.len(), 2);
        let b0 = send(&mut bob, "b0");
        recv(&mut alice, &b0, "b0");
        let (mut alice, mut bob) = (reload(&alice), reload(&bob));
        recv(&mut bob, &a[0], "a0");
        let a3 = send(&mut alice, "a3");
        recv(&mut bob, &a3, "a3");
        let mut bob = reload(&bob);
        recv(&mut bob, &a[1], "a1");
    }
}

#[test]
fn state_decoding_rejects() {
    let (mut alice, mut bob) = pair(config("x25519"));
    let a0 = send(&mut alice, "a0");
    send(&mut alice, "a1");
    let a2 = send(&mut alice, "a2");
    recv(&mut bob, &a2, "a2");
    recv(&mut bob, &a0, "a0");
    let bytes = bob.to_bytes().unwrap();
    let cfg = bob.config.clone();

    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(
        Ratchet::from_bytes(cfg.clone(), &longer).unwrap_err(),
        MALFORMED_STATE
    );
    for len in 0..bytes.len() {
        assert!(Ratchet::from_bytes(cfg.clone(), &bytes[..len]).is_err());
    }
    let mut version = bytes.to_vec();
    version[0] = 2;
    assert!(matches!(
        Ratchet::from_bytes(cfg.clone(), &version),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        Ratchet::from_bytes(config(DEFAULT_KEM), &bytes),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        Ratchet::from_bytes(he_config("x25519"), &bytes),
        Err(Error::InvalidInput(_))
    ));
    // Single bit flips either fail to decode or decode to some state;
    // none panics.
    for i in 0..bytes.len() * 8 {
        let mut b = bytes.to_vec();
        b[i / 8] ^= 1 << (i % 8);
        let _ = Ratchet::from_bytes(cfg.clone(), &b);
    }
}

fn rejected(r: &Ratchet, cfg: Config) {
    let bytes = r.to_bytes().unwrap();
    assert_eq!(
        Ratchet::from_bytes(cfg, &bytes).unwrap_err(),
        MALFORMED_STATE
    );
}

#[test]
fn state_over_limits_rejected() {
    let (mut alice, mut bob) = pair(config("x25519"));
    send(&mut alice, "a0");
    let a1 = send(&mut alice, "a1");
    recv(&mut bob, &a1, "a1");
    assert_eq!(bob.skipped.len(), 1);
    let cfg = bob.config.clone();
    reload(&bob);

    // More skipped keys than max_skipped_total.
    rejected(
        &bob,
        Config {
            max_skipped_total: 0,
            ..cfg.clone()
        },
    );

    // A skipped key from a later step than the state's.
    let mut later = reload(&bob);
    later.skipped[0].step = later.steps + 1;
    rejected(&later, cfg.clone());

    // A skipped key older than max_skipped_age.
    let mut old = reload(&bob);
    old.steps = old.skipped[0].step + cfg.max_skipped_age + 1;
    rejected(&old, cfg.clone());
    // The same state under a tighter limit.
    let mut aged = reload(&bob);
    aged.steps = aged.skipped[0].step + 1;
    reload(&aged);
    rejected(
        &aged,
        Config {
            max_skipped_age: 0,
            ..cfg
        },
    );
}

#[test]
fn state_without_peer_key_rejected() {
    // A sending chain without the peer's key.
    let (mut alice, _) = pair(config("x25519"));
    assert!(alice.send.is_some());
    alice.pk_peer = None;
    rejected(&alice, alice.config.clone());

    // A receiving chain without the peer's key, with header encryption.
    let (mut alice, mut bob) = pair(he_config("x25519"));
    let a0 = send(&mut alice, "a0");
    recv(&mut bob, &a0, "a0");
    assert!(bob.recv.is_some());
    bob.send = None;
    reload(&bob);
    bob.pk_peer = None;
    rejected(&bob, bob.config.clone());
}

#[test]
fn setup_checks() {
    let rng = &mut rng();
    let cfg = config("x25519");
    let key = cfg.kem.generate_key(rng);
    let pk = key.public_key().to_bytes();
    let long_ad = vec![0; MAX_AD_LEN + 1];
    assert!(matches!(
        Ratchet::init_initiator(cfg.clone(), &SK, &long_ad, &pk, rng),
        Err(Error::InvalidInput(_))
    ));
    assert!(Ratchet::init_initiator(cfg.clone(), &SK, &long_ad[1..], &pk, rng).is_ok());
    assert!(Ratchet::init_initiator(cfg.clone(), &SK, AD, &pk[1..], rng).is_err());
    // A key of another KEM.
    assert!(Ratchet::init_responder(config(DEFAULT_KEM), &SK, AD, key).is_err());
    #[cfg(feature = "mceliece")]
    assert_eq!(
        Ratchet::init_responder(config("mceliece348864"), &SK, AD, cfg.kem.generate_key(rng))
            .unwrap_err(),
        Error::Unsupported("KEM too large for a ratchet")
    );
}

#[test]
fn debug_shows_no_secrets() {
    let (alice, _) = pair(config("x25519"));
    assert_eq!(
        format!("{alice:?}"),
        "Ratchet { kem: \"x25519\", header_encryption: false, sent: 0, received: 0, \
         previous_chain: 0, steps: 0, skipped_keys: 0, .. }"
    );
    assert!(format!("{:?}", alice.config).starts_with("Config { kem: \"x25519\""));
}

#[test]
fn garbage_is_refused() {
    let mut choose = Choices::new(b"garbage");
    for config in [config("x25519"), he_config("x25519")] {
        let (mut alice, mut bob) = pair(config);
        let a0 = send(&mut alice, "a0");
        recv(&mut bob, &a0, "a0");
        for len in [
            0,
            1,
            bob.overhead() - 1,
            bob.overhead(),
            bob.overhead() + 40,
        ] {
            for _ in 0..20 {
                let mut m = vec![0; len];
                choose.reader.read(&mut m).unwrap();
                refused(&mut bob, &m);
            }
        }
    }
}

/// Test randomness for the schedules.
struct Choices {
    reader: Blake2XbReader,
}

impl Choices {
    fn new(label: &[u8]) -> Self {
        let mut xof = Blake2Xb::new(None, &[]).unwrap();
        xof.update(label);
        Self {
            reader: xof.finalize_xof(),
        }
    }

    fn below(&mut self, n: usize) -> usize {
        let mut b = [0; 8];
        self.reader.read(&mut b).unwrap();
        (u64::from_le_bytes(b) % n as u64) as usize
    }
}

struct InFlight {
    to: usize,
    message: Vec<u8>,
    plaintext: Vec<u8>,
    delivered: bool,
}

/// Random sends, deliveries, drops, replays and forgeries between two
/// parties with limits too wide to bind. Every first delivery of an
/// untouched message must decrypt; everything else must fail and change
/// nothing.
fn random_schedule(config: Config, seed: u64) {
    let mut choose = Choices::new(&seed.to_be_bytes());
    let config = Config {
        max_skipped_total: usize::MAX,
        max_skipped_age: u64::MAX,
        ..config
    };
    let (alice, bob) = pair(config);
    let mut parties = [alice, bob];
    let mut bob_received = false;
    let mut flight: Vec<InFlight> = Vec::new();
    for step in 0..200 {
        match choose.below(10) {
            0..=3 => {
                let from = choose.below(2);
                let plaintext = format!("{seed}/{step}").into_bytes();
                match parties[from].encrypt(&plaintext, &mut rng()) {
                    Ok(message) => flight.push(InFlight {
                        to: 1 - from,
                        message,
                        plaintext,
                        delivered: false,
                    }),
                    Err(e) => {
                        assert_eq!(e, Error::NotReady);
                        assert!(from == 1 && !bob_received);
                    }
                }
            }
            _ if flight.is_empty() => {}
            4..=7 => {
                let i = choose.below(flight.len());
                let m = &mut flight[i];
                let r = &mut parties[m.to];
                if m.delivered {
                    refused(r, &m.message);
                } else {
                    let got = r.decrypt(&m.message, &mut rng()).unwrap();
                    assert_eq!(got, m.plaintext);
                    m.delivered = true;
                    bob_received |= m.to == 1;
                }
            }
            8 => {
                let m = &flight[choose.below(flight.len())];
                let bit = choose.below(m.message.len() * 8);
                let mut forged = m.message.clone();
                forged[bit / 8] ^= 1 << (bit % 8);
                refused(&mut parties[m.to], &forged);
            }
            _ => {
                let i = choose.below(flight.len());
                flight.swap_remove(i);
            }
        }
    }
}

#[test]
fn random_schedules() {
    for seed in 0..16 {
        random_schedule(config("x25519"), seed);
        random_schedule(he_config("x25519"), seed);
    }
}

#[test]
fn error_messages() {
    for e in [
        Error::NotReady,
        Error::ChainExhausted,
        Error::TooManySkipped,
        Error::DuplicateMessage,
    ] {
        assert!(!e.to_string().is_empty());
    }
}
