//! The shared test vectors in `testvectors/kdr/`. Each test generates one
//! file and checks it against the committed copy; with
//! `HPQC_WRITE_VECTORS` set, it writes the file instead:
//!
//! ```sh
//! HPQC_WRITE_VECTORS=1 cargo test --lib protocols::kdr::vectors
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::string::String;
use std::{env, fs, mem};

use rand_core::{Infallible, TryCryptoRng, TryRng};
use serde_json::{Map, Value, json};

use super::*;
use crate::hash::Blake2XbReader;
use crate::kem::schemes::by_name;

const WRITE_ENV: &str = "HPQC_WRITE_VECTORS";
const GENERATOR: &str = "github.com/katzenpost/hpqc/rust/src/protocols/kdr/vectors.rs";
const SUITES: [&str; 5] = [
    "x25519",
    "MLKEM512-X25519",
    "MLKEM768-X25519",
    "MLKEM1024-X25519",
    "MLKEM1024-X448",
];

const KDF_DESCRIPTION: &str = "KEM double ratchet (KDR v1) key derivation. \
HKDF is HKDF over HMAC-BLAKE2b-512, lp(x) = u32be(len(x)) || x. \
KDF_INIT: HKDF(ikm = shared secret, salt = \"\", info = \"hpqc-kdr-v1/init\" || lp(suite_id) || \
u8(header_encryption) || lp(associated data), 96) = root key || header key A || next header key B. \
KDF_RK: HKDF(ikm = shared secret, salt = root key, info = \"hpqc-kdr-v1/root\", 96) = root key || \
chain key || next header key. KDF_CK: message key = BLAKE2b-256(key = chain key, 0x01), next chain \
key = BLAKE2b-256(key = chain key, 0x02), applied three times. KDF_MK: HKDF(ikm = message key, salt = \
\"\", info = \"hpqc-kdr-v1/message\", 44) = AES-256-GCM-SIV key || nonce. RATCHET_KEYS: okm = HKDF(ikm \
= r, salt = root key, info = \"hpqc-kdr-v1/hedge\", seed size + 32); the new private key is the KEM's \
derive_key(okm[:seed size]), and the encapsulation to the peer key reads its randomness from an \
unbounded, unkeyed BLAKE2Xb stream over okm[seed size:]. The peer key is derive_key(peer seed); \
decapsulating the ciphertext with it gives the shared secret.";

const SESSION_FORMAT: &str = "Each vector is a two-party session: the KEM, the header mode, the \
receiver limits both parties use, the handshake's shared secret and associated data, and the \
responder's first key pair as a derive_key seed. Events run in order. init starts the initiator \
(init_initiator with the responder's public key) or the responder (init_responder with its key). \
encrypt seals plaintext_hex and gives message_hex under the event's id, or fails with error. \
decrypt opens the message of an earlier id, first XORing xor_hex into it at offset (tamper) or \
cutting it to truncate bytes, and gives plaintext_hex or fails with error. reload encodes the \
state with to_bytes and decodes it again. rng_hex is exactly the randomness the operation draws, \
and state_digest_hex is BLAKE2b-256 of the party's to_bytes() after it: a refused message leaves \
it unchanged. Error names: not_ready, chain_exhausted, too_many_skipped, duplicate_message, \
decryption_failed, short_message, unsupported_version, invalid_public_key, low_order_point.";

fn hex(bytes: &[u8]) -> String {
    ::hex::encode(bytes)
}

fn mode(he: bool) -> &'static str {
    if he { "header_encryption" } else { "plain" }
}

fn digest(r: &Ratchet) -> [u8; 32] {
    blake2b_256(&[], &r.to_bytes().unwrap()).unwrap()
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
        e if *e == SHORT_MESSAGE => "short_message",
        Error::Unsupported("ratchet message version") => "unsupported_version",
        e => panic!("no vector name for {e:?}"),
    }
}

fn file(primitive: &str, description: &str, vectors: Vec<Value>) -> Value {
    json!({
        "format_version": 1,
        "generator": GENERATOR,
        "primitive": primitive,
        "description": description,
        "vectors": vectors,
    })
}

/// Writes or checks `testvectors/kdr/<name>`. Skips when the repository's
/// `testvectors/` is absent, as in a published crate.
fn check(name: &str, value: &Value) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("testvectors");
    if !root.is_dir() {
        std::eprintln!("skipping: {} not found", root.display());
        return;
    }
    let dir = root.join("kdr");
    let path = dir.join(name);
    let text = serde_json::to_string_pretty(value).unwrap() + "\n";
    if env::var_os(WRITE_ENV).is_some() {
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, text).unwrap();
        return;
    }
    let committed = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "{} is missing or out of date: rerun with {WRITE_ENV}=1",
        path.display()
    );
}

/// A deterministic stream that records the randomness drawn from it.
struct Recorder {
    stream: Blake2XbReader,
    drawn: Vec<u8>,
}

impl Recorder {
    fn new(label: &str) -> Self {
        let mut xof = Blake2Xb::new(None, &[]).unwrap();
        xof.update(b"hpqc-kdr-vectors/").update(label.as_bytes());
        Self {
            stream: xof.finalize_xof(),
            drawn: Vec::new(),
        }
    }

    /// Bytes for a vector's inputs, not counted as drawn.
    fn input(&mut self, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        self.stream.read(&mut b).unwrap();
        b
    }

    fn array(&mut self) -> [u8; 32] {
        self.input(32).try_into().unwrap()
    }

    fn take(&mut self) -> Vec<u8> {
        mem::take(&mut self.drawn)
    }
}

impl TryRng for Recorder {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        self.stream.read(dst).unwrap();
        self.drawn.extend_from_slice(dst);
        Ok(())
    }
}

impl TryCryptoRng for Recorder {}

fn kdf_file() -> Value {
    let mut rng = Recorder::new("kdf");
    let mut vectors = Vec::new();
    for name in SUITES {
        let kem = by_name(name).unwrap();
        for he in [false, true] {
            let sk = rng.array();
            let ad = rng.input(16);
            let [rk, hka, nhkb] = kdf_init(&*kem, &sk, &ad, he).unwrap();
            vectors.push(json!({
                "name": format!("kdf_init/{name}/{}", mode(he)),
                "function": "KDF_INIT",
                "kem_name": name,
                "suite_id": format!("{name}/HKDF-BLAKE2b-512/AES-256-GCM-SIV"),
                "header_encryption": he,
                "shared_secret_hex": hex(&sk),
                "associated_data_hex": hex(&ad),
                "root_key_hex": hex(&*rk),
                "header_key_a_hex": hex(&*hka),
                "next_header_key_b_hex": hex(&*nhkb),
            }));
        }
        let rk = rng.array();
        let peer_seed = rng.input(kem.seed_size());
        let peer = kem.derive_key(&peer_seed).unwrap();
        let r = rng.array();
        let (sk, ct, ss) = ratchet_keys_from(&*kem, &rk, &*peer.public_key(), &r).unwrap();
        assert_eq!(*kem.decapsulate(&*peer, &ct).unwrap(), *ss);
        vectors.push(json!({
            "name": format!("ratchet_keys/{name}"),
            "function": "RATCHET_KEYS",
            "kem_name": name,
            "root_key_hex": hex(&rk),
            "peer_seed_hex": hex(&peer_seed),
            "peer_public_key_hex": hex(&peer.public_key().to_bytes()),
            "r_hex": hex(&r),
            "private_key_hex": hex(&sk.to_bytes()),
            "public_key_hex": hex(&sk.public_key().to_bytes()),
            "ciphertext_hex": hex(&ct),
            "shared_secret_hex": hex(&ss),
        }));
    }
    for i in 0..2 {
        let rk = rng.array();
        let ss = rng.array();
        let [next, ck, nhk] = kdf_rk(&rk, &ss).unwrap();
        vectors.push(json!({
            "name": format!("kdf_rk/{i}"),
            "function": "KDF_RK",
            "root_key_hex": hex(&rk),
            "shared_secret_hex": hex(&ss),
            "next_root_key_hex": hex(&*next),
            "chain_key_hex": hex(&*ck),
            "next_header_key_hex": hex(&*nhk),
        }));
    }
    let start = rng.array();
    let mut ck = Zeroizing::new(start);
    let mut steps = Vec::new();
    for _ in 0..3 {
        let (next, mk) = kdf_ck(&ck).unwrap();
        steps.push(json!({
            "message_key_hex": hex(&*mk),
            "next_chain_key_hex": hex(&*next),
        }));
        ck = next;
    }
    vectors.push(json!({
        "name": "kdf_ck/0",
        "function": "KDF_CK",
        "chain_key_hex": hex(&start),
        "steps": steps,
    }));
    for i in 0..2 {
        let mk = rng.array();
        let (key, nonce) = kdf_mk(&mk).unwrap();
        vectors.push(json!({
            "name": format!("kdf_mk/{i}"),
            "function": "KDF_MK",
            "message_key_hex": hex(&mk),
            "key_hex": hex(&*key),
            "nonce_hex": hex(&*nonce),
        }));
    }
    file("kdr_kdf", KDF_DESCRIPTION, vectors)
}

#[derive(Clone, Copy)]
enum Party {
    A,
    B,
}

impl Party {
    fn index(self) -> usize {
        match self {
            Party::A => 0,
            Party::B => 1,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Party::A => "initiator",
            Party::B => "responder",
        }
    }
}

use Party::{A, B};

/// A modification of a plain message.
#[derive(Clone, Copy)]
enum Tamper {
    Version,
    Pn,
    N,
    Pk,
    Ct,
    /// An ML-KEM coefficient of 4095, right after a 32-byte X25519 key.
    InvalidPk,
    Body,
    Truncate,
}

enum Ev {
    Send(Party, &'static str),
    SendWith(Party, &'static str, Vec<u8>),
    SendRefused(Party, Error),
    Recv(Party, &'static str),
    /// A message refused, with the error when it is certain.
    Refuse(Party, &'static str, Option<Tamper>, Option<Error>),
    Reload(Party),
}

use Ev::{Recv, Refuse, Reload, Send, SendRefused, SendWith};

fn sends(party: Party, ids: &[&'static str]) -> Vec<Ev> {
    ids.iter().map(|id| Send(party, id)).collect()
}

fn recvs(party: Party, ids: &[&'static str]) -> Vec<Ev> {
    ids.iter().map(|id| Recv(party, id)).collect()
}

fn plaintext(id: &str) -> Vec<u8> {
    format!("message {id}").into_bytes()
}

struct Limits {
    max_skip: u32,
    max_skipped_total: usize,
    max_skipped_age: u64,
}

const DEFAULT_LIMITS: Limits = Limits {
    max_skip: DEFAULT_MAX_SKIP,
    max_skipped_total: DEFAULT_MAX_SKIPPED_TOTAL,
    max_skipped_age: DEFAULT_MAX_SKIPPED_AGE,
};

fn tamper(t: Tamper, m: &[u8], kem: &dyn Scheme) -> (&'static str, Value, Vec<u8>) {
    let pk_len = kem.public_key_size();
    let (offset, mask) = match t {
        Tamper::Truncate => {
            let len = PREFIX_LEN + pk_len + kem.ciphertext_size() + TAG_LEN - 1;
            return ("truncate", json!(len), m[..len].to_vec());
        }
        Tamper::Version => (0, vec![0x03]),
        Tamper::Pn => (4, vec![0x01]),
        Tamper::N => (8, vec![0x02]),
        Tamper::Pk => (PREFIX_LEN, vec![0x01]),
        Tamper::Ct => (PREFIX_LEN + pk_len, vec![0x01]),
        Tamper::Body => (m.len() - 1, vec![0x01]),
        Tamper::InvalidPk => {
            let o = PREFIX_LEN + 32;
            (o, vec![m[o] ^ 0xff, m[o + 1] ^ (m[o + 1] | 0x0f)])
        }
    };
    let mut out = m.to_vec();
    for (i, b) in mask.iter().enumerate() {
        out[offset + i] ^= b;
    }
    let spec = json!({"offset": offset, "xor_hex": hex(&mask)});
    ("tamper", spec, out)
}

/// One event: what the party did, the randomness it drew, and its state
/// digest after.
fn event(
    party: Party,
    op: &str,
    fields: Vec<(&str, Value)>,
    rng: &mut Recorder,
    r: &Ratchet,
) -> Value {
    let mut event = Map::new();
    event.insert("party".into(), party.name().into());
    event.insert("op".into(), op.into());
    for (k, v) in fields {
        event.insert(k.into(), v);
    }
    event.insert("rng_hex".into(), hex(&rng.take()).into());
    event.insert("state_digest_hex".into(), hex(&digest(r)).into());
    Value::Object(event)
}

fn session(scenario: &str, kem_name: &str, he: bool, limits: &Limits, script: &[Ev]) -> Value {
    let kem = by_name(kem_name).unwrap();
    let config = Config {
        kem: kem.clone(),
        header_encryption: he,
        max_skip: limits.max_skip,
        max_skipped_total: limits.max_skipped_total,
        max_skipped_age: limits.max_skipped_age,
    };
    let name = format!("{scenario}/{kem_name}/{}", mode(he));
    let mut rng = Recorder::new(&name);
    let sk = rng.array();
    let ad = format!("hpqc-kdr-v1 vectors: {name}").into_bytes();
    let seed = rng.input(kem.seed_size());
    let responder_key = kem.derive_key(&seed).unwrap();
    let responder_pk = responder_key.public_key().to_bytes();

    let mut events = Vec::new();
    let mut record = |party: Party, op, fields, rng: &mut Recorder, r: &Ratchet| {
        events.push(event(party, op, fields, rng, r));
    };

    let alice = Ratchet::init_initiator(config.clone(), &sk, &ad, &responder_pk, &mut rng).unwrap();
    record(A, "init", vec![], &mut rng, &alice);
    let bob = Ratchet::init_responder(config.clone(), &sk, &ad, responder_key).unwrap();
    record(B, "init", vec![], &mut rng, &bob);
    let mut parties = [alice, bob];
    let mut sent: BTreeMap<&str, (Vec<u8>, Vec<u8>)> = BTreeMap::new();

    for ev in script {
        match ev {
            Send(p, id) | SendWith(p, id, _) => {
                let pt = match ev {
                    SendWith(_, _, pt) => pt.clone(),
                    _ => plaintext(id),
                };
                let r = &mut parties[p.index()];
                let m = r.encrypt(&pt, &mut rng).unwrap();
                let fields = vec![
                    ("id", json!(id)),
                    ("plaintext_hex", json!(hex(&pt))),
                    ("message_hex", json!(hex(&m))),
                ];
                record(*p, "encrypt", fields, &mut rng, r);
                sent.insert(id, (m, pt));
            }
            SendRefused(p, expected) => {
                let r = &mut parties[p.index()];
                let before = digest(r);
                let pt = b"refused";
                let e = r.encrypt(pt, &mut rng).unwrap_err();
                assert_eq!(e, *expected, "{name}");
                assert_eq!(digest(r), before, "{name}");
                let fields = vec![
                    ("plaintext_hex", json!(hex(pt))),
                    ("error", json!(error_name(&e))),
                ];
                record(*p, "encrypt", fields, &mut rng, r);
            }
            Recv(p, id) => {
                let (m, pt) = &sent[id];
                let r = &mut parties[p.index()];
                assert_eq!(&r.decrypt(m, &mut rng).unwrap(), pt, "{name} {id}");
                let fields = vec![("message", json!(id)), ("plaintext_hex", json!(hex(pt)))];
                record(*p, "decrypt", fields, &mut rng, r);
            }
            Refuse(p, id, t, expected) => {
                let mut fields = vec![("message", json!(id))];
                let m = match t {
                    Some(t) => {
                        let (key, spec, m) = tamper(*t, &sent[id].0, &*kem);
                        fields.push((key, spec));
                        m
                    }
                    None => sent[id].0.clone(),
                };
                let r = &mut parties[p.index()];
                let before = digest(r);
                let e = r.decrypt(&m, &mut rng).unwrap_err();
                if let Some(expected) = expected {
                    assert_eq!(e, *expected, "{name} {id}");
                }
                assert_eq!(digest(r), before, "{name} {id}");
                assert!(rng.drawn.is_empty(), "{name} {id}");
                fields.push(("error", json!(error_name(&e))));
                record(*p, "decrypt", fields, &mut rng, r);
            }
            Reload(p) => {
                let r = &mut parties[p.index()];
                let bytes = r.to_bytes().unwrap();
                *r = Ratchet::from_bytes(config.clone(), &bytes).unwrap();
                assert_eq!(*r.to_bytes().unwrap(), *bytes);
                record(*p, "reload", vec![], &mut rng, r);
            }
        }
    }

    json!({
        "name": name,
        "kem_name": kem_name,
        "header_encryption": he,
        "max_skip": limits.max_skip,
        "max_skipped_total": limits.max_skipped_total,
        "max_skipped_age": limits.max_skipped_age,
        "shared_secret_hex": hex(&sk),
        "associated_data_hex": hex(&ad),
        "responder_seed_hex": hex(&seed),
        "responder_public_key_hex": hex(&responder_pk),
        "events": events,
    })
}

fn pingpong() -> Vec<Ev> {
    let mut s = vec![SendRefused(B, Error::NotReady)];
    for (a, b) in [
        ("a1", "b1"),
        ("a2", "b2"),
        ("a3", "b3"),
        ("a4", "b4"),
        ("a5", "b5"),
    ] {
        s.extend([Send(A, a), Recv(B, a), Send(B, b), Recv(A, b)]);
    }
    s
}

fn burst() -> Vec<Ev> {
    let mut s = sends(A, &["a1", "a2", "a3", "a4", "a5"]);
    s.extend(recvs(B, &["a1", "a2", "a3", "a4", "a5"]));
    s.extend([Send(B, "b1"), Recv(A, "b1")]);
    s.extend([
        SendWith(A, "a6", vec![]),
        SendWith(A, "a7", vec![0x5a; 200]),
    ]);
    s.extend(sends(A, &["a8", "a9", "a10"]));
    s.extend(recvs(B, &["a6", "a7", "a8", "a9", "a10"]));
    s
}

fn reorder() -> Vec<Ev> {
    let mut s = sends(A, &["a1", "a2", "a3", "a4", "a5"]);
    s.extend(recvs(B, &["a3", "a1", "a5", "a2", "a4"]));
    s.extend(sends(B, &["b1", "b2", "b3"]));
    s.extend(recvs(A, &["b2", "b3", "b1"]));
    s
}

fn late() -> Vec<Ev> {
    let mut s = sends(A, &["a1", "a2", "a3"]);
    s.extend([Recv(B, "a1"), Send(B, "b1"), Recv(A, "b1"), Send(A, "a4")]);
    s.extend(recvs(B, &["a4", "a3", "a2"]));
    s
}

fn lost() -> Vec<Ev> {
    let mut s = sends(A, &["a1", "a2", "a3", "a4"]);
    s.extend(recvs(B, &["a1", "a4"]));
    s.extend(sends(B, &["b1", "b2"]));
    s.extend([Recv(A, "b2"), Send(A, "a5"), Recv(B, "a5")]);
    s.extend([Send(B, "b3"), Recv(A, "b3")]);
    s
}

const MAX_SKIP_LIMITS: Limits = Limits {
    max_skip: 4,
    ..DEFAULT_LIMITS
};

fn max_skip() -> Vec<Ev> {
    let mut s = sends(A, &["a1", "a2", "a3", "a4", "a5", "a6", "a7"]);
    s.push(Refuse(B, "a7", None, Some(Error::TooManySkipped)));
    s.extend(recvs(B, &["a5", "a7", "a1"]));
    s.extend([Send(B, "b1"), Recv(A, "b1")]);
    s.extend(sends(A, &["a8", "a9", "a10", "a11", "a12", "a13"]));
    s.extend([Recv(B, "a8"), Send(B, "b2"), Recv(A, "b2"), Send(A, "a14")]);
    // a14 would skip the five keys of a9 to a13 through its pn.
    s.push(Refuse(B, "a14", None, Some(Error::TooManySkipped)));
    s.extend(recvs(B, &["a9", "a14", "a13"]));
    s
}

fn tampered(mlkem: bool) -> Vec<Ev> {
    use Tamper::*;
    let mut s = vec![Send(A, "a1"), Send(A, "a2"), Recv(B, "a1")];
    let certain = |t| match t {
        Version => Some(Error::Unsupported("ratchet message version")),
        InvalidPk => Some(Error::InvalidKey),
        Truncate => Some(SHORT_MESSAGE),
        _ => None,
    };
    let mut kinds = vec![Version, Pn, N, Pk, Ct, Body, Truncate];
    if mlkem {
        kinds.push(InvalidPk);
    }
    for &t in &kinds {
        s.push(Refuse(B, "a2", Some(t), certain(t)));
    }
    s.extend([Recv(B, "a2"), Send(B, "b1")]);
    for &t in &kinds {
        s.push(Refuse(A, "b1", Some(t), certain(t)));
    }
    s.push(Recv(A, "b1"));
    s
}

fn replay() -> Vec<Ev> {
    use Error::{DecryptionFailed, DuplicateMessage};
    vec![
        Send(A, "a1"),
        Recv(B, "a1"),
        Refuse(B, "a1", None, Some(DuplicateMessage)),
        Send(A, "a2"),
        Send(A, "a3"),
        Recv(B, "a3"),
        Recv(B, "a2"),
        Refuse(B, "a2", None, Some(DuplicateMessage)),
        Send(B, "b1"),
        Recv(A, "b1"),
        Refuse(A, "b1", None, Some(DuplicateMessage)),
        Send(A, "a4"),
        Recv(B, "a4"),
        // From a chain the responder has moved past.
        Refuse(B, "a1", None, Some(DecryptionFailed)),
    ]
}

const EXPIRY_LIMITS: Limits = Limits {
    max_skipped_total: 3,
    max_skipped_age: 2,
    ..DEFAULT_LIMITS
};

fn expiry() -> Vec<Ev> {
    use Error::{DecryptionFailed, DuplicateMessage};
    let mut s = sends(A, &["a1", "a2", "a3", "a4", "a5", "a6"]);
    // Of the five keys a6 skips, only the newest three are kept.
    s.extend([
        Recv(B, "a6"),
        Refuse(B, "a1", None, Some(DuplicateMessage)),
        Refuse(B, "a2", None, Some(DuplicateMessage)),
        Recv(B, "a3"),
    ]);
    for (b, a) in [("b1", "a7"), ("b2", "a8"), ("b3", "a9")] {
        s.extend([Send(B, b), Recv(A, b), Send(A, a), Recv(B, a)]);
        if a == "a8" {
            // Two receiving steps after it was stored: still kept.
            s.push(Recv(B, "a5"));
        }
    }
    // Three steps after: expired.
    s.push(Refuse(B, "a4", None, Some(DecryptionFailed)));
    s
}

fn persist() -> Vec<Ev> {
    let mut s = Vec::new();
    for ev in burst() {
        s.extend([ev, Reload(A), Reload(B)]);
    }
    s
}

fn scenario(
    scenario: &str,
    description: &str,
    script: fn() -> Vec<Ev>,
    limits: &Limits,
    header_encryption: bool,
) {
    let mut suites = vec!["x25519", DEFAULT_KEM];
    if scenario == "pingpong" {
        suites.push("MLKEM1024-X448");
    }
    let mut vectors = Vec::new();
    for he in [false, true] {
        if he && !header_encryption {
            continue;
        }
        for kem in &suites {
            if he && *kem == "MLKEM1024-X448" {
                continue;
            }
            vectors.push(session(scenario, kem, he, limits, &script()));
        }
    }
    let description =
        format!("KEM double ratchet (KDR v1) sessions: {description} {SESSION_FORMAT}");
    check(
        &format!("session_{scenario}.json"),
        &file(&format!("kdr_session_{scenario}"), &description, vectors),
    );
}

#[test]
fn kdf() {
    check("kdf.json", &kdf_file());
}

#[test]
fn session_pingpong() {
    scenario(
        "pingpong",
        "ten messages taking turns, after the responder is refused for sending first.",
        pingpong,
        &DEFAULT_LIMITS,
        true,
    );
}

#[test]
fn session_burst() {
    scenario(
        "burst",
        "a burst of five, a reply, then five more with an empty and a 200-byte plaintext.",
        burst,
        &DEFAULT_LIMITS,
        true,
    );
}

#[test]
fn session_reorder() {
    scenario(
        "reorder",
        "messages delivered out of order within a chain, in both directions.",
        reorder,
        &DEFAULT_LIMITS,
        true,
    );
}

#[test]
fn session_late() {
    scenario(
        "late",
        "messages of a previous chain delivered after a ratchet step, through its pn.",
        late,
        &DEFAULT_LIMITS,
        true,
    );
}

#[test]
fn session_lost() {
    scenario(
        "lost",
        "messages never delivered, in both directions.",
        lost,
        &DEFAULT_LIMITS,
        true,
    );
}

#[test]
fn session_max_skip() {
    scenario(
        "max_skip",
        "max_skip of 4: messages that would skip more keys are refused, within one chain and \
         through pn, and decrypt once fewer keys are left to skip.",
        max_skip,
        &MAX_SKIP_LIMITS,
        false,
    );
}

#[test]
fn session_tamper() {
    let mut vectors = Vec::new();
    for kem in ["x25519", DEFAULT_KEM] {
        let script = tampered(kem != "x25519");
        vectors.push(session("tamper", kem, false, &DEFAULT_LIMITS, &script));
    }
    let description = format!(
        "KEM double ratchet (KDR v1) sessions: a message of the current chain and a message \
         starting a new chain, each refused with its version, pn, n, pk, ct or last body byte \
         changed, cut one byte short of the shortest message, and with ML-KEM an invalid \
         public key, then delivered intact. {SESSION_FORMAT}"
    );
    check(
        "session_tamper.json",
        &file("kdr_session_tamper", &description, vectors),
    );
}

#[test]
fn session_replay() {
    scenario(
        "replay",
        "delivered messages replayed: refused as duplicates, or as undecryptable once their chain \
         is gone.",
        replay,
        &DEFAULT_LIMITS,
        false,
    );
}

#[test]
fn session_expiry() {
    scenario(
        "expiry",
        "max_skipped_total of 3 and max_skipped_age of 2: the oldest skipped keys are evicted, \
         and the rest expire three receiving steps after they were stored.",
        expiry,
        &EXPIRY_LIMITS,
        false,
    );
}

#[test]
fn session_persist() {
    scenario(
        "persist",
        "the burst session with both states reloaded after every event.",
        persist,
        &DEFAULT_LIMITS,
        false,
    );
}
