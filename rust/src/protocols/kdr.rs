//! The KEM double ratchet (KDR v1): end-to-end encryption for a two-party
//! session over any KEM.
//!
//! KDR is the double ratchet with each Diffie-Hellman ratchet step done by
//! KEM encapsulation. Every message is sealed under its own key, taken from
//! a symmetric chain, and each turn of the conversation starts new chains
//! from a fresh encapsulation:
//!
//! - Each party holds one KEM key pair at a time. Every header carries the
//!   sender's current public key `pk` and the ciphertext `ct` of the
//!   sender's last ratchet step.
//! - On receiving a new `pk`, a party decapsulates its `ct` with its own
//!   private key, which gives the new receiving chain. It then generates a
//!   fresh key pair and encapsulates to the new `pk`, which gives its new
//!   sending chain. Both secrets are mixed into the root key.
//! - Each message advances its chain by one step and its key is deleted
//!   once used, so earlier messages stay secret when the state is read
//!   later (forward secrecy). The fresh key pairs heal the session after a
//!   state compromise (post-compromise security).
//!
//! Messages may arrive out of order or never: the keys of skipped messages
//! are kept, within the [`Config`] limits, until their message arrives or
//! they expire. With the default KEM, the `MLKEM768-X25519` hybrid, every
//! ratchet secret stays confidential while either ML-KEM-768 or X25519 is
//! unbroken.
//!
//! # Session start
//!
//! The handshake is the caller's. It gives both parties a 32-byte shared
//! secret, associated data that binds the session to both identities (at
//! most [`MAX_AD_LEN`] bytes), and the responder's first ratchet key pair,
//! whose public key the initiator has authenticated. Use that key pair for
//! this one session. The initiator sends first; the responder can send once
//! it has received.
//!
//! ```
//! use hpqc::protocols::kdr::{Config, Ratchet};
//! use hpqc::rand_core::UnwrapErr;
//!
//! let rng = &mut UnwrapErr(getrandom::SysRng);
//! let config = Config::recommended()?;
//!
//! // From the handshake.
//! let shared_secret = [7; 32];
//! let ad = b"both identity keys";
//! let bob_key = config.kem.generate_key(rng);
//! let bob_public_key = bob_key.public_key().to_bytes();
//!
//! let mut alice =
//!     Ratchet::init_initiator(config.clone(), &shared_secret, ad, &bob_public_key, rng)?;
//! let mut bob = Ratchet::init_responder(config, &shared_secret, ad, bob_key)?;
//!
//! let to_bob = alice.encrypt(b"hello bob", rng)?;
//! assert_eq!(to_bob.len(), alice.overhead() + 9);
//! assert_eq!(bob.decrypt(&to_bob, rng)?, b"hello bob");
//!
//! let to_alice = bob.encrypt(b"hello alice", rng)?;
//! assert_eq!(alice.decrypt(&to_alice, rng)?, b"hello alice");
//! # Ok::<(), hpqc::Error>(())
//! ```
//!
//! # Messages
//!
//! A message is a header and the sealed plaintext:
//!
//! ```text
//! header = 0x01 || u32be(pn) || u32be(n) || pk || ct
//! body   = AES-256-GCM-SIV(key, nonce, plaintext, aad = lp(AD) || header)
//! ```
//!
//! `n` is the message's number in its sending chain and `pn` the length of
//! the sender's previous sending chain; `lp(x)` is `u32be(len(x)) || x`.
//! With [`Config::header_encryption`] the header is itself sealed, behind a
//! random 12-byte nonce, under a header key that changes at each ratchet
//! step, and the body's AAD covers the sealed header instead. Every message
//! carries the full `pk` and `ct`, so any one message of a chain can start
//! it: [`Ratchet::overhead`] is 2361 bytes for `MLKEM768-X25519`, 2389 with
//! header encryption.
//!
//! # Key derivation
//!
//! `HKDF` is HKDF over HMAC-BLAKE2b-512 ([`hkdf_blake2b`]), and `SUITE_ID`
//! is the KEM's name followed by `"/HKDF-BLAKE2b-512/AES-256-GCM-SIV"`.
//!
//! [`hkdf_blake2b`]: crate::hash::hkdf_blake2b
//!
//! ```text
//! KDF_INIT(SK, AD, he) = HKDF(SK, "", "hpqc-kdr-v1/init" || lp(SUITE_ID) || u8(he) || lp(AD), 96)
//!                      = RK0 || HKA || NHKB
//! KDF_RK(rk, ss)       = HKDF(ss, rk, "hpqc-kdr-v1/root", 96) = rk' || ck || nhk
//! KDF_CK(ck)           = (ck' = BLAKE2b-256(key = ck, 0x02), mk = BLAKE2b-256(key = ck, 0x01))
//! KDF_MK(mk)           = HKDF(mk, "", "hpqc-kdr-v1/message", 44) = key || nonce
//! ```
//!
//! Header keys are used only with header encryption; otherwise they are
//! derived and discarded. Each new key pair and its encapsulation draw 32
//! bytes `r` from the caller's RNG, hedged with the root key:
//! `HKDF(r, rk, "hpqc-kdr-v1/hedge", seed_size + 32)` gives the key pair's
//! seed and the 32-byte seed of a BLAKE2Xb stream the encapsulation reads.
//!
//! # State
//!
//! [`Ratchet::decrypt`] changes the state only when it returns a plaintext,
//! so a forged, replayed or corrupted message leaves it as it was. Secrets
//! are zeroed when dropped, and the state has no `Clone` and a `Debug` that
//! prints only counters. [`Ratchet::to_bytes`] encodes it for storage, which
//! must be encrypted at rest: restoring an older copy reuses message keys,
//! so always overwrite the previous one.
//!
//! The full design is `docs/kdr.md` of the hpqc repository, and the test
//! vectors shared with other implementations are in its `testvectors/kdr/`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::fmt;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use rand_core::{CryptoRng, UnwrapErr};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hash::{Blake2Xb, blake2b_256, hkdf_blake2b};
use crate::kem::{PrivateKey, PublicKey, Scheme, schemes};
use crate::prelude::*;
use crate::util::{len_u32, to_array};
use crate::{Error, Result, SecretBytes};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// The registry name of the default KEM, ML-KEM-768 with X25519.
pub const DEFAULT_KEM: &str = "MLKEM768-X25519";
/// The default for [`Config::max_skip`].
pub const DEFAULT_MAX_SKIP: u32 = 1000;
/// The default for [`Config::max_skipped_total`].
pub const DEFAULT_MAX_SKIPPED_TOTAL: usize = 2000;
/// The default for [`Config::max_skipped_age`].
pub const DEFAULT_MAX_SKIPPED_AGE: u64 = 10;
/// The longest associated data a session takes.
pub const MAX_AD_LEN: usize = 1024;
/// The most bytes a KEM public key and ciphertext may take together. Every
/// message carries both, so larger KEMs, such as Classic McEliece, are
/// refused.
pub const MAX_KEM_LEN: usize = 64 * 1024;

const VERSION: u8 = 0x01;
const STATE_VERSION: u8 = 0x01;
/// The version, `pn` and `n` in front of a header's `pk` and `ct`.
const PREFIX_LEN: usize = 9;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

const LABEL_INIT: &[u8] = b"hpqc-kdr-v1/init";
const LABEL_ROOT: &[u8] = b"hpqc-kdr-v1/root";
const LABEL_MESSAGE: &[u8] = b"hpqc-kdr-v1/message";
const LABEL_HEDGE: &[u8] = b"hpqc-kdr-v1/hedge";
const LABEL_HEADER: &[u8] = b"hpqc-kdr-v1/header";
const SUITE_SUFFIX: &[u8] = b"/HKDF-BLAKE2b-512/AES-256-GCM-SIV";

const SHORT_MESSAGE: Error = Error::InvalidInput("ratchet message too short");
const MALFORMED_STATE: Error = Error::InvalidInput("malformed ratchet state");

type Key = Zeroizing<[u8; KEY_LEN]>;

/// The KEM and limits of a session. The two parties must use the same KEM
/// and header mode; the limits are each party's own.
#[derive(Clone)]
pub struct Config {
    /// The KEM of every ratchet step.
    pub kem: Arc<dyn Scheme>,
    /// Whether headers are encrypted.
    pub header_encryption: bool,
    /// The most message keys one received message may skip in one chain.
    pub max_skip: u32,
    /// The most skipped message keys kept; the oldest go first.
    pub max_skipped_total: usize,
    /// How many further receiving ratchet steps a skipped key outlives.
    pub max_skipped_age: u64,
}

impl Config {
    /// `kem` with plain headers and the default limits.
    pub fn new(kem: Arc<dyn Scheme>) -> Self {
        Self {
            kem,
            header_encryption: false,
            max_skip: DEFAULT_MAX_SKIP,
            max_skipped_total: DEFAULT_MAX_SKIPPED_TOTAL,
            max_skipped_age: DEFAULT_MAX_SKIPPED_AGE,
        }
    }

    /// The default KEM, [`DEFAULT_KEM`], with plain headers and the
    /// default limits.
    pub fn recommended() -> Result<Self> {
        schemes::by_name(DEFAULT_KEM)
            .map(Self::new)
            .ok_or(Error::Unsupported("the default KEM is not registered"))
    }

    fn check(&self, ad: &[u8]) -> Result<()> {
        if ad.len() > MAX_AD_LEN {
            return Err(Error::InvalidInput(
                "associated data longer than 1024 bytes",
            ));
        }
        let kem_len = self
            .kem
            .public_key_size()
            .saturating_add(self.kem.ciphertext_size());
        if kem_len > MAX_KEM_LEN {
            return Err(Error::Unsupported("KEM too large for a ratchet"));
        }
        Ok(())
    }

    fn header_len(&self) -> usize {
        PREFIX_LEN + self.kem.public_key_size() + self.kem.ciphertext_size()
    }

    /// The length of the header as sent: sealed with header encryption.
    fn sent_header_len(&self) -> usize {
        if self.header_encryption {
            NONCE_LEN + self.header_len() + TAG_LEN
        } else {
            self.header_len()
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("kem", &self.kem.name())
            .field("header_encryption", &self.header_encryption)
            .field("max_skip", &self.max_skip)
            .field("max_skipped_total", &self.max_skipped_total)
            .field("max_skipped_age", &self.max_skipped_age)
            .finish()
    }
}

/// The sending chain, and what every header of it repeats.
#[derive(Clone)]
struct Sending {
    /// The chain key, `CKs`.
    ck: Key,
    /// The ciphertext of this party's last ratchet step, `ct_out`.
    ct: Vec<u8>,
    /// The header key `HKs`, with header encryption.
    hk: Option<Key>,
}

/// The receiving chain.
#[derive(Clone)]
struct Receiving {
    /// The chain key, `CKr`.
    ck: Key,
    /// Names the chain's skipped keys: BLAKE2b-256 of the peer's public
    /// key, or with header encryption the header key `HKr`.
    id: Key,
}

/// The header keys of the next ratchet step, with header encryption.
struct NextHeaderKeys {
    /// `NHKs`.
    send: Key,
    /// `NHKr`.
    recv: Key,
}

/// The key of a message that was skipped over and has not arrived yet.
struct SkippedKey {
    chain_id: Key,
    n: u32,
    /// The receiving ratchet steps done when it was stored.
    step: u64,
    mk: Key,
}

/// One side of a KEM double ratchet session.
pub struct Ratchet {
    config: Config,
    ad: Vec<u8>,
    rk: Key,
    sk_self: Box<dyn PrivateKey>,
    pk_self: Vec<u8>,
    pk_peer: Option<Vec<u8>>,
    send: Option<Sending>,
    recv: Option<Receiving>,
    /// Present exactly with header encryption.
    next: Option<NextHeaderKeys>,
    ns: u32,
    nr: u32,
    pn: u32,
    steps: u64,
    /// Boxed so that growing the queue moves no key material.
    skipped: VecDeque<Box<SkippedKey>>,
}

/// A parsed header.
struct Header<'a> {
    pn: u32,
    n: u32,
    pk_bytes: &'a [u8],
    pk: Box<dyn PublicKey>,
    ct: &'a [u8],
}

/// The changes a decryption makes, applied once its tag has verified.
enum Update {
    /// The stored skipped key at this index opened the message.
    Skipped(usize),
    Chain(Box<Advance>),
}

/// Skipped keys are boxed from the start, so that no growing collection
/// moves key material and leaves a copy in memory it frees.
type Skipped = Vec<Box<SkippedKey>>;

struct Advance {
    /// Keys skipped in the receiving chain before any ratchet step.
    old: Skipped,
    turn: Option<Turn>,
    /// Keys skipped in the receiving chain the ratchet step started.
    new: Skipped,
    recv: Receiving,
    nr: u32,
}

/// A KEM ratchet step: both halves, receiving and sending.
struct Turn {
    rk: Key,
    pk_peer: Vec<u8>,
    pn: u32,
    steps: u64,
    sk_self: Box<dyn PrivateKey>,
    pk_self: Vec<u8>,
    send: Sending,
    next: Option<NextHeaderKeys>,
}

impl Ratchet {
    /// Starts the initiator's side, which sends first, from the handshake's
    /// shared secret and associated data and the responder's authenticated
    /// first public key.
    pub fn init_initiator(
        config: Config,
        shared_secret: &[u8; 32],
        ad: &[u8],
        peer_public_key: &[u8],
        rng: &mut dyn CryptoRng,
    ) -> Result<Self> {
        config.check(ad)?;
        let kem = &*config.kem;
        let [rk0, hka, nhkb] = kdf_init(kem, shared_secret, ad, config.header_encryption)?;
        let peer = kem.public_key_from_bytes(peer_public_key)?;
        let (sk_self, ct, ss) = ratchet_keys(kem, &rk0, &*peer, rng)?;
        let [rk, cks, nhks] = kdf_rk(&rk0, &ss)?;
        let (hk, next) = if config.header_encryption {
            let next = NextHeaderKeys {
                send: nhks,
                recv: nhkb,
            };
            (Some(hka), Some(next))
        } else {
            (None, None)
        };
        Ok(Self {
            ad: ad.to_vec(),
            rk,
            pk_self: sk_self.public_key().to_bytes(),
            sk_self,
            pk_peer: Some(peer_public_key.to_vec()),
            send: Some(Sending { ck: cks, ct, hk }),
            recv: None,
            next,
            ns: 0,
            nr: 0,
            pn: 0,
            steps: 0,
            skipped: VecDeque::new(),
            config,
        })
    }

    /// Starts the responder's side from the handshake's shared secret and
    /// associated data and the responder's first key pair, a key of
    /// `config.kem`. It can send once it has received a message.
    pub fn init_responder(
        config: Config,
        shared_secret: &[u8; 32],
        ad: &[u8],
        private_key: Box<dyn PrivateKey>,
    ) -> Result<Self> {
        config.check(ad)?;
        let kem = &*config.kem;
        // Re-parsing checks that the key belongs to this KEM.
        let sk_self = kem.private_key_from_bytes(&private_key.to_bytes())?;
        drop(private_key);
        let [rk, hka, nhkb] = kdf_init(kem, shared_secret, ad, config.header_encryption)?;
        let next = config.header_encryption.then(|| NextHeaderKeys {
            send: nhkb,
            recv: hka,
        });
        Ok(Self {
            ad: ad.to_vec(),
            rk,
            pk_self: sk_self.public_key().to_bytes(),
            sk_self,
            pk_peer: None,
            send: None,
            recv: None,
            next,
            ns: 0,
            nr: 0,
            pn: 0,
            steps: 0,
            skipped: VecDeque::new(),
            config,
        })
    }

    /// The session's KEM, header mode and limits.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// How many bytes a message adds to its plaintext.
    pub fn overhead(&self) -> usize {
        self.config.sent_header_len() + TAG_LEN
    }

    /// Encrypts the next message. `rng` gives the header nonce with header
    /// encryption and is not used otherwise. Fails with
    /// [`Error::NotReady`] until the responder has received a message.
    pub fn encrypt(&mut self, plaintext: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let send = self.send.as_ref().ok_or(Error::NotReady)?;
        if self.ns == u32::MAX {
            return Err(Error::ChainExhausted);
        }
        let (ck, mk) = kdf_ck(&send.ck)?;
        let header = encode_header(self.pn, self.ns, &self.pk_self, &send.ct);
        let mut message = match &send.hk {
            Some(hk) => {
                let mut nonce = [0u8; NONCE_LEN];
                rng.fill_bytes(&mut nonce);
                let sealed = seal(hk, &nonce, &header, &self.header_aad()?)?;
                [&nonce[..], &sealed].concat()
            }
            None => header,
        };
        let (key, nonce) = kdf_mk(&mk)?;
        let body = seal(&key, &nonce, plaintext, &self.body_aad(&message)?)?;
        message.extend_from_slice(&body);
        if let Some(send) = &mut self.send {
            send.ck = ck;
        }
        self.ns += 1;
        Ok(message)
    }

    /// Decrypts a message. When it starts a new chain of the peer's, this
    /// is also the KEM ratchet step, which draws 32 bytes from `rng` after
    /// the message has verified. On any error the state is unchanged:
    /// [`Error::DuplicateMessage`] for a message already decrypted or whose
    /// key was deleted, [`Error::TooManySkipped`] beyond
    /// [`Config::max_skip`], and [`Error::DecryptionFailed`] when it does
    /// not verify.
    pub fn decrypt(&mut self, message: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let (update, plaintext) = if self.config.header_encryption {
            self.open_sealed_header(message, rng)?
        } else {
            self.open_plain(message, rng)?
        };
        self.commit(update);
        Ok(plaintext)
    }

    fn open_plain(&self, message: &[u8], rng: &mut dyn CryptoRng) -> Result<(Update, Vec<u8>)> {
        let (sent_header, body) = self.split(message)?;
        let header = parse_header(&*self.config.kem, sent_header)?;
        let id = Zeroizing::new(blake2b_256(&[], header.pk_bytes)?);
        if let Some(i) = self.find_skipped(&id, header.n) {
            let plaintext = self.open_body(&self.skipped[i].mk, body, sent_header)?;
            return Ok((Update::Skipped(i), plaintext));
        }
        let new_peer = self.pk_peer.as_deref() != Some(header.pk_bytes);
        self.advance(&header, body, sent_header, new_peer, rng)
    }

    fn open_sealed_header(
        &self,
        message: &[u8],
        rng: &mut dyn CryptoRng,
    ) -> Result<(Update, Vec<u8>)> {
        let (sent_header, body) = self.split(message)?;
        let kem = &*self.config.kem;
        let aad = self.header_aad()?;
        let open_header = |hk: &[u8; KEY_LEN]| {
            let (nonce, sealed) = sent_header.split_at_checked(NONCE_LEN)?;
            open(hk, &to_array(nonce).ok()?, sealed, &aad).ok()
        };

        // Skipped keys, trying each chain's header key once.
        let mut tried: Vec<&[u8; KEY_LEN]> = Vec::new();
        for key in &self.skipped {
            if tried
                .iter()
                .any(|t| bool::from(t[..].ct_eq(&key.chain_id[..])))
            {
                continue;
            }
            tried.push(&key.chain_id);
            if let Some(bytes) = open_header(&key.chain_id) {
                let header = parse_header(kem, &bytes)?;
                if let Some(i) = self.find_skipped(&key.chain_id, header.n) {
                    let plaintext = self.open_body(&self.skipped[i].mk, body, sent_header)?;
                    return Ok((Update::Skipped(i), plaintext));
                }
            }
        }

        // The current receiving chain, then the next one.
        let current = self.recv.as_ref().map(|r| (&r.id, false));
        let next = self.next.as_ref().map(|n| (&n.recv, true));
        for (hk, new_peer) in current.into_iter().chain(next) {
            if let Some(bytes) = open_header(hk) {
                let header = parse_header(kem, &bytes)?;
                return self.advance(&header, body, sent_header, new_peer, rng);
            }
        }
        Err(Error::DecryptionFailed)
    }

    /// Decrypts a message of the current receiving chain, or with
    /// `new_peer` of the chain a KEM ratchet step starts.
    fn advance(
        &self,
        header: &Header<'_>,
        body: &[u8],
        sent_header: &[u8],
        new_peer: bool,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Update, Vec<u8>)> {
        let mut recv = self.recv.clone();
        let mut nr = self.nr;
        let mut old = Vec::new();
        let mut new = Vec::new();
        let mut received = None;
        if new_peer {
            self.skip(&mut recv, &mut nr, header.pn, self.steps, &mut old)?;
            let ss = self.config.kem.decapsulate(&*self.sk_self, header.ct)?;
            let [rk, ck, nhkr] = kdf_rk(&self.rk, &ss)?;
            let steps = self
                .steps
                .checked_add(1)
                .ok_or(Error::InvalidInput("ratchet steps exhausted"))?;
            let id = match &self.next {
                Some(next) => next.recv.clone(),
                None => Zeroizing::new(blake2b_256(&[], header.pk_bytes)?),
            };
            recv = Some(Receiving { ck, id });
            nr = 0;
            self.skip(&mut recv, &mut nr, header.n, steps, &mut new)?;
            received = Some((rk, nhkr, steps));
        } else if header.n < nr {
            return Err(Error::DuplicateMessage);
        } else {
            self.skip(&mut recv, &mut nr, header.n, self.steps, &mut old)?;
        }

        let mut recv = recv.ok_or(Error::DecryptionFailed)?;
        let (ck, mk) = kdf_ck(&recv.ck)?;
        recv.ck = ck;
        let nr = nr.checked_add(1).ok_or(Error::DecryptionFailed)?;
        let plaintext = self.open_body(&mk, body, sent_header)?;

        let turn = match received {
            Some((rk, nhkr, steps)) => Some(self.turn(header, rk, nhkr, steps, rng)?),
            None => None,
        };
        let advance = Advance {
            old,
            turn,
            new,
            recv,
            nr,
        };
        Ok((Update::Chain(Box::new(advance)), plaintext))
    }

    /// The sending half of a KEM ratchet step: a fresh key pair, and an
    /// encapsulation to the peer's new public key.
    fn turn(
        &self,
        header: &Header<'_>,
        rk: Key,
        nhkr: Key,
        steps: u64,
        rng: &mut dyn CryptoRng,
    ) -> Result<Turn> {
        let (sk_self, ct, ss) = ratchet_keys(&*self.config.kem, &rk, &*header.pk, rng)?;
        let [rk, cks, nhks] = kdf_rk(&rk, &ss)?;
        let (hk, next) = match &self.next {
            Some(next) => {
                let keys = NextHeaderKeys {
                    send: nhks,
                    recv: nhkr,
                };
                (Some(next.send.clone()), Some(keys))
            }
            None => (None, None),
        };
        Ok(Turn {
            rk,
            pk_peer: header.pk_bytes.to_vec(),
            pn: self.ns,
            steps,
            pk_self: sk_self.public_key().to_bytes(),
            sk_self,
            send: Sending { ck: cks, ct, hk },
            next,
        })
    }

    /// Derives and keeps the keys of messages `nr` up to `until` of the
    /// receiving chain, if there is one.
    fn skip(
        &self,
        recv: &mut Option<Receiving>,
        nr: &mut u32,
        until: u32,
        step: u64,
        out: &mut Skipped,
    ) -> Result<()> {
        if u64::from(until) > u64::from(*nr) + u64::from(self.config.max_skip) {
            return Err(Error::TooManySkipped);
        }
        if let Some(chain) = recv {
            while *nr < until {
                let (ck, mk) = kdf_ck(&chain.ck)?;
                out.push(Box::new(SkippedKey {
                    chain_id: chain.id.clone(),
                    n: *nr,
                    step,
                    mk,
                }));
                chain.ck = ck;
                *nr += 1;
            }
        }
        Ok(())
    }

    fn commit(&mut self, update: Update) {
        match update {
            Update::Skipped(i) => {
                self.skipped.remove(i);
            }
            Update::Chain(advance) => {
                for key in advance.old {
                    self.store(key);
                }
                if let Some(turn) = advance.turn {
                    self.rk = turn.rk;
                    self.pk_peer = Some(turn.pk_peer);
                    self.pn = turn.pn;
                    self.ns = 0;
                    self.steps = turn.steps;
                    self.sk_self = turn.sk_self;
                    self.pk_self = turn.pk_self;
                    self.send = Some(turn.send);
                    self.next = turn.next;
                    let (steps, age) = (self.steps, self.config.max_skipped_age);
                    self.skipped.retain(|k| steps.saturating_sub(k.step) <= age);
                }
                for key in advance.new {
                    self.store(key);
                }
                self.recv = Some(advance.recv);
                self.nr = advance.nr;
            }
        }
    }

    fn store(&mut self, key: Box<SkippedKey>) {
        self.skipped.push_back(key);
        while self.skipped.len() > self.config.max_skipped_total {
            self.skipped.pop_front();
        }
    }

    fn find_skipped(&self, chain_id: &[u8; KEY_LEN], n: u32) -> Option<usize> {
        self.skipped
            .iter()
            .position(|k| k.n == n && bool::from(k.chain_id[..].ct_eq(&chain_id[..])))
    }

    /// Splits a message into the header as sent and the body.
    fn split<'a>(&self, message: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
        message
            .split_at_checked(self.config.sent_header_len())
            .filter(|(_, body)| body.len() >= TAG_LEN)
            .ok_or(SHORT_MESSAGE)
    }

    fn open_body(&self, mk: &[u8; KEY_LEN], body: &[u8], sent_header: &[u8]) -> Result<Vec<u8>> {
        let (key, nonce) = kdf_mk(mk)?;
        open(&key, &nonce, body, &self.body_aad(sent_header)?)
    }

    /// `lp(AD) || header as sent`.
    fn body_aad(&self, sent_header: &[u8]) -> Result<Vec<u8>> {
        let mut aad = Vec::with_capacity(4 + self.ad.len() + sent_header.len());
        put_lp(&mut aad, &self.ad)?;
        aad.extend_from_slice(sent_header);
        Ok(aad)
    }

    /// `"hpqc-kdr-v1/header" || lp(AD)`.
    fn header_aad(&self) -> Result<Vec<u8>> {
        let mut aad = LABEL_HEADER.to_vec();
        put_lp(&mut aad, &self.ad)?;
        Ok(aad)
    }

    /// Encodes the whole state, secrets included, for storage. Store it
    /// encrypted and overwrite the previous copy: restoring an older state
    /// reuses message keys.
    pub fn to_bytes(&self) -> Result<SecretBytes> {
        let name = self.config.kem.name().as_bytes();
        let sk = self.sk_self.to_bytes();
        let ct = self.send.as_ref().map(|s| &s.ct[..]);
        let pk_peer = self.pk_peer.as_deref();
        // The fixed-size fields take 282 bytes.
        let capacity = 512
            + name.len()
            + self.ad.len()
            + sk.len()
            + self.pk_self.len()
            + ct.map_or(0, <[u8]>::len)
            + pk_peer.map_or(0, <[u8]>::len)
            + self.skipped.len() * (2 * KEY_LEN + 12);
        // Sized up front so that no copy of a secret is left behind.
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.push(STATE_VERSION);
        put_lp(&mut out, name)?;
        out.push(u8::from(self.config.header_encryption));
        put_lp(&mut out, &self.ad)?;
        out.extend_from_slice(&*self.rk);
        put_lp(&mut out, &sk)?;
        put_lp(&mut out, &self.pk_self)?;
        put_opt_lp(&mut out, ct)?;
        put_opt_lp(&mut out, pk_peer)?;
        put_opt_key(&mut out, self.send.as_ref().map(|s| &s.ck));
        put_opt_key(&mut out, self.recv.as_ref().map(|r| &r.ck));
        out.extend_from_slice(&self.ns.to_be_bytes());
        out.extend_from_slice(&self.nr.to_be_bytes());
        out.extend_from_slice(&self.pn.to_be_bytes());
        out.extend_from_slice(&self.steps.to_be_bytes());
        let hks = self.send.as_ref().and_then(|s| s.hk.as_ref());
        let hkr = self.next.as_ref().and(self.recv.as_ref()).map(|r| &r.id);
        put_opt_key(&mut out, hks);
        put_opt_key(&mut out, hkr);
        put_opt_key(&mut out, self.next.as_ref().map(|n| &n.send));
        put_opt_key(&mut out, self.next.as_ref().map(|n| &n.recv));
        let count = u32::try_from(self.skipped.len())
            .map_err(|_| Error::InvalidInput("too many skipped keys"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for key in &self.skipped {
            out.extend_from_slice(&*key.chain_id);
            out.extend_from_slice(&key.n.to_be_bytes());
            out.extend_from_slice(&key.step.to_be_bytes());
            out.extend_from_slice(&*key.mk);
        }
        Ok(out)
    }

    /// Decodes a state [`to_bytes`](Self::to_bytes) encoded, for
    /// `config`'s KEM and header mode. The limits are `config`'s.
    pub fn from_bytes(config: Config, bytes: &[u8]) -> Result<Self> {
        let kem = &*config.kem;
        let he = config.header_encryption;
        let mut r = Reader(bytes);
        if r.u8()? != STATE_VERSION {
            return Err(Error::Unsupported("ratchet state version"));
        }
        if r.lp()? != kem.name().as_bytes() {
            return Err(Error::InvalidInput("ratchet state is for another KEM"));
        }
        if r.flag()? != he {
            return Err(Error::InvalidInput(
                "ratchet state is for the other header mode",
            ));
        }
        let ad = r.lp()?.to_vec();
        config.check(&ad)?;
        let rk = r.key()?;
        let sk_self = kem.private_key_from_bytes(r.lp()?)?;
        let pk_self = r.lp()?.to_vec();
        if pk_self != sk_self.public_key().to_bytes() {
            return Err(Error::InvalidKey);
        }
        let ct = r.opt_lp()?;
        let pk_peer = r.opt_lp()?;
        if let Some(pk) = pk_peer {
            kem.public_key_from_bytes(pk)?;
        }
        let cks = r.opt_key()?;
        let ckr = r.opt_key()?;
        let ns = r.u32()?;
        let nr = r.u32()?;
        let pn = r.u32()?;
        let steps = r.u64()?;
        let hks = r.opt_key()?;
        let hkr = r.opt_key()?;
        let nhks = r.opt_key()?;
        let nhkr = r.opt_key()?;
        let count = r.u32()?;
        if usize::try_from(count).map_err(|_| MALFORMED_STATE)? > config.max_skipped_total {
            return Err(MALFORMED_STATE);
        }
        let mut skipped = VecDeque::new();
        for _ in 0..count {
            let key = Box::new(SkippedKey {
                chain_id: r.key()?,
                n: r.u32()?,
                step: r.u64()?,
                mk: r.key()?,
            });
            // A key is from this step or an earlier one, and no older
            // than the age limit: a state over this config's limits is
            // refused, not pruned.
            if key.step > steps || steps - key.step > config.max_skipped_age {
                return Err(MALFORMED_STATE);
            }
            skipped.push_back(key);
        }
        if !r.0.is_empty() {
            return Err(MALFORMED_STATE);
        }

        if hks.is_some() != (he && cks.is_some()) || hkr.is_some() != (he && ckr.is_some()) {
            return Err(MALFORMED_STATE);
        }
        // Both chains come from a KEM step with the peer's key, so neither
        // exists without it.
        if (cks.is_some() || ckr.is_some()) && pk_peer.is_none() {
            return Err(MALFORMED_STATE);
        }
        let send = match (cks, ct) {
            (Some(ck), Some(ct)) if ct.len() == kem.ciphertext_size() => Some(Sending {
                ck,
                ct: ct.to_vec(),
                hk: hks,
            }),
            (None, None) => None,
            _ => return Err(MALFORMED_STATE),
        };
        let recv = match (ckr, hkr, pk_peer) {
            (None, _, _) => None,
            (Some(ck), Some(id), _) => Some(Receiving { ck, id }),
            (Some(ck), None, Some(pk)) => Some(Receiving {
                ck,
                id: Zeroizing::new(blake2b_256(&[], pk)?),
            }),
            (Some(_), None, None) => return Err(MALFORMED_STATE),
        };
        let next = match (nhks, nhkr) {
            (Some(send), Some(recv)) if he => Some(NextHeaderKeys { send, recv }),
            (None, None) if !he => None,
            _ => return Err(MALFORMED_STATE),
        };
        Ok(Self {
            config,
            ad,
            rk,
            sk_self,
            pk_self,
            pk_peer: pk_peer.map(<[u8]>::to_vec),
            send,
            recv,
            next,
            ns,
            nr,
            pn,
            steps,
            skipped,
        })
    }
}

impl fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ratchet")
            .field("kem", &self.config.kem.name())
            .field("header_encryption", &self.config.header_encryption)
            .field("sent", &self.ns)
            .field("received", &self.nr)
            .field("previous_chain", &self.pn)
            .field("steps", &self.steps)
            .field("skipped_keys", &self.skipped.len())
            .finish_non_exhaustive()
    }
}

/// `KDF_INIT`: the first root key, then the header keys `HKA` and `NHKB`.
fn kdf_init(kem: &dyn Scheme, sk: &[u8; 32], ad: &[u8], he: bool) -> Result<[Key; 3]> {
    let suite = [kem.name().as_bytes(), SUITE_SUFFIX].concat();
    let mut info = LABEL_INIT.to_vec();
    put_lp(&mut info, &suite)?;
    info.push(u8::from(he));
    put_lp(&mut info, ad)?;
    let mut okm = Zeroizing::new([0u8; 3 * KEY_LEN]);
    hkdf_blake2b(sk, &[], &info, &mut *okm)?;
    Ok(split_keys(&okm))
}

/// `KDF_RK`: the next root key, a chain key and the next header key.
fn kdf_rk(rk: &[u8; KEY_LEN], ss: &[u8]) -> Result<[Key; 3]> {
    let mut okm = Zeroizing::new([0u8; 3 * KEY_LEN]);
    hkdf_blake2b(ss, rk, LABEL_ROOT, &mut *okm)?;
    Ok(split_keys(&okm))
}

/// `KDF_CK`: the next chain key and the message key.
fn kdf_ck(ck: &[u8; KEY_LEN]) -> Result<(Key, Key)> {
    let mk = Zeroizing::new(blake2b_256(ck, &[0x01])?);
    let next = Zeroizing::new(blake2b_256(ck, &[0x02])?);
    Ok((next, mk))
}

/// `KDF_MK`: the AEAD key and nonce of a message key.
fn kdf_mk(mk: &[u8; KEY_LEN]) -> Result<(Key, Zeroizing<[u8; NONCE_LEN]>)> {
    let mut okm = Zeroizing::new([0u8; KEY_LEN + NONCE_LEN]);
    hkdf_blake2b(mk, &[], LABEL_MESSAGE, &mut *okm)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    key.copy_from_slice(&okm[..KEY_LEN]);
    nonce.copy_from_slice(&okm[KEY_LEN..]);
    Ok((key, nonce))
}

fn split_keys(okm: &[u8; 3 * KEY_LEN]) -> [Key; 3] {
    let mut keys = [(); 3].map(|()| Zeroizing::new([0u8; KEY_LEN]));
    for (key, chunk) in keys.iter_mut().zip(okm.as_chunks::<KEY_LEN>().0) {
        **key = *chunk;
    }
    keys
}

/// A fresh key pair and an encapsulation to `peer`, from 32 bytes of
/// `rng` hedged with the root key `rk`.
fn ratchet_keys(
    kem: &dyn Scheme,
    rk: &[u8; KEY_LEN],
    peer: &dyn PublicKey,
    rng: &mut dyn CryptoRng,
) -> Result<(Box<dyn PrivateKey>, Vec<u8>, SecretBytes)> {
    let mut r = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *r);
    ratchet_keys_from(kem, rk, peer, &r)
}

fn ratchet_keys_from(
    kem: &dyn Scheme,
    rk: &[u8; KEY_LEN],
    peer: &dyn PublicKey,
    r: &[u8; 32],
) -> Result<(Box<dyn PrivateKey>, Vec<u8>, SecretBytes)> {
    let seed_len = kem.seed_size();
    let mut okm = Zeroizing::new(vec![0u8; seed_len + 32]);
    hkdf_blake2b(r, rk, LABEL_HEDGE, &mut okm)?;
    let (seed, coins) = okm.split_at(seed_len);
    let sk = kem.derive_key(seed)?;
    let mut xof = Blake2Xb::new(None, &[])?;
    xof.update(coins);
    // An unbounded stream, of which an encapsulation reads a few dozen
    // bytes, so it cannot run out.
    let mut coins = UnwrapErr(xof.finalize_xof());
    let (ct, ss) = kem.encapsulate(peer, &mut coins)?;
    Ok((sk, ct, ss))
}

fn encode_header(pn: u32, n: u32, pk: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(PREFIX_LEN + pk.len() + ct.len());
    header.push(VERSION);
    header.extend_from_slice(&pn.to_be_bytes());
    header.extend_from_slice(&n.to_be_bytes());
    header.extend_from_slice(pk);
    header.extend_from_slice(ct);
    header
}

/// Parses a plain header, which must be exactly the header length.
fn parse_header<'a>(kem: &dyn Scheme, bytes: &'a [u8]) -> Result<Header<'a>> {
    let mut r = Reader(bytes);
    if r.u8().map_err(|_| SHORT_MESSAGE)? != VERSION {
        return Err(Error::Unsupported("ratchet message version"));
    }
    let pn = r.u32().map_err(|_| SHORT_MESSAGE)?;
    let n = r.u32().map_err(|_| SHORT_MESSAGE)?;
    let pk_bytes = r.take(kem.public_key_size()).map_err(|_| SHORT_MESSAGE)?;
    let ct = r.0;
    if ct.len() != kem.ciphertext_size() {
        return Err(SHORT_MESSAGE);
    }
    Ok(Header {
        pn,
        n,
        pk_bytes,
        pk: kem.public_key_from_bytes(pk_bytes)?,
        ct,
    })
}

fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes256GcmSiv::new(key.into())
        .encrypt(&Nonce::from(*nonce), Payload { msg, aad })
        .map_err(|_| Error::InvalidInput("plaintext too long"))
}

fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    Aes256GcmSiv::new(key.into())
        .decrypt(&Nonce::from(*nonce), Payload { msg: sealed, aad })
        .map_err(|_| Error::DecryptionFailed)
}

/// Appends `u32be(len(x)) || x`.
fn put_lp(out: &mut Vec<u8>, x: &[u8]) -> Result<()> {
    out.extend_from_slice(&len_u32(x)?.to_be_bytes());
    out.extend_from_slice(x);
    Ok(())
}

fn put_opt_lp(out: &mut Vec<u8>, x: Option<&[u8]>) -> Result<()> {
    match x {
        Some(x) => {
            out.push(1);
            put_lp(out, x)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn put_opt_key(out: &mut Vec<u8>, key: Option<&Key>) {
    match key {
        Some(key) => {
            out.push(1);
            out.extend_from_slice(&**key);
        }
        None => out.push(0),
    }
}

/// Reads a state encoding front to back.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(MALFORMED_STATE)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(to_array(self.take(4)?)?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(to_array(self.take(8)?)?))
    }

    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(MALFORMED_STATE),
        }
    }

    fn lp(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| MALFORMED_STATE)?;
        self.take(len)
    }

    fn opt_lp(&mut self) -> Result<Option<&'a [u8]>> {
        Ok(if self.flag()? { Some(self.lp()?) } else { None })
    }

    fn key(&mut self) -> Result<Key> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(self.take(KEY_LEN)?);
        Ok(key)
    }

    fn opt_key(&mut self) -> Result<Option<Key>> {
        Ok(if self.flag()? {
            Some(self.key()?)
        } else {
            None
        })
    }
}
