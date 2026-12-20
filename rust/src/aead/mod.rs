//! Authenticated encryption with associated data.
//!
//! [`Scheme`] is the AEAD interface: sizes, a [`NoncePolicy`] that says how
//! nonces may be chosen, and stateless `seal` and `open`. [`schemes`] maps
//! names to the registered AEADs, so a format can record the name and swap
//! the cipher later. The ciphers themselves come from the RustCrypto crates.

mod rustcrypto;
pub mod schemes;

pub use rustcrypto::{Aes256GcmSiv, ChaCha20Poly1305, XChaCha20Poly1305};

use rand_core::CryptoRng;

use crate::prelude::*;
use crate::{Error, Result};

/// How the nonces given to one key must be chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoncePolicy {
    /// The nonce is long enough to draw at random for every message, with
    /// no practical chance of a repeat under one key.
    Random,
    /// Nonces should not repeat, but a repeat only reveals whether two
    /// messages with the same associated data were equal. Random nonces are
    /// safe.
    MisuseResistant,
    /// A nonce must never repeat under one key: a repeat reveals the XOR of
    /// the two plaintexts and lets an attacker forge messages. Use a
    /// counter, or a fresh key per message; random nonces are too short to
    /// be safe.
    Unique,
}

impl NoncePolicy {
    /// Whether a nonce drawn at random for each message is safe.
    pub fn random_nonces_safe(self) -> bool {
        matches!(self, Self::Random | Self::MisuseResistant)
    }
}

pub trait Scheme: Send + Sync {
    fn name(&self) -> &str;

    fn key_size(&self) -> usize;

    fn nonce_size(&self) -> usize;

    /// The bytes `seal` adds to the plaintext.
    fn tag_size(&self) -> usize;

    fn nonce_policy(&self) -> NoncePolicy;

    /// Encrypts and authenticates `plaintext`, and authenticates
    /// `associated_data`, returning the ciphertext with the tag appended.
    fn seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>>;

    /// Reverses [`seal`](Scheme::seal), failing with
    /// [`DecryptionFailed`](Error::DecryptionFailed) when the ciphertext,
    /// nonce, associated data or key do not authenticate.
    fn open(
        &self,
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>>;
}

/// Draws a random nonce for `scheme`, refusing a scheme whose
/// [`NoncePolicy`] makes random nonces unsafe.
pub fn random_nonce(scheme: &dyn Scheme, rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
    if !scheme.nonce_policy().random_nonces_safe() {
        return Err(Error::Unsupported("random nonces with this AEAD"));
    }
    let mut nonce = vec![0u8; scheme.nonce_size()];
    rng.fill_bytes(&mut nonce);
    Ok(nonce)
}

#[cfg(test)]
pub(crate) fn check_scheme(scheme: &dyn Scheme) {
    use rand_core::Rng;

    let rng = &mut crate::util::rng();
    let mut key = vec![0u8; scheme.key_size()];
    rng.fill_bytes(&mut key);
    let mut nonce = vec![0u8; scheme.nonce_size()];
    rng.fill_bytes(&mut nonce);
    let ad = b"associated data";
    let plaintext = b"attack at dawn";

    let sealed = scheme.seal(&key, &nonce, plaintext, ad).unwrap();
    assert_eq!(sealed.len(), plaintext.len() + scheme.tag_size());
    assert_eq!(scheme.open(&key, &nonce, &sealed, ad).unwrap(), plaintext);
    let empty = scheme.seal(&key, &nonce, b"", b"").unwrap();
    assert_eq!(empty.len(), scheme.tag_size());
    assert!(scheme.open(&key, &nonce, &empty, b"").unwrap().is_empty());

    let failed = Err(Error::DecryptionFailed);
    let mut other_key = key.clone();
    other_key[0] ^= 1;
    assert_eq!(scheme.open(&other_key, &nonce, &sealed, ad), failed);
    let mut other_nonce = nonce.clone();
    other_nonce[0] ^= 1;
    assert_eq!(scheme.open(&key, &other_nonce, &sealed, ad), failed);
    assert_eq!(scheme.open(&key, &nonce, &sealed, b"other data"), failed);
    for i in [0, plaintext.len(), sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[i] ^= 0x80;
        assert_eq!(scheme.open(&key, &nonce, &tampered, ad), failed);
    }
    assert_eq!(
        scheme.open(&key, &nonce, &sealed[..sealed.len() - 1], ad),
        failed
    );
    assert_eq!(
        scheme.open(&key, &nonce, &sealed[..scheme.tag_size() - 1], ad),
        failed
    );

    let short_key = scheme.seal(&key[1..], &nonce, plaintext, ad);
    assert!(matches!(short_key, Err(Error::InvalidLength { .. })));
    let long_nonce = [nonce.as_slice(), &[0]].concat();
    assert!(matches!(
        scheme.seal(&key, &long_nonce, plaintext, ad),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        scheme.open(&key, &long_nonce, &sealed, ad),
        Err(Error::InvalidLength { .. })
    ));

    match random_nonce(scheme, rng) {
        Ok(n) => {
            assert!(scheme.nonce_policy().random_nonces_safe());
            assert_eq!(n.len(), scheme.nonce_size());
        }
        Err(_) => assert_eq!(scheme.nonce_policy(), NoncePolicy::Unique),
    }
}
