//! The registered AEADs, from the RustCrypto crates.

use chacha20poly1305::aead::array::typenum::Unsigned;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, KeySizeUser, Nonce, Payload};

use super::{NoncePolicy, Scheme};
use crate::prelude::*;
use crate::util::check_len;
use crate::{Error, Result};

fn cipher<A: Aead + KeyInit>(key: &[u8], nonce: &[u8]) -> Result<(A, Nonce<A>)> {
    check_len(key, <A as KeySizeUser>::KeySize::USIZE)?;
    check_len(nonce, <A as AeadCore>::NonceSize::USIZE)?;
    let cipher = A::new_from_slice(key).expect("length checked");
    let nonce = Nonce::<A>::try_from(nonce).expect("length checked");
    Ok((cipher, nonce))
}

fn seal<A: Aead + KeyInit>(key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher::<A>(key, nonce)?;
    cipher
        .encrypt(&nonce, Payload { msg, aad })
        .map_err(|_| Error::InvalidInput("plaintext too long for this AEAD"))
}

fn open<A: Aead + KeyInit>(key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher::<A>(key, nonce)?;
    cipher
        .decrypt(&nonce, Payload { msg, aad })
        .map_err(|_| Error::DecryptionFailed)
}

macro_rules! rustcrypto_aead {
    ($(#[$doc:meta])* $scheme:ident, $cipher:ty, $name:literal, $policy:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default)]
        pub struct $scheme;

        impl Scheme for $scheme {
            fn name(&self) -> &str {
                $name
            }

            fn key_size(&self) -> usize {
                <<$cipher as KeySizeUser>::KeySize as Unsigned>::USIZE
            }

            fn nonce_size(&self) -> usize {
                <<$cipher as AeadCore>::NonceSize as Unsigned>::USIZE
            }

            fn tag_size(&self) -> usize {
                <<$cipher as AeadCore>::TagSize as Unsigned>::USIZE
            }

            fn nonce_policy(&self) -> NoncePolicy {
                $policy
            }

            fn seal(
                &self,
                key: &[u8],
                nonce: &[u8],
                plaintext: &[u8],
                associated_data: &[u8],
            ) -> Result<Vec<u8>> {
                seal::<$cipher>(key, nonce, plaintext, associated_data)
            }

            fn open(
                &self,
                key: &[u8],
                nonce: &[u8],
                ciphertext: &[u8],
                associated_data: &[u8],
            ) -> Result<Vec<u8>> {
                open::<$cipher>(key, nonce, ciphertext, associated_data)
            }
        }
    };
}

rustcrypto_aead!(
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): a 32-byte key and a
    /// 24-byte nonce, long enough to draw at random.
    XChaCha20Poly1305,
    chacha20poly1305::XChaCha20Poly1305,
    "XChaCha20-Poly1305",
    NoncePolicy::Random
);

rustcrypto_aead!(
    /// ChaCha20-Poly1305 (RFC 8439): a 32-byte key and a 12-byte nonce that
    /// must never repeat under one key.
    ChaCha20Poly1305,
    chacha20poly1305::ChaCha20Poly1305,
    "ChaCha20-Poly1305",
    NoncePolicy::Unique
);

rustcrypto_aead!(
    /// AES-256-GCM-SIV (RFC 8452): a 32-byte key and a 12-byte nonce, nonce
    /// misuse resistant.
    Aes256GcmSiv,
    aes_gcm_siv::Aes256GcmSiv,
    "AES-256-GCM-SIV",
    NoncePolicy::MisuseResistant
);
