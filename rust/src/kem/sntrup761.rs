//! sntrup761, wrapping the `sntrup761` crate.
//!
//! Keys and ciphertexts use the NIST round-3 encodings. As in Go, keys
//! derive from a 32-byte seed by running key generation on the stream
//! BLAKE2b-XOF("katzenpost-hpqc-sntrup761-keygen" || seed), and a private
//! key whose stored public key hash disagrees with its public key is
//! rejected.

use core::fmt;

use rand_core::{CryptoRng, UnwrapErr};
use sha2::{Digest, Sha512};
use sntrup761::{
    CIPHERTEXT_SIZE, Ciphertext, DecapsulationKey, EncapsulationKey, PUBLIC_KEY_SIZE,
    SECRET_KEY_SIZE, SHARED_SECRET_SIZE,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hash::Blake2Xb;
use crate::prelude::*;
use crate::util::{check_len, downcast};
use crate::{Error, Result, SecretBytes};

const SEED_SIZE: usize = 32;
const KEYGEN_DOMAIN: &[u8] = b"katzenpost-hpqc-sntrup761-keygen";
/// The private key is `f || 1/g || public key || rho || hash`, each small
/// polynomial taking 191 bytes; the hash is `SHA-512(4 || public key)`
/// truncated to 32 bytes.
const PUBLIC_KEY_OFFSET: usize = 2 * 191;
const HASH_OFFSET: usize = SECRET_KEY_SIZE - 32;

#[derive(Clone, Copy, Debug, Default)]
pub struct Sntrup761;

#[derive(Clone, PartialEq)]
pub struct PublicKey(pub EncapsulationKey);

#[derive(Clone)]
pub struct PrivateKey(DecapsulationKey);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("sntrup761::PublicKey")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("sntrup761::PrivateKey")
            .finish_non_exhaustive()
    }
}

impl super::PublicKey for PublicKey {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.as_ref().to_vec()
    }
}

impl super::PrivateKey for PrivateKey {
    fn to_bytes(&self) -> SecretBytes {
        Zeroizing::new(self.0.as_ref().to_vec())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(PublicKey(EncapsulationKey::from(&self.0)))
    }
}

impl super::Scheme for Sntrup761 {
    fn name(&self) -> &str {
        "sntrup761"
    }

    fn public_key_size(&self) -> usize {
        PUBLIC_KEY_SIZE
    }

    fn private_key_size(&self) -> usize {
        SECRET_KEY_SIZE
    }

    fn ciphertext_size(&self) -> usize {
        CIPHERTEXT_SIZE
    }

    fn shared_secret_size(&self) -> usize {
        SHARED_SECRET_SIZE
    }

    fn seed_size(&self) -> usize {
        SEED_SIZE
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(seed, SEED_SIZE)?;
        let mut xof = Blake2Xb::new(None, &[])?;
        xof.update(KEYGEN_DOMAIN).update(seed);
        let (_, dk) = sntrup761::generate_key(UnwrapErr(xof.finalize_xof()));
        Ok(Box::new(PrivateKey(dk)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey = downcast(public_key)?;
        let (ct, ss) = pk.0.encapsulate(rng);
        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }

    /// An invalid ciphertext yields the implicit-rejection key, not an
    /// error.
    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey = downcast(private_key)?;
        check_len(ciphertext, CIPHERTEXT_SIZE)?;
        let ct = Ciphertext::try_from(ciphertext).map_err(|_| Error::InvalidLength {
            expected: CIPHERTEXT_SIZE,
            actual: ciphertext.len(),
        })?;
        Ok(Zeroizing::new(sk.0.decapsulate(&ct).as_ref().to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, PUBLIC_KEY_SIZE)?;
        let ek = EncapsulationKey::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PublicKey(ek)))
    }

    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(bytes, SECRET_KEY_SIZE)?;
        let mut h = Sha512::new();
        h.update([4]);
        h.update(&bytes[PUBLIC_KEY_OFFSET..][..PUBLIC_KEY_SIZE]);
        if !bool::from(h.finalize()[..32].ct_eq(&bytes[HASH_OFFSET..])) {
            return Err(Error::InvalidKey);
        }
        let dk = DecapsulationKey::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PrivateKey(dk)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn scheme() {
        super::super::check_scheme(&Sntrup761);
    }

    #[test]
    fn rejects_private_key_with_wrong_hash() {
        let mut sk = Sntrup761.derive_key(&[1; 32]).unwrap().to_bytes();
        sk[PUBLIC_KEY_OFFSET] ^= 1;
        assert_eq!(
            Sntrup761.private_key_from_bytes(&sk).unwrap_err(),
            Error::InvalidKey
        );
    }
}
