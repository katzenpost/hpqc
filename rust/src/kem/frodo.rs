//! FrodoKEM-640-SHAKE, wrapping the RustCrypto `frodo-kem` crate.
//!
//! Go's circl implements round-3 FrodoKEM, which is what the ISO draft
//! calls eFrodoKEM: no salt, a 16-byte shared secret. Keys use the
//! specification's encodings, and derive from the 48 bytes `s || seedSE || z`
//! as circl's `DeriveKeyPair` does.

use core::convert::Infallible;
use core::fmt;

use frodo_kem::{Algorithm, DecryptionKey, EncryptionKey};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast};
use crate::{Error, Result, SecretBytes};

const ALGORITHM: Algorithm = Algorithm::EphemeralFrodoKem640Shake;
const SEED_SIZE: usize = 48;

#[derive(Clone, Copy, Debug, Default)]
pub struct Frodo640Shake;

#[derive(Clone)]
pub struct PublicKey(pub EncryptionKey);

#[derive(Clone)]
pub struct PrivateKey(pub DecryptionKey);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("frodo::PublicKey").finish_non_exhaustive()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("frodo::PrivateKey").finish_non_exhaustive()
    }
}

impl super::PublicKey for PublicKey {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.value().to_vec()
    }
}

impl super::PrivateKey for PrivateKey {
    fn to_bytes(&self) -> SecretBytes {
        Zeroizing::new(self.0.value().to_vec())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(PublicKey(
            ALGORITHM.encryption_key_from_decryption_key(&self.0),
        ))
    }
}

/// Hands `frodo-kem`'s key generation the seed as its randomness, which it
/// reads in one piece.
struct Seed<'a>(&'a [u8]);

impl TryRng for Seed<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        unreachable!("frodo-kem reads whole buffers")
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        unreachable!("frodo-kem reads whole buffers")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        let (head, rest) = self.0.split_at(dst.len());
        dst.copy_from_slice(head);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for Seed<'_> {}

impl super::Scheme for Frodo640Shake {
    fn name(&self) -> &str {
        "FrodoKEM-640-SHAKE"
    }

    fn public_key_size(&self) -> usize {
        ALGORITHM.params().encryption_key_length
    }

    fn private_key_size(&self) -> usize {
        ALGORITHM.params().decryption_key_length
    }

    fn ciphertext_size(&self) -> usize {
        ALGORITHM.params().ciphertext_length
    }

    fn shared_secret_size(&self) -> usize {
        ALGORITHM.params().shared_secret_length
    }

    fn seed_size(&self) -> usize {
        SEED_SIZE
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(seed, SEED_SIZE)?;
        let mut rng = Seed(seed);
        let (_, dk) = ALGORITHM.generate_keypair(&mut rng);
        assert!(rng.0.is_empty(), "frodo-kem reads the whole seed");
        Ok(Box::new(PrivateKey(dk)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey = downcast(public_key)?;
        let (ct, ss) = ALGORITHM
            .encapsulate_with_rng(&pk.0, rng)
            .map_err(|_| Error::InvalidKey)?;
        Ok((ct.value().to_vec(), Zeroizing::new(ss.value().to_vec())))
    }

    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey = downcast(private_key)?;
        check_len(ciphertext, self.ciphertext_size())?;
        let ct = ALGORITHM
            .ciphertext_from_bytes(ciphertext)
            .map_err(|_| Error::InvalidInput("FrodoKEM ciphertext"))?;
        let (ss, mut mu) = ALGORITHM
            .decapsulate(&sk.0, &ct)
            .map_err(|_| Error::InvalidInput("FrodoKEM ciphertext"))?;
        zeroize::Zeroize::zeroize(&mut mu);
        Ok(Zeroizing::new(ss.value().to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, self.public_key_size())?;
        let ek = ALGORITHM
            .encryption_key_from_bytes(bytes)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PublicKey(ek)))
    }

    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(bytes, self.private_key_size())?;
        let dk = ALGORITHM
            .decryption_key_from_bytes(bytes)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PrivateKey(dk)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn scheme() {
        super::super::check_scheme(&Frodo640Shake);
    }

    #[test]
    fn sizes_match_go() {
        let kem = Frodo640Shake;
        assert_eq!(
            (
                kem.public_key_size(),
                kem.private_key_size(),
                kem.ciphertext_size(),
                kem.shared_secret_size()
            ),
            (9616, 19888, 9720, 16)
        );
    }
}
