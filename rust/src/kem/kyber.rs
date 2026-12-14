//! Round-3 Kyber768, the pre-FIPS 203 version, wrapping Cryspen's formally
//! verified `libcrux-ml-kem` crate. It is only registered as a component of
//! `Kyber768-X25519`.
//!
//! Keys use the round-3 encodings, as Go's circl does, and derive from the
//! 64 bytes `d || z`.

use core::fmt;

use libcrux_ml_kem::kyber768;
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast, to_array};
use crate::{Result, SecretBytes};

const PUBLIC_KEY_SIZE: usize = 1184;
const PRIVATE_KEY_SIZE: usize = 2400;
const CIPHERTEXT_SIZE: usize = 1088;
const SEED_SIZE: usize = 64;
/// Where the public key sits in the private key, after the IND-CPA key.
const PUBLIC_KEY_OFFSET: usize = 1152;

#[derive(Clone, Copy, Debug, Default)]
pub struct Kyber768;

#[derive(Clone)]
pub struct PublicKey(MlKem768PublicKey);

/// Zeroed on drop.
pub struct PrivateKey(Zeroizing<[u8; PRIVATE_KEY_SIZE]>);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("kyber768::PublicKey").finish_non_exhaustive()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("kyber768::PrivateKey")
            .finish_non_exhaustive()
    }
}

impl super::PublicKey for PublicKey {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.as_slice().to_vec()
    }
}

impl super::PrivateKey for PrivateKey {
    fn to_bytes(&self) -> SecretBytes {
        Zeroizing::new(self.0.to_vec())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        let pk = &self.0[PUBLIC_KEY_OFFSET..][..PUBLIC_KEY_SIZE];
        Box::new(PublicKey(MlKem768PublicKey::from(
            &to_array(pk).expect("public key length"),
        )))
    }
}

impl super::Scheme for Kyber768 {
    fn name(&self) -> &str {
        "Kyber768"
    }

    fn public_key_size(&self) -> usize {
        PUBLIC_KEY_SIZE
    }

    fn private_key_size(&self) -> usize {
        PRIVATE_KEY_SIZE
    }

    fn ciphertext_size(&self) -> usize {
        CIPHERTEXT_SIZE
    }

    fn shared_secret_size(&self) -> usize {
        32
    }

    fn seed_size(&self) -> usize {
        SEED_SIZE
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        let pair = kyber768::generate_key_pair(to_array(seed)?);
        let sk = Zeroizing::new(*pair.private_key().as_slice());
        Ok(Box::new(PrivateKey(sk)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey = downcast(public_key)?;
        let mut m = Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut *m);
        let (ct, ss) = kyber768::encapsulate(&pk.0, *m);
        Ok((ct.as_slice().to_vec(), Zeroizing::new(ss.to_vec())))
    }

    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey = downcast(private_key)?;
        let ct = MlKem768Ciphertext::from(&to_array(ciphertext)?);
        let key = MlKem768PrivateKey::from(&*sk.0);
        Ok(Zeroizing::new(kyber768::decapsulate(&key, &ct).to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        Ok(Box::new(PublicKey(MlKem768PublicKey::from(&to_array(
            bytes,
        )?))))
    }

    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(bytes, PRIVATE_KEY_SIZE)?;
        Ok(Box::new(PrivateKey(Zeroizing::new(to_array(bytes)?))))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn scheme() {
        super::super::check_scheme(&super::Kyber768);
    }
}
