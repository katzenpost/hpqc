//! X-Wing, wrapping the RustCrypto `x-wing` crate (draft 06, as Go's
//! `filippo.io/mlkem768/xwing`).
//!
//! As in Go, a private key encodes as the encapsulation key followed by the
//! 32-byte seed, and decapsulation rejects an all-zero X25519 output.

use core::fmt;

use rand_core::CryptoRng;
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DECAPSULATION_KEY_SIZE, DecapsulationKeyRejectNonContrib,
    Decapsulator, ENCAPSULATION_KEY_SIZE, Encapsulate, EncapsulationKey, KeyExport, TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast, split, to_array};
use crate::{Error, Result, SecretBytes};

#[derive(Clone, Copy, Debug, Default)]
pub struct XWing;

#[derive(Clone, PartialEq)]
pub struct PublicKey(pub EncapsulationKey);

pub struct PrivateKey(DecapsulationKeyRejectNonContrib);

impl PrivateKey {
    pub fn from_seed(seed: [u8; DECAPSULATION_KEY_SIZE]) -> Self {
        Self(DecapsulationKeyRejectNonContrib::from(seed))
    }

    fn encapsulation_key(&self) -> &EncapsulationKey {
        self.0.encapsulation_key()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("xwing::PublicKey").finish_non_exhaustive()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("xwing::PrivateKey").finish_non_exhaustive()
    }
}

impl super::PublicKey for PublicKey {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl super::PrivateKey for PrivateKey {
    fn to_bytes(&self) -> SecretBytes {
        let ek = self.encapsulation_key().to_bytes();
        Zeroizing::new([ek.as_slice(), self.0.to_bytes().as_slice()].concat())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(PublicKey(self.encapsulation_key().clone()))
    }
}

impl super::Scheme for XWing {
    fn name(&self) -> &str {
        "XWING"
    }

    fn public_key_size(&self) -> usize {
        ENCAPSULATION_KEY_SIZE
    }

    fn private_key_size(&self) -> usize {
        ENCAPSULATION_KEY_SIZE + DECAPSULATION_KEY_SIZE
    }

    fn ciphertext_size(&self) -> usize {
        CIPHERTEXT_SIZE
    }

    fn shared_secret_size(&self) -> usize {
        32
    }

    fn seed_size(&self) -> usize {
        DECAPSULATION_KEY_SIZE
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        Ok(Box::new(PrivateKey::from_seed(to_array(seed)?)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey = downcast(public_key)?;
        let (ct, ss) = pk.0.encapsulate_with_rng(rng);
        Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
    }

    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey = downcast(private_key)?;
        let ct = Ciphertext::try_from(ciphertext).map_err(|_| Error::InvalidLength {
            expected: CIPHERTEXT_SIZE,
            actual: ciphertext.len(),
        })?;
        let ss =
            sk.0.try_decapsulate(&ct)
                .map_err(|_| Error::LowOrderPoint)?;
        Ok(Zeroizing::new(ss.to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, ENCAPSULATION_KEY_SIZE)?;
        let ek = EncapsulationKey::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PublicKey(ek)))
    }

    /// Rejects an encapsulation key that is not the seed's.
    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        let parts = split(bytes, [ENCAPSULATION_KEY_SIZE, DECAPSULATION_KEY_SIZE])?;
        let sk = PrivateKey::from_seed(to_array(parts[1])?);
        if sk.encapsulation_key().to_bytes().as_slice() != parts[0] {
            return Err(Error::InvalidKey);
        }
        Ok(Box::new(sk))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn scheme() {
        super::super::check_scheme(&XWing);
    }

    #[test]
    fn rejects_mismatched_private_key() {
        let mut sk = XWing.derive_key(&[1; 32]).unwrap().to_bytes();
        sk[0] ^= 1;
        assert_eq!(
            XWing.private_key_from_bytes(&sk).unwrap_err(),
            Error::InvalidKey
        );
    }
}
