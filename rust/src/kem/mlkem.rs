//! ML-KEM, wrapping the RustCrypto `ml-kem` crate.
//!
//! A private key encodes as the encapsulation key followed by the 64-byte
//! seed `d || z`.
//!
//! Encapsulation restores round-3 Kyber's pre-hash, which FIPS 203 omits:
//! the randomness `m` is replaced by `SHA3-256(m)` before use, hedging
//! against a weak RNG. Keys, ciphertexts and decapsulation are FIPS 203.

use core::fmt;
use core::marker::PhantomData;

use ml_kem::array::typenum::{U32, U64, Unsigned};
use ml_kem::kem::{
    Ciphertext, Decapsulate, Decapsulator, Kem, KeyExport, KeyInit, KeySizeUser, SharedKey,
    TryKeyInit,
};
use ml_kem::{B32, Seed};
use rand_core::CryptoRng;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast, split, to_array};
use crate::{Error, Result, SecretBytes};

const SEED_SIZE: usize = 64;

/// An ML-KEM parameter set.
pub trait Params:
    Kem<
        SharedKeySize = U32,
        EncapsulationKey: PartialEq + Send + Sync + 'static,
        DecapsulationKey: Decapsulate
                              + KeyInit
                              + KeySizeUser<KeySize = U64>
                              + KeyExport
                              + Clone
                              + Send
                              + Sync
                              + 'static,
    >
{
    const NAME: &'static str;

    /// FIPS 203 `Encaps_internal`, without the pre-hash; for test vectors.
    #[doc(hidden)]
    fn encapsulate_deterministic(
        ek: &Self::EncapsulationKey,
        m: &B32,
    ) -> (Ciphertext<Self>, SharedKey<Self>);
}

macro_rules! params {
    ($kem:ty, $name:literal) => {
        impl Params for $kem {
            const NAME: &'static str = $name;

            fn encapsulate_deterministic(
                ek: &Self::EncapsulationKey,
                m: &B32,
            ) -> (Ciphertext<Self>, SharedKey<Self>) {
                ek.encapsulate_deterministic(m)
            }
        }
    };
}

params!(ml_kem::MlKem512, "MLKEM512");
params!(ml_kem::MlKem768, "MLKEM768");
params!(ml_kem::MlKem1024, "MLKEM1024");

pub struct MlKem<P> {
    params: PhantomData<fn() -> P>,
}

pub type MlKem512 = MlKem<ml_kem::MlKem512>;
pub type MlKem768 = MlKem<ml_kem::MlKem768>;
pub type MlKem1024 = MlKem<ml_kem::MlKem1024>;

impl<P> MlKem<P> {
    pub const fn new() -> Self {
        Self {
            params: PhantomData,
        }
    }
}

impl<P> Default for MlKem<P> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, PartialEq)]
pub struct PublicKey<P: Params>(pub P::EncapsulationKey);

#[derive(Clone)]
pub struct PrivateKey<P: Params>(P::DecapsulationKey);

impl<P: Params> PrivateKey<P> {
    pub fn from_seed(seed: &[u8; SEED_SIZE]) -> Self {
        Self(P::DecapsulationKey::new(&Seed::from(*seed)))
    }

    pub fn seed(&self) -> Zeroizing<[u8; SEED_SIZE]> {
        Zeroizing::new(self.0.to_bytes().into())
    }
}

impl<P: Params> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(P::NAME).field(&self.0).finish()
    }
}

impl<P: Params> fmt::Debug for PrivateKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(P::NAME).finish_non_exhaustive()
    }
}

impl<P: Params> super::PublicKey for PublicKey<P> {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl<P: Params> super::PrivateKey for PrivateKey<P> {
    fn to_bytes(&self) -> SecretBytes {
        let ek = self.0.encapsulation_key().to_bytes();
        Zeroizing::new([ek.as_slice(), self.seed().as_slice()].concat())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(PublicKey::<P>(self.0.encapsulation_key().clone()))
    }
}

impl<P: Params> MlKem<P> {
    /// Encapsulates with the caller's randomness `m`, which is hashed first.
    /// `m` must be uniformly random and never reused; this is for test
    /// vectors.
    pub fn encapsulate_deterministic(
        &self,
        public_key: &dyn super::PublicKey,
        m: &[u8; 32],
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey<P> = downcast(public_key)?;
        let coins = Zeroizing::new(B32::from(<[u8; 32]>::from(Sha3_256::digest(m))));
        let (ct, ss) = P::encapsulate_deterministic(&pk.0, &coins);
        Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
    }
}

impl<P: Params> super::Scheme for MlKem<P> {
    fn name(&self) -> &str {
        P::NAME
    }

    fn public_key_size(&self) -> usize {
        <P::EncapsulationKey as KeySizeUser>::KeySize::USIZE
    }

    fn private_key_size(&self) -> usize {
        self.public_key_size() + SEED_SIZE
    }

    fn ciphertext_size(&self) -> usize {
        P::CiphertextSize::USIZE
    }

    fn shared_secret_size(&self) -> usize {
        32
    }

    fn seed_size(&self) -> usize {
        SEED_SIZE
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        let seed = Zeroizing::new(to_array(seed)?);
        Ok(Box::new(PrivateKey::<P>::from_seed(&seed)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let mut m = Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut *m);
        self.encapsulate_deterministic(public_key, &m)
    }

    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey<P> = downcast(private_key)?;
        check_len(ciphertext, self.ciphertext_size())?;
        let ss =
            sk.0.decapsulate_slice(ciphertext)
                .map_err(|_| Error::InvalidLength {
                    expected: self.ciphertext_size(),
                    actual: ciphertext.len(),
                })?;
        Ok(Zeroizing::new(ss.to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, self.public_key_size())?;
        let ek = P::EncapsulationKey::new_from_slice(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PublicKey::<P>(ek)))
    }

    /// Rebuilds the key from its seed and checks that it matches the
    /// encoded encapsulation key.
    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        let parts = split(bytes, [self.public_key_size(), SEED_SIZE])?;
        let sk = PrivateKey::<P>::from_seed(&Zeroizing::new(to_array(parts[1])?));
        if sk.0.encapsulation_key().to_bytes().as_slice() != parts[0] {
            return Err(Error::InvalidKey);
        }
        Ok(Box::new(sk))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    fn all() -> Vec<Box<dyn Scheme>> {
        vec![
            Box::new(MlKem512::new()),
            Box::new(MlKem768::new()),
            Box::new(MlKem1024::new()),
        ]
    }

    #[test]
    fn schemes() {
        for scheme in all() {
            super::super::check_scheme(&*scheme);
        }
    }

    #[test]
    fn sizes() {
        let sizes: Vec<_> = all()
            .iter()
            .map(|s| (s.public_key_size(), s.ciphertext_size()))
            .collect();
        assert_eq!(sizes, [(800, 768), (1184, 1088), (1568, 1568)]);
    }

    #[test]
    fn rejects_mismatched_private_key() {
        let rng = &mut crate::util::rng();
        for scheme in all() {
            let mut bytes = scheme.generate_key(rng).to_bytes();
            bytes[0] ^= 1;
            assert_eq!(
                scheme.private_key_from_bytes(&bytes).unwrap_err(),
                Error::InvalidKey
            );
        }
    }

    #[test]
    fn rejects_unreduced_public_key() {
        for scheme in all() {
            let bytes = vec![0xff; scheme.public_key_size()];
            assert_eq!(
                scheme.public_key_from_bytes(&bytes).unwrap_err(),
                Error::InvalidKey
            );
        }
    }

    fn check_pre_hash<P: Params>() {
        let rng = &mut crate::util::rng();
        let kem = MlKem::<P>::new();
        let sk = kem.generate_key(rng);
        let pk = sk.public_key();
        let m = [7; 32];
        let (ct, ss) = kem.encapsulate_deterministic(&*pk, &m).unwrap();
        let ek = &downcast::<PublicKey<P>>(&*pk).unwrap().0;
        let m_hash = B32::from(<[u8; 32]>::from(Sha3_256::digest(m)));
        let (want_ct, want_ss) = P::encapsulate_deterministic(ek, &m_hash);
        assert_eq!(
            (ct.clone(), ss.to_vec()),
            (want_ct.to_vec(), want_ss.to_vec())
        );
        assert_ne!(
            P::encapsulate_deterministic(ek, &B32::from(m)).0.to_vec(),
            ct
        );
        assert_eq!(kem.decapsulate(&*sk, &ct).unwrap(), ss);
    }

    #[test]
    fn encapsulation_hashes_the_randomness() {
        check_pre_hash::<ml_kem::MlKem512>();
        check_pre_hash::<ml_kem::MlKem768>();
        check_pre_hash::<ml_kem::MlKem1024>();
    }
}
