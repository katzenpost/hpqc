//! HQC, wrapping the `hqc-kem` crate (katzenpost's fork of RustCrypto's).
//!
//! This is HQC as specified in v5.1 (2026-11-09), as the v5.1.1 reference
//! implements it and Go's `go-hqc` does; FIPS 207 may change the encodings.
//! A private key is the specification's 32-byte decapsulation key, the seed
//! `seed_kem` from which the key pair is re-derived, and `derive_key` uses
//! the seed as that key, as the specification's `KeyGen` does.

use core::fmt;
use core::marker::PhantomData;

use hqc_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, HqcKem, HqcParams};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast, to_array};
use crate::{Error, Result, SecretBytes};

/// An HQC parameter set, named as Go names it.
pub trait Params: HqcParams<PkBuf: Send + Sync, SkBuf: Send + Sync> + Clone + Send + Sync {
    const GO_NAME: &'static str;
}

impl Params for hqc_kem::Hqc128Params {
    const GO_NAME: &'static str = "HQC-128";
}

impl Params for hqc_kem::Hqc192Params {
    const GO_NAME: &'static str = "HQC-192";
}

impl Params for hqc_kem::Hqc256Params {
    const GO_NAME: &'static str = "HQC-256";
}

pub struct Hqc<P> {
    params: PhantomData<fn() -> P>,
}

pub type Hqc128 = Hqc<hqc_kem::Hqc128Params>;
pub type Hqc192 = Hqc<hqc_kem::Hqc192Params>;
pub type Hqc256 = Hqc<hqc_kem::Hqc256Params>;

impl<P> Hqc<P> {
    pub const fn new() -> Self {
        Self {
            params: PhantomData,
        }
    }
}

impl<P> Default for Hqc<P> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct PublicKey<P: Params>(pub EncapsulationKey<P>);

#[derive(Clone)]
pub struct PrivateKey<P: Params>(pub DecapsulationKey<P>);

impl<P: Params> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(P::GO_NAME).field(&self.0).finish()
    }
}

impl<P: Params> fmt::Debug for PrivateKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(P::GO_NAME).finish_non_exhaustive()
    }
}

impl<P: Params> super::PublicKey for PublicKey<P> {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.as_ref().to_vec()
    }
}

impl<P: Params> super::PrivateKey for PrivateKey<P> {
    fn to_bytes(&self) -> SecretBytes {
        Zeroizing::new(self.0.as_ref().to_vec())
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(PublicKey(self.0.encapsulation_key().clone()))
    }
}

impl<P: Params> super::Scheme for Hqc<P> {
    fn name(&self) -> &str {
        P::GO_NAME
    }

    fn public_key_size(&self) -> usize {
        P::PK_BYTES
    }

    fn private_key_size(&self) -> usize {
        P::SK_BYTES
    }

    fn ciphertext_size(&self) -> usize {
        P::CT_BYTES
    }

    fn shared_secret_size(&self) -> usize {
        P::SS_BYTES
    }

    fn seed_size(&self) -> usize {
        32
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        let seed = Zeroizing::new(to_array(seed)?);
        let (_, dk) = HqcKem::<P>::generate_key_deterministic(&seed);
        Ok(Box::new(PrivateKey(dk)))
    }

    fn encapsulate(
        &self,
        public_key: &dyn super::PublicKey,
        mut rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SecretBytes)> {
        let pk: &PublicKey<P> = downcast(public_key)?;
        let (ct, ss) = pk.0.encapsulate(&mut rng);
        Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
    }

    fn decapsulate(
        &self,
        private_key: &dyn super::PrivateKey,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let sk: &PrivateKey<P> = downcast(private_key)?;
        check_len(ciphertext, P::CT_BYTES)?;
        let ct = Ciphertext::<P>::try_from(ciphertext)
            .map_err(|_| Error::InvalidInput("HQC ciphertext"))?;
        Ok(Zeroizing::new(sk.0.decapsulate(&ct).as_ref().to_vec()))
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, P::PK_BYTES)?;
        let ek = EncapsulationKey::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PublicKey::<P>(ek)))
    }

    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(bytes, P::SK_BYTES)?;
        let dk = DecapsulationKey::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Box::new(PrivateKey::<P>(dk)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn schemes() {
        super::super::check_scheme(&Hqc128::new());
        super::super::check_scheme(&Hqc192::new());
        super::super::check_scheme(&Hqc256::new());
    }

    #[test]
    fn sizes_match_go() {
        let schemes: [(&dyn Scheme, (usize, usize, usize)); 3] = [
            (&Hqc128::new(), (2241, 32, 4433)),
            (&Hqc192::new(), (4514, 32, 8978)),
            (&Hqc256::new(), (7237, 32, 14421)),
        ];
        for (kem, sizes) in schemes {
            assert_eq!(
                (
                    kem.public_key_size(),
                    kem.private_key_size(),
                    kem.ciphertext_size()
                ),
                sizes,
                "{}",
                kem.name()
            );
        }
    }

    /// In v5.1 the private key is the seed, so a derived key encodes as it.
    #[test]
    fn private_key_is_seed() {
        let seed = [0x42u8; 32];
        for kem in [
            &Hqc128::new() as &dyn Scheme,
            &Hqc192::new(),
            &Hqc256::new(),
        ] {
            let sk = kem.derive_key(&seed).unwrap();
            assert_eq!(&sk.to_bytes()[..], &seed[..], "{}", kem.name());
        }
    }
}
