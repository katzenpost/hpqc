//! FrodoKEM640, FrodoKEM976 and FrodoKEM1344, the specification's
//! FrodoKEM-640/976/1344-SHAKE, wrapping the RustCrypto `frodo-kem` crate.
//!
//! Go's circl (for 640) and go-frodokem (for 976 and 1344) implement
//! round-3 FrodoKEM, which is what the ISO draft calls eFrodoKEM: no salt,
//! and a shared secret of 16, 24 or 32 bytes. Keys use the specification's
//! encodings, and derive from `s || seedSE || z` (48, 64 or 80 bytes) as
//! Go's `DeriveKeyPair` does.

use core::convert::Infallible;
use core::fmt;

use frodo_kem::dynamic::{Algorithm, DecryptionKey, EncryptionKey};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast};
use crate::{Error, Result, SecretBytes};

/// FrodoKEM640 (FrodoKEM-640-SHAKE).
#[derive(Clone, Copy, Debug, Default)]
pub struct Frodo640Shake;

/// FrodoKEM976 (FrodoKEM-976-SHAKE).
#[derive(Clone, Copy, Debug, Default)]
pub struct Frodo976Shake;

/// FrodoKEM1344 (FrodoKEM-1344-SHAKE).
#[derive(Clone, Copy, Debug, Default)]
pub struct Frodo1344Shake;

/// A public key of any of the parameter sets; a scheme rejects another's.
#[derive(Clone)]
pub struct PublicKey(pub EncryptionKey);

/// A private key of any of the parameter sets; a scheme rejects another's.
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
            self.0
                .algorithm()
                .encryption_key_from_decryption_key(&self.0)
                .expect("a FrodoKEM private key"),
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

/// The size of `s || seedSE || z`: two shared-secret lengths and the
/// 16-byte `z`.
fn seed_size(alg: Algorithm) -> usize {
    2 * alg.params().shared_secret_length + 16
}

fn derive_key(alg: Algorithm, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
    check_len(seed, seed_size(alg))?;
    let mut rng = Seed(seed);
    let (dk, _) = alg.generate_keypair_from_rng(&mut rng);
    assert!(rng.0.is_empty(), "frodo-kem reads the whole seed");
    Ok(Box::new(PrivateKey(dk)))
}

fn encapsulate(
    alg: Algorithm,
    public_key: &dyn super::PublicKey,
    rng: &mut dyn CryptoRng,
) -> Result<(Vec<u8>, SecretBytes)> {
    let pk: &PublicKey = downcast(public_key)?;
    if pk.0.algorithm() != alg {
        return Err(Error::InvalidKey);
    }
    let (ct, ss) = alg
        .encapsulate_with_rng(&pk.0, rng)
        .map_err(|_| Error::InvalidKey)?;
    Ok((ct.value().to_vec(), Zeroizing::new(ss.value().to_vec())))
}

fn decapsulate(
    alg: Algorithm,
    private_key: &dyn super::PrivateKey,
    ciphertext: &[u8],
) -> Result<SecretBytes> {
    let sk: &PrivateKey = downcast(private_key)?;
    if sk.0.algorithm() != alg {
        return Err(Error::InvalidKey);
    }
    check_len(ciphertext, alg.params().ciphertext_length)?;
    let ct = alg
        .ciphertext_from_bytes(ciphertext)
        .map_err(|_| Error::InvalidInput("FrodoKEM ciphertext"))?;
    let ss = alg
        .decapsulate(&sk.0, &ct)
        .map_err(|_| Error::InvalidInput("FrodoKEM ciphertext"))?;
    Ok(Zeroizing::new(ss.value().to_vec()))
}

fn public_key_from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
    check_len(bytes, alg.params().encryption_key_length)?;
    let ek = alg
        .encryption_key_from_bytes(bytes)
        .map_err(|_| Error::InvalidKey)?;
    Ok(Box::new(PublicKey(ek)))
}

fn private_key_from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
    check_len(bytes, alg.params().decryption_key_length)?;
    let dk = alg
        .decryption_key_from_bytes(bytes)
        .map_err(|_| Error::InvalidKey)?;
    Ok(Box::new(PrivateKey(dk)))
}

/// Implements `Scheme` for a parameter set: `scheme!(Scheme, algorithm, name)`.
macro_rules! scheme {
    ($scheme:ident, $alg:ident, $name:literal) => {
        impl super::Scheme for $scheme {
            fn name(&self) -> &str {
                $name
            }

            fn public_key_size(&self) -> usize {
                Algorithm::$alg.params().encryption_key_length
            }

            fn private_key_size(&self) -> usize {
                Algorithm::$alg.params().decryption_key_length
            }

            fn ciphertext_size(&self) -> usize {
                Algorithm::$alg.params().ciphertext_length
            }

            fn shared_secret_size(&self) -> usize {
                Algorithm::$alg.params().shared_secret_length
            }

            fn seed_size(&self) -> usize {
                seed_size(Algorithm::$alg)
            }

            fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
                derive_key(Algorithm::$alg, seed)
            }

            fn encapsulate(
                &self,
                public_key: &dyn super::PublicKey,
                rng: &mut dyn CryptoRng,
            ) -> Result<(Vec<u8>, SecretBytes)> {
                encapsulate(Algorithm::$alg, public_key, rng)
            }

            fn decapsulate(
                &self,
                private_key: &dyn super::PrivateKey,
                ciphertext: &[u8],
            ) -> Result<SecretBytes> {
                decapsulate(Algorithm::$alg, private_key, ciphertext)
            }

            fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
                public_key_from_bytes(Algorithm::$alg, bytes)
            }

            fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
                private_key_from_bytes(Algorithm::$alg, bytes)
            }
        }
    };
}

scheme!(Frodo640Shake, EphemeralFrodoKem640Shake, "FrodoKEM640");
scheme!(Frodo976Shake, EphemeralFrodoKem976Shake, "FrodoKEM976");
scheme!(Frodo1344Shake, EphemeralFrodoKem1344Shake, "FrodoKEM1344");

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn scheme() {
        super::super::check_scheme(&Frodo640Shake);
        super::super::check_scheme(&Frodo976Shake);
        super::super::check_scheme(&Frodo1344Shake);
    }

    #[test]
    fn sizes_match_go() {
        let sizes = |kem: &dyn Scheme| {
            (
                kem.public_key_size(),
                kem.private_key_size(),
                kem.ciphertext_size(),
                kem.shared_secret_size(),
                kem.seed_size(),
            )
        };
        assert_eq!(sizes(&Frodo640Shake), (9616, 19888, 9720, 16, 48));
        assert_eq!(sizes(&Frodo976Shake), (15632, 31296, 15744, 24, 64));
        assert_eq!(sizes(&Frodo1344Shake), (21520, 43088, 21632, 32, 80));
    }

    #[test]
    fn rejects_other_parameter_sets_keys() {
        let sk = Frodo976Shake.derive_key(&[1; 64]).unwrap();
        let pk = sk.public_key();
        let rng = &mut crate::util::rng();
        assert!(Frodo1344Shake.encapsulate(pk.as_ref(), rng).is_err());
        let ct = [0; 21632];
        assert!(Frodo1344Shake.decapsulate(sk.as_ref(), &ct).is_err());
    }
}
