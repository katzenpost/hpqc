//! Falcon-padded-512 and Falcon-padded-1024, with falcon-rs, a Rust port of
//! the Falcon reference code.
//!
//! Keys and signatures are PQClean's, which hpqc's Go implementation reaches
//! through katzenpost/falcon: an encoded private key (f, g, F), an encoded
//! public key and a signature zero-padded to a fixed length.
//!
//! Signing is randomized and draws from the caller's RNG as PQClean draws
//! from `randombytes`: a 40-byte nonce, then a 48-byte seed for the sampler.
//! [`generate_key`](super::Scheme::generate_key) seeds key generation with
//! 48 bytes, as PQClean does. Given the same random bytes, this and Go make
//! the same keys and signatures.
//!
//! [`derive_key`](super::Scheme::derive_key) seeds key generation with its
//! 32-byte seed. Go cannot: PQClean has no seeded key generation, so Go's
//! `DeriveKey` panics, for Falcon and for the Falcon hybrids. A key derived
//! here is an ordinary Falcon key, which Go reads, signs with and verifies.
//!
//! falcon-rs is built with `fpemu`, which emulates floating point with
//! integer arithmetic. Signing then takes time independent of the key, and
//! a seed derives the same key on every platform.

use core::fmt;
use core::marker::PhantomData;

use falcon::codec::modq_decode;
use falcon::falcon as fr;
use falcon::shake::InnerShake256Context;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::prelude::*;
use crate::util::{check_len, downcast};
use crate::{Error, Result, SecretBytes};

const NONCE_SIZE: usize = 40;
/// The random bytes PQClean seeds key generation and the signing sampler with.
const RNG_SEED_SIZE: usize = 48;

/// A Falcon parameter set, with padded signatures.
pub trait Params: 'static {
    const NAME: &'static str;
    /// log2 of the ring degree.
    const LOGN: u32;
}

pub enum Padded512 {}

pub enum Padded1024 {}

impl Params for Padded512 {
    const NAME: &'static str = "Falcon-padded-512";
    const LOGN: u32 = 9;
}

impl Params for Padded1024 {
    const NAME: &'static str = "Falcon-padded-1024";
    const LOGN: u32 = 10;
}

const _: () = assert!(
    fr::falcon_pubkey_size(9) == 897
        && fr::falcon_privkey_size(9) == 1281
        && fr::falcon_sig_padded_size(9) == 666
        && fr::falcon_pubkey_size(10) == 1793
        && fr::falcon_privkey_size(10) == 2305
        && fr::falcon_sig_padded_size(10) == 1280
);

pub struct Falcon<P>(PhantomData<fn() -> P>);

pub type FalconPadded512 = Falcon<Padded512>;
pub type FalconPadded1024 = Falcon<Padded1024>;

impl<P> Falcon<P> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<P> Default for Falcon<P> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct PublicKey<P: Params> {
    bytes: Vec<u8>,
    _params: PhantomData<fn() -> P>,
}

pub struct PrivateKey<P: Params> {
    bytes: SecretBytes,
    public: Vec<u8>,
    _params: PhantomData<fn() -> P>,
}

impl<P: Params> fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(P::NAME).field(&self.bytes).finish()
    }
}

impl<P: Params> fmt::Debug for PrivateKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(P::NAME).finish_non_exhaustive()
    }
}

impl<P: Params> super::PublicKey for PublicKey<P> {
    fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl<P: Params> super::PrivateKey for PrivateKey<P> {
    fn to_bytes(&self) -> SecretBytes {
        self.bytes.clone()
    }

    fn public_key(&self) -> Box<dyn super::PublicKey> {
        Box::new(public_key::<P>(self.public.clone()))
    }
}

fn public_key<P: Params>(bytes: Vec<u8>) -> PublicKey<P> {
    PublicKey {
        bytes,
        _params: PhantomData,
    }
}

/// Generates a key from a SHAKE256 PRNG seeded with `seed`.
fn keygen<P: Params>(seed: &[u8]) -> PrivateKey<P> {
    let mut rng = InnerShake256Context::new();
    fr::shake256_init_prng_from_seed(&mut rng, seed);
    let mut bytes = Zeroizing::new(vec![0; fr::falcon_privkey_size(P::LOGN)]);
    let mut public = vec![0; fr::falcon_pubkey_size(P::LOGN)];
    let mut tmp = Zeroizing::new(vec![0; fr::falcon_tmpsize_keygen(P::LOGN)]);
    let rc = fr::falcon_keygen_make(&mut rng, P::LOGN, &mut bytes, Some(&mut public), &mut tmp);
    assert_eq!(rc, 0, "buffers are sized for the parameter set");
    PrivateKey {
        bytes,
        public,
        _params: PhantomData,
    }
}

fn verify<P: Params>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    check_len(signature, fr::falcon_sig_padded_size(P::LOGN))?;
    let mut tmp = vec![0; fr::falcon_tmpsize_verify(P::LOGN)];
    match fr::falcon_verify(
        signature,
        fr::FALCON_SIG_PADDED,
        public_key,
        message,
        &mut tmp,
    ) {
        0 => Ok(()),
        _ => Err(Error::InvalidSignature),
    }
}

impl<P: Params> super::Scheme for Falcon<P> {
    fn name(&self) -> &str {
        P::NAME
    }

    fn public_key_size(&self) -> usize {
        fr::falcon_pubkey_size(P::LOGN)
    }

    fn private_key_size(&self) -> usize {
        fr::falcon_privkey_size(P::LOGN)
    }

    fn signature_size(&self) -> usize {
        fr::falcon_sig_padded_size(P::LOGN)
    }

    fn seed_size(&self) -> usize {
        32
    }

    /// Generates a key from 48 bytes of `rng`, as PQClean does.
    fn generate_key(&self, rng: &mut dyn CryptoRng) -> Box<dyn super::PrivateKey> {
        let mut seed = Zeroizing::new([0; RNG_SEED_SIZE]);
        rng.fill_bytes(&mut *seed);
        Box::new(keygen::<P>(&*seed))
    }

    fn derive_key(&self, seed: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(seed, self.seed_size())?;
        Ok(Box::new(keygen::<P>(seed)))
    }

    fn sign(
        &self,
        private_key: &dyn super::PrivateKey,
        message: &[u8],
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<u8>> {
        let sk: &PrivateKey<P> = downcast(private_key)?;
        let mut nonce = [0; NONCE_SIZE];
        rng.fill_bytes(&mut nonce);
        let mut seed = Zeroizing::new([0; RNG_SEED_SIZE]);
        rng.fill_bytes(&mut *seed);

        let mut hash = InnerShake256Context::new();
        fr::shake256_init(&mut hash);
        fr::shake256_inject(&mut hash, &nonce);
        fr::shake256_inject(&mut hash, message);
        let mut sampler = InnerShake256Context::new();
        fr::shake256_init_prng_from_seed(&mut sampler, &*seed);

        let mut sig = vec![0; self.signature_size()];
        let mut len = sig.len();
        let mut tmp = Zeroizing::new(vec![0; fr::falcon_tmpsize_signdyn(P::LOGN)]);
        let rc = fr::falcon_sign_dyn_finish(
            &mut sampler,
            &mut sig,
            &mut len,
            fr::FALCON_SIG_PADDED,
            &sk.bytes,
            &mut hash,
            &nonce,
            &mut tmp,
        );
        // A signature from a faulty computation can leak the key, so only
        // one that verifies is released.
        if rc != 0 || len != sig.len() || verify::<P>(&sk.public, message, &sig).is_err() {
            return Err(Error::Unsupported("Falcon signing"));
        }
        Ok(sig)
    }

    fn verify(
        &self,
        public_key: &dyn super::PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let pk: &PublicKey<P> = downcast(public_key)?;
        verify::<P>(&pk.bytes, message, signature)
    }

    fn public_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PublicKey>> {
        check_len(bytes, self.public_key_size())?;
        let mut h = vec![0; 1 << P::LOGN];
        if bytes[0] != P::LOGN as u8 || modq_decode(&mut h, P::LOGN, &bytes[1..]) != bytes.len() - 1
        {
            return Err(Error::InvalidKey);
        }
        Ok(Box::new(public_key::<P>(bytes.to_vec())))
    }

    fn private_key_from_bytes(&self, bytes: &[u8]) -> Result<Box<dyn super::PrivateKey>> {
        check_len(bytes, self.private_key_size())?;
        let mut public = vec![0; self.public_key_size()];
        let mut tmp = Zeroizing::new(vec![0; fr::falcon_tmpsize_makepub(P::LOGN)]);
        if fr::falcon_make_public(&mut public, bytes, &mut tmp) != 0 {
            return Err(Error::InvalidKey);
        }
        Ok(Box::new(PrivateKey::<P> {
            bytes: Zeroizing::new(bytes.to_vec()),
            public,
            _params: PhantomData,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Scheme;
    use super::*;

    #[test]
    fn padded512() {
        super::super::check_scheme(&FalconPadded512::new());
    }

    #[test]
    fn padded1024() {
        super::super::check_scheme(&FalconPadded1024::new());
    }

    #[test]
    fn rejects_malformed_keys() {
        let scheme = FalconPadded512::new();
        let sk = scheme.derive_key(&[1; 32]).unwrap();
        let mut pk = sk.public_key().to_bytes();
        pk[0] = 10;
        assert_eq!(
            scheme.public_key_from_bytes(&pk).unwrap_err(),
            Error::InvalidKey
        );
        let mut bytes = sk.to_bytes();
        bytes[0] = 0x5a;
        assert_eq!(
            scheme.private_key_from_bytes(&bytes).unwrap_err(),
            Error::InvalidKey
        );
        let other = FalconPadded1024::new().derive_key(&[1; 32]).unwrap();
        assert_eq!(
            scheme
                .sign(&*other, b"message", &mut crate::util::rng())
                .unwrap_err(),
            Error::WrongKeyType
        );
    }

    #[test]
    fn signing_is_randomized() {
        let scheme = FalconPadded512::new();
        let sk = scheme.derive_key(&[1; 32]).unwrap();
        let rng = &mut crate::util::rng();
        assert_ne!(
            scheme.sign(&*sk, b"message", rng).unwrap(),
            scheme.sign(&*sk, b"message", rng).unwrap()
        );
    }
}
