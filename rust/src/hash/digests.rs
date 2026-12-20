//! The registered hash functions.

use sha2::digest::{Digest, FixedOutput};

use super::{Hasher, Scheme};
use crate::prelude::*;

struct Blake2bHasher(blake2b_simd::State);

impl Hasher for Blake2bHasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().as_bytes().to_vec()
    }
}

macro_rules! blake2b_hash {
    ($(#[$doc:meta])* $scheme:ident, $size:literal, $name:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default)]
        pub struct $scheme;

        impl Scheme for $scheme {
            fn name(&self) -> &str {
                $name
            }

            fn output_size(&self) -> usize {
                $size
            }

            fn hasher(&self) -> Box<dyn Hasher> {
                Box::new(Blake2bHasher(
                    blake2b_simd::Params::new().hash_length($size).to_state(),
                ))
            }
        }
    };
}

blake2b_hash!(
    /// BLAKE2b-256 (RFC 7693), unkeyed, as Go's `blake2b.Sum256` and
    /// hpqc's `hash.Sum256`.
    Blake2b256,
    32,
    "BLAKE2b-256"
);
blake2b_hash!(
    /// BLAKE2b-512 (RFC 7693), unkeyed, as Go's `blake2b.Sum512`.
    Blake2b512,
    64,
    "BLAKE2b-512"
);

struct DigestHasher<D>(D);

impl<D: Digest + FixedOutput + Send> Hasher for DigestHasher<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        Digest::finalize(self.0).to_vec()
    }
}

macro_rules! digest_hash {
    ($(#[$doc:meta])* $scheme:ident, $digest:ty, $name:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default)]
        pub struct $scheme;

        impl Scheme for $scheme {
            fn name(&self) -> &str {
                $name
            }

            fn output_size(&self) -> usize {
                <$digest as Digest>::output_size()
            }

            fn hasher(&self) -> Box<dyn Hasher> {
                Box::new(DigestHasher(<$digest as Digest>::new()))
            }
        }
    };
}

digest_hash!(
    /// SHA-256 (FIPS 180-4).
    Sha256,
    sha2::Sha256,
    "SHA-256"
);
digest_hash!(
    /// SHA-512 (FIPS 180-4).
    Sha512,
    sha2::Sha512,
    "SHA-512"
);
digest_hash!(
    /// SHA-512/256 (FIPS 180-4), with its own initial values; not a
    /// truncated SHA-512.
    Sha512_256,
    sha2::Sha512_256,
    "SHA-512/256"
);
digest_hash!(
    /// SHA3-256 (FIPS 202).
    Sha3_256,
    sha3::Sha3_256,
    "SHA3-256"
);
digest_hash!(
    /// SHA3-512 (FIPS 202).
    Sha3_512,
    sha3::Sha3_512,
    "SHA3-512"
);
