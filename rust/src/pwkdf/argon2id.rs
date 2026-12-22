//! Argon2id (RFC 9106), from the `argon2` crate.

use argon2::{Algorithm, Argon2, Version};

use super::{Params, Scheme};
use crate::prelude::*;
use crate::{Error, Result};

/// Argon2id version 0x13 (RFC 9106), with parameters `m` (memory in KiB),
/// `t` (passes) and `p` (lanes). Lanes run one after another, so `p` costs
/// time rather than threads.
///
/// Profiles, from RFC 9106 section 4:
/// - `rfc9106`, the default and the first recommendation: `m=2097152,t=1,p=4`,
///   2 GiB.
/// - `rfc9106-low-memory`, the second recommendation, for machines that
///   cannot spare 2 GiB: `m=65536,t=3,p=4`, 64 MiB.
#[derive(Debug, Clone, Copy, Default)]
pub struct Argon2id;

const PROFILES: &[&str] = &["rfc9106", "rfc9106-low-memory"];

impl Argon2id {
    /// The salt length RFC 9106 recommends.
    pub const SALT_SIZE: usize = 16;

    fn costs(params: &Params) -> Result<argon2::Params> {
        let names: Vec<&str> = params.iter().map(|(n, _)| n).collect();
        if names != ["m", "t", "p"] {
            return Err(Error::InvalidInput("Argon2id takes m, t and p, in order"));
        }
        let (m, t, p) = (
            params.get("m").expect("m"),
            params.get("t").expect("t"),
            params.get("p").expect("p"),
        );
        argon2::Params::new(m, t, p, None).map_err(|e| {
            Error::InvalidInput(match e {
                argon2::Error::MemoryTooLittle => "Argon2id memory below 8p KiB",
                argon2::Error::MemoryTooMuch => "Argon2id memory too large",
                argon2::Error::TimeTooSmall => "Argon2id needs at least one pass",
                argon2::Error::ThreadsTooFew => "Argon2id needs at least one lane",
                argon2::Error::ThreadsTooMany => "Argon2id has too many lanes",
                _ => "Argon2id parameters",
            })
        })
    }
}

impl Scheme for Argon2id {
    fn name(&self) -> &str {
        "Argon2id"
    }

    fn salt_size(&self) -> usize {
        Self::SALT_SIZE
    }

    fn profiles(&self) -> &[&str] {
        PROFILES
    }

    fn profile(&self, name: &str) -> Option<Params> {
        let (m, t, p) = match name {
            "rfc9106" => (2 * 1024 * 1024, 1, 4),
            "rfc9106-low-memory" => (64 * 1024, 3, 4),
            _ => return None,
        };
        Some(Params::new([("m", m), ("t", t), ("p", p)]).expect("valid names"))
    }

    fn check_params(&self, params: &Params) -> Result<()> {
        Self::costs(params).map(|_| ())
    }

    fn memory_size(&self, params: &Params) -> Result<u64> {
        // The memory is rounded down to whole blocks of 1 KiB, 4 per lane
        // segment.
        Ok(Self::costs(params)?.block_count() as u64 * 1024)
    }

    fn derive(
        &self,
        passphrase: &[u8],
        salt: &[u8],
        params: &Params,
        out: &mut [u8],
    ) -> Result<()> {
        if salt.len() < Self::SALT_SIZE {
            return Err(Error::InvalidInput("Argon2id salt shorter than 16 bytes"));
        }
        if out.len() < argon2::Params::MIN_OUTPUT_LEN {
            return Err(Error::InvalidInput("Argon2id output shorter than 4 bytes"));
        }
        let costs = Self::costs(params)?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, costs)
            .hash_password_into(passphrase, salt, out)
            .map_err(|e| {
                Error::InvalidInput(match e {
                    argon2::Error::OutOfMemory => "Argon2id could not allocate its memory",
                    argon2::Error::PwdTooLong => "Argon2id passphrase too long",
                    argon2::Error::SaltTooLong => "Argon2id salt too long",
                    argon2::Error::OutputTooLong => "Argon2id output too long",
                    _ => "Argon2id input",
                })
            })
    }
}
