//! Password-based key derivation (key stretching).
//!
//! [`Scheme`] turns a passphrase and a salt into key bytes, at a cost set by
//! named [`Params`]. The parameters have a text form, e.g.
//! `m=65536,t=3,p=4`, so a file header can carry them next to the scheme
//! name and the salt, and a reader can derive the same key. [`schemes`] maps
//! names to the registered KDFs. The KDFs come from the RustCrypto crates.

mod argon2id;
pub mod schemes;

pub use argon2id::Argon2id;

use core::fmt;

use crate::prelude::*;
use crate::{Error, Result};

/// Named cost parameters, in order. Their text form is `name=value` pairs
/// joined by commas, with decimal values, e.g. `m=65536,t=3,p=4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params(Vec<(String, u32)>);

impl Params {
    /// Builds parameters from `(name, value)` pairs, rejecting an empty or
    /// repeated name and a name outside `[a-z0-9_]`.
    pub fn new<'a>(pairs: impl IntoIterator<Item = (&'a str, u32)>) -> Result<Self> {
        let mut params = Vec::new();
        for (name, value) in pairs {
            let valid = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !valid {
                return Err(Error::InvalidInput("KDF parameter name"));
            }
            if params.iter().any(|(n, _)| n == name) {
                return Err(Error::InvalidInput("repeated KDF parameter"));
            }
            params.push((name.into(), value));
        }
        Ok(Self(params))
    }

    /// Parses the text form, which must be canonical: no spaces, signs or
    /// leading zeros.
    pub fn parse(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Self::new([]);
        }
        let mut pairs = Vec::new();
        for pair in text.split(',') {
            let (name, value) = pair
                .split_once('=')
                .ok_or(Error::InvalidInput("KDF parameter without a value"))?;
            let canonical = !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'));
            let value = value
                .parse()
                .ok()
                .filter(|_| canonical)
                .ok_or(Error::InvalidInput("KDF parameter value"))?;
            pairs.push((name, value));
        }
        Self::new(pairs)
    }

    pub fn get(&self, name: &str) -> Option<u32> {
        self.0.iter().find(|(n, _)| n == name).map(|&(_, v)| v)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.0.iter().map(|(n, v)| (n.as_str(), *v))
    }
}

impl fmt::Display for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (name, value)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{name}={value}")?;
        }
        Ok(())
    }
}

/// A password-based key derivation function.
///
/// Parameters read from a file are chosen by whoever wrote it: check
/// [`memory_size`](Scheme::memory_size) against a limit before deriving.
pub trait Scheme: Send + Sync {
    fn name(&self) -> &str;

    /// The salt length to generate; `derive` rejects shorter salts.
    fn salt_size(&self) -> usize;

    /// The names of the parameter profiles, the default first.
    fn profiles(&self) -> &[&str];

    /// The parameters of a profile named by [`profiles`](Scheme::profiles).
    fn profile(&self, name: &str) -> Option<Params>;

    fn default_params(&self) -> Params {
        self.profile(self.profiles()[0])
            .expect("the default profile exists")
    }

    /// Checks that `params` names exactly this scheme's parameters, with
    /// values it accepts.
    fn check_params(&self, params: &Params) -> Result<()>;

    /// The bytes of memory a derivation with `params` uses.
    fn memory_size(&self, params: &Params) -> Result<u64>;

    /// Fills `out` with key bytes derived from `passphrase` and `salt`.
    fn derive(&self, passphrase: &[u8], salt: &[u8], params: &Params, out: &mut [u8])
    -> Result<()>;
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn params_round_trip() {
        let p = Params::parse("m=65536,t=3,p=4").unwrap();
        assert_eq!(p.get("m"), Some(65536));
        assert_eq!(p.get("x"), None);
        assert_eq!(p.to_string(), "m=65536,t=3,p=4");
        assert_eq!(Params::parse("").unwrap().to_string(), "");
        assert_eq!(Params::parse("a=0").unwrap().get("a"), Some(0));
        assert_eq!(
            Params::parse(&format!("a={}", u32::MAX)).unwrap().get("a"),
            Some(u32::MAX)
        );
    }

    #[test]
    fn params_reject_non_canonical() {
        for bad in [
            "m",
            "m=",
            "=1",
            "m=1,",
            ",m=1",
            "m=01",
            "m=+1",
            "m=-1",
            "m= 1",
            "M=1",
            "m=1,m=2",
            "m=4294967296",
            "m=1;t=2",
        ] {
            assert!(Params::parse(bad).is_err(), "{bad}");
        }
    }
}
