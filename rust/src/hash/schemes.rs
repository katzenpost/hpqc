//! The registry of named hash functions.

use alloc::sync::Arc;

use once_cell::race::OnceBox;

use super::{Blake2b256, Blake2b512, Scheme, Sha3_256, Sha3_512, Sha256, Sha512, Sha512_256};
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    vec![
        Arc::new(Blake2b256),
        Arc::new(Blake2b512),
        Arc::new(Sha256),
        Arc::new(Sha512),
        Arc::new(Sha512_256),
        Arc::new(Sha3_256),
        Arc::new(Sha3_512),
    ]
}

/// Looks up a scheme by name, ignoring ASCII case.
pub fn by_name(name: &str) -> Option<Arc<dyn Scheme>> {
    all()
        .iter()
        .find(|s| s.name().eq_ignore_ascii_case(name))
        .cloned()
}

pub fn all() -> &'static [Arc<dyn Scheme>] {
    SCHEMES.get_or_init(|| Box::new(build()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_ignores_case() {
        assert_eq!(by_name("blake2b-256").unwrap().name(), "BLAKE2b-256");
        assert_eq!(by_name("sha3-256").unwrap().output_size(), 32);
        assert!(by_name("MD5").is_none());
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for scheme in all() {
            let digest = scheme.hash(&data);
            assert_eq!(digest.len(), scheme.output_size(), "{}", scheme.name());
            let mut hasher = scheme.hasher();
            for chunk in data.chunks(77) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize(), digest, "{}", scheme.name());
            assert_ne!(scheme.hash(b""), digest, "{}", scheme.name());
        }
    }
}
