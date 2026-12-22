//! The registry of named AEADs.

use alloc::sync::Arc;

use once_cell::race::OnceBox;

use super::{Aes256GcmSiv, ChaCha20Poly1305, Scheme, XChaCha20Poly1305};
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    vec![
        Arc::new(XChaCha20Poly1305),
        Arc::new(ChaCha20Poly1305),
        Arc::new(Aes256GcmSiv),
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
    use super::super::NoncePolicy;
    use super::*;

    #[test]
    fn lookup_ignores_case() {
        let x = by_name("xchacha20-poly1305").unwrap();
        assert_eq!(x.name(), "XChaCha20-Poly1305");
        assert_eq!((x.key_size(), x.nonce_size(), x.tag_size()), (32, 24, 16));
        assert_eq!(x.nonce_policy(), NoncePolicy::Random);
        let c = by_name("ChaCha20-Poly1305").unwrap();
        assert_eq!((c.key_size(), c.nonce_size()), (32, 12));
        assert_eq!(c.nonce_policy(), NoncePolicy::Unique);
        let s = by_name("aes-256-gcm-siv").unwrap();
        assert_eq!((s.key_size(), s.nonce_size()), (32, 12));
        assert_eq!(s.nonce_policy(), NoncePolicy::MisuseResistant);
        assert!(by_name("AES-128-GCM").is_none());
    }

    #[test]
    fn all_schemes_work() {
        for scheme in all() {
            super::super::check_scheme(scheme.as_ref());
        }
    }
}
