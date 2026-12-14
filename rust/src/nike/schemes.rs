//! The registry of named NIKE schemes, in the order of Go's.

use alloc::sync::Arc;

use once_cell::race::OnceBox;

use super::Scheme;
#[cfg(feature = "ctidh511")]
use super::ctidh511::Ctidh511;
#[cfg(feature = "ctidh512")]
use super::ctidh512::Ctidh512;
#[cfg(feature = "ctidh")]
use super::ctidh1024::Ctidh1024;
#[cfg(feature = "ctidh2048")]
use super::ctidh2048::Ctidh2048;
#[cfg(feature = "ctidh")]
use super::hybrid::Hybrid;
use super::x448::X448;
use super::x25519::X25519;
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    #[allow(unused_mut)]
    let mut schemes: Vec<Arc<dyn Scheme>> = vec![Arc::new(X25519), Arc::new(X448)];
    #[cfg(feature = "ctidh511")]
    schemes.push(Arc::new(Ctidh511));
    #[cfg(feature = "ctidh512")]
    schemes.push(Arc::new(Ctidh512));
    #[cfg(feature = "ctidh")]
    schemes.push(Arc::new(Ctidh1024));
    #[cfg(feature = "ctidh2048")]
    schemes.push(Arc::new(Ctidh2048));
    #[cfg(feature = "ctidh512")]
    schemes.extend([
        hybrid("CTIDH512-X25519", Arc::new(Ctidh512), Arc::new(X25519)),
        // X448 first, as in Go, despite the name.
        hybrid("CTIDH512-X448", Arc::new(X448), Arc::new(Ctidh512)),
    ]);
    #[cfg(feature = "ctidh")]
    schemes.extend([
        // X25519 then CTIDH-1024 under two names: the legacy
        // `CTIDH1024-X25519`, whose name disagrees with its layout but
        // which deployed code uses, and `X25519-CTIDH1024`.
        hybrid("CTIDH1024-X25519", Arc::new(X25519), Arc::new(Ctidh1024)),
        hybrid("X25519-CTIDH1024", Arc::new(X25519), Arc::new(Ctidh1024)),
        hybrid("CTIDH1024-X448", Arc::new(Ctidh1024), Arc::new(X448)),
    ]);
    #[cfg(feature = "ctidh2048")]
    schemes.push(hybrid(
        "CTIDH2048-X448",
        Arc::new(Ctidh2048),
        Arc::new(X448),
    ));
    schemes
}

#[cfg(feature = "ctidh")]
fn hybrid(name: &str, first: Arc<dyn Scheme>, second: Arc<dyn Scheme>) -> Arc<dyn Scheme> {
    Arc::new(Hybrid::new(name, first, second))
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
        assert_eq!(by_name("X25519").unwrap().name(), "x25519");
        assert_eq!(by_name("x448").unwrap().name(), "x448");
        assert!(by_name("x9").is_none());
    }

    #[test]
    fn all_schemes_work() {
        for scheme in all() {
            super::super::check_scheme(scheme.as_ref());
        }
    }
}
