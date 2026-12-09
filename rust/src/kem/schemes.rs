//! The registry of named KEM schemes, in the order of Go's.

use alloc::sync::Arc;

use once_cell::race::OnceBox;

use super::Scheme;
use super::adapter::NikeKem;
use super::combiner::Combiner;
#[cfg(feature = "frodo")]
use super::frodo::Frodo640Shake;
use super::hqc::{Hqc128, Hqc192, Hqc256};
use super::kyber::Kyber768;
#[cfg(feature = "mceliece")]
use super::mceliece::{Algorithm, McEliece};
use super::mlkem::{MlKem512, MlKem768, MlKem1024};
use super::xwing::XWing;
#[cfg(feature = "ctidh")]
use crate::nike;
use crate::nike::{x448::X448, x25519::X25519};
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    let x25519: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X25519)));
    let x448: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X448)));
    let mlkem: [Arc<dyn Scheme>; 3] = [
        Arc::new(MlKem512::new()),
        Arc::new(MlKem768::new()),
        Arc::new(MlKem1024::new()),
    ];
    let hqc: [Arc<dyn Scheme>; 3] = [
        Arc::new(Hqc128::new()),
        Arc::new(Hqc192::new()),
        Arc::new(Hqc256::new()),
    ];
    #[cfg(feature = "frodo")]
    let frodo: Arc<dyn Scheme> = Arc::new(Frodo640Shake);
    #[cfg(feature = "mceliece")]
    let mceliece = [
        Algorithm::McEliece348864,
        Algorithm::McEliece348864f,
        Algorithm::McEliece460896,
        Algorithm::McEliece460896f,
        Algorithm::McEliece6688128,
        Algorithm::McEliece6688128f,
        Algorithm::McEliece6960119,
        Algorithm::McEliece6960119f,
        Algorithm::McEliece8192128,
        Algorithm::McEliece8192128f,
    ]
    .map(|a| -> Arc<dyn Scheme> { Arc::new(McEliece::new(a)) });

    // As Go's registry: the single KEMs, then the hybrids, then CTIDH.
    let mut schemes = vec![x25519.clone(), x448.clone()];
    schemes.extend(mlkem.clone());
    schemes.extend(hqc.clone());
    #[cfg(feature = "frodo")]
    schemes.push(frodo.clone());
    #[cfg(feature = "mceliece")]
    schemes.extend(mceliece.clone());
    schemes.push(Arc::new(XWing));
    schemes.push(combiner(
        "Kyber768-X25519",
        [x25519.clone(), Arc::new(Kyber768)],
    ));
    for m in &mlkem {
        let name = format!("{}-X25519", m.name());
        schemes.push(combiner(&name, [x25519.clone(), m.clone()]));
    }
    schemes.push(combiner("MLKEM1024-X448", [x448.clone(), mlkem[2].clone()]));
    for h in &hqc {
        let name = format!("{}-X25519", h.name());
        schemes.push(combiner(&name, [x25519.clone(), h.clone()]));
    }
    schemes.push(combiner("HQC-256-X448", [x448.clone(), hqc[2].clone()]));
    schemes.push(combiner(
        "MLKEM768-X25519-HQC",
        [mlkem[1].clone(), x25519.clone(), hqc[0].clone()],
    ));
    #[cfg(feature = "frodo")]
    schemes.push(combiner("FrodoKEM-640-SHAKE-X448", [x448.clone(), frodo]));
    #[cfg(feature = "mceliece")]
    {
        for m in &mceliece {
            let name = format!("{}-X25519", m.name());
            schemes.push(combiner(&name, [x25519.clone(), m.clone()]));
        }
        schemes.push(combiner(
            "MLKEM768-mceliece348864-X25519",
            [x25519.clone(), mlkem[1].clone(), mceliece[0].clone()],
        ));
    }
    #[cfg(feature = "ctidh")]
    schemes.extend(ctidh(&x25519, &x448));
    schemes
}

/// The CTIDH NIKEs as KEMs, and Go's KEM hybrids of them.
#[cfg(feature = "ctidh")]
fn ctidh(x25519: &Arc<dyn Scheme>, x448: &Arc<dyn Scheme>) -> Vec<Arc<dyn Scheme>> {
    use crate::nike::ctidh1024::Ctidh1024;

    let kem = |nike: Arc<dyn nike::Scheme>| -> Arc<dyn Scheme> { Arc::new(NikeKem::new(nike)) };
    let ctidh1024 = kem(Arc::new(Ctidh1024));
    let mut schemes = Vec::new();
    #[cfg(feature = "ctidh511")]
    schemes.push(kem(Arc::new(crate::nike::ctidh511::Ctidh511)));
    #[cfg(feature = "ctidh512")]
    let ctidh512 = kem(Arc::new(crate::nike::ctidh512::Ctidh512));
    #[cfg(feature = "ctidh512")]
    schemes.push(ctidh512.clone());
    schemes.push(ctidh1024.clone());
    #[cfg(feature = "ctidh2048")]
    schemes.push(kem(Arc::new(crate::nike::ctidh2048::Ctidh2048)));
    #[cfg(feature = "ctidh512")]
    schemes.push(combiner("CTIDH512-X25519", [ctidh512, x25519.clone()]));
    schemes.push(combiner("CTIDH1024-X448", [ctidh1024, x448.clone()]));
    schemes
}

fn combiner<const N: usize>(name: &str, schemes: [Arc<dyn Scheme>; N]) -> Arc<dyn Scheme> {
    Arc::new(Combiner::new(name, schemes.into()).expect("non-empty"))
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
        assert_eq!(
            by_name("mlkem768-x25519").unwrap().name(),
            "MLKEM768-X25519"
        );
        assert_eq!(by_name("X448").unwrap().name(), "x448");
        assert!(by_name("kyber").is_none());
    }

    #[test]
    fn all_schemes_work() {
        for scheme in all() {
            super::super::check_scheme(scheme.as_ref());
        }
    }
}
