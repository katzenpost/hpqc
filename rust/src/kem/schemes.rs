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
#[cfg(feature = "sntrup761")]
use super::sntrup761::Sntrup761;
use super::xwing::XWing;
#[cfg(feature = "ctidh")]
use crate::nike;
use crate::nike::{x448::X448, x25519::X25519};
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    let x25519: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X25519)));
    let x448: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X448)));
    let [mlkem512, mlkem768, mlkem1024]: [Arc<dyn Scheme>; 3] = [
        Arc::new(MlKem512::new()),
        Arc::new(MlKem768::new()),
        Arc::new(MlKem1024::new()),
    ];
    let [hqc128, hqc192, hqc256]: [Arc<dyn Scheme>; 3] = [
        Arc::new(Hqc128::new()),
        Arc::new(Hqc192::new()),
        Arc::new(Hqc256::new()),
    ];
    #[cfg(feature = "frodo")]
    let frodo: Arc<dyn Scheme> = Arc::new(Frodo640Shake);
    #[cfg(feature = "sntrup761")]
    let sntrup761: Arc<dyn Scheme> = Arc::new(Sntrup761);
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

    // In the order of Go's registry.
    let mut schemes = vec![
        x25519.clone(),
        x448.clone(),
        mlkem512.clone(),
        mlkem768.clone(),
        mlkem1024.clone(),
    ];
    #[cfg(feature = "sntrup761")]
    schemes.push(sntrup761.clone());
    schemes.extend([hqc128.clone(), hqc192.clone(), hqc256.clone()]);
    #[cfg(feature = "frodo")]
    schemes.push(frodo.clone());
    #[cfg(feature = "mceliece")]
    schemes.extend(mceliece.clone());
    schemes.extend([
        Arc::new(XWing),
        combiner("Kyber768-X25519", [x25519.clone(), Arc::new(Kyber768)]),
        combiner("MLKEM512-X25519", [x25519.clone(), mlkem512]),
        combiner("MLKEM768-X25519", [x25519.clone(), mlkem768.clone()]),
        combiner("MLKEM1024-X25519", [x25519.clone(), mlkem1024.clone()]),
        combiner("MLKEM1024-X448", [x448.clone(), mlkem1024.clone()]),
        combiner("HQC-128-X25519", [x25519.clone(), hqc128.clone()]),
        combiner(
            "MLKEM768-X448-HQC",
            [mlkem768.clone(), x448.clone(), hqc192.clone()],
        ),
        combiner(
            "MLKEM1024-X448-HQC",
            [mlkem1024.clone(), x448.clone(), hqc256.clone()],
        ),
    ]);
    #[cfg(feature = "mceliece")]
    schemes.extend([
        combiner(
            "MLKEM768-X448-mceliece348864",
            [mlkem768.clone(), x448.clone(), mceliece[0].clone()],
        ),
        combiner(
            "MLKEM1024-X448-mceliece348864",
            [mlkem1024.clone(), x448.clone(), mceliece[0].clone()],
        ),
    ]);
    schemes.extend([
        combiner("HQC-192-X25519", [x25519.clone(), hqc192]),
        combiner("HQC-256-X25519", [x25519.clone(), hqc256.clone()]),
        combiner("HQC-256-X448", [x448.clone(), hqc256]),
        combiner(
            "MLKEM768-X25519-HQC",
            [mlkem768.clone(), x25519.clone(), hqc128],
        ),
    ]);
    #[cfg(feature = "frodo")]
    schemes.push(combiner("FrodoKEM-640-SHAKE-X448", [x448.clone(), frodo]));
    #[cfg(feature = "sntrup761")]
    schemes.extend([
        combiner("sntrup761-X25519", [x25519.clone(), sntrup761.clone()]),
        combiner("sntrup761-X448", [x448.clone(), sntrup761]),
    ]);
    #[cfg(feature = "mceliece")]
    {
        for m in &mceliece {
            let name = format!("{}-X25519", m.name());
            schemes.push(combiner(&name, [x25519.clone(), m.clone()]));
        }
        schemes.push(combiner(
            "MLKEM768-mceliece348864-X25519",
            [x25519.clone(), mlkem768, mceliece[0].clone()],
        ));
    }
    #[cfg(feature = "ctidh")]
    schemes.extend(ctidh());
    #[cfg(all(feature = "ctidh", feature = "mceliece"))]
    schemes.push(combiner(
        "MLKEM1024-X448-CTIDH1024-mceliece348864",
        [
            mlkem1024,
            x448,
            Arc::new(NikeKem::new(Arc::new(crate::nike::ctidh1024::Ctidh1024))),
            mceliece[0].clone(),
        ],
    ));
    #[cfg(all(feature = "ctidh", feature = "sntrup761"))]
    schemes.extend(x448_ctidh1024_sntrup761_hqc());
    #[cfg(feature = "frodo")]
    schemes.extend(frodo_976_1344());
    schemes
}

/// The CTIDH NIKEs as KEMs, and Go's two-leg KEM hybrids of them.
#[cfg(feature = "ctidh")]
fn ctidh() -> Vec<Arc<dyn Scheme>> {
    use crate::nike::ctidh1024::Ctidh1024;

    let kem = |nike: Arc<dyn nike::Scheme>| -> Arc<dyn Scheme> { Arc::new(NikeKem::new(nike)) };
    let ctidh1024 = kem(Arc::new(Ctidh1024));
    #[cfg(feature = "ctidh512")]
    let ctidh512 = kem(Arc::new(crate::nike::ctidh512::Ctidh512));
    vec![
        #[cfg(feature = "ctidh511")]
        kem(Arc::new(crate::nike::ctidh511::Ctidh511)),
        #[cfg(feature = "ctidh512")]
        ctidh512.clone(),
        ctidh1024.clone(),
        #[cfg(feature = "ctidh2048")]
        kem(Arc::new(crate::nike::ctidh2048::Ctidh2048)),
        #[cfg(feature = "ctidh512")]
        combiner("CTIDH512-X25519", [ctidh512, kem(Arc::new(X25519))]),
        combiner("CTIDH1024-X448", [ctidh1024, kem(Arc::new(X448))]),
    ]
}

/// Go's four-leg hybrids of X448, CTIDH-1024, sntrup761 and each HQC level.
#[cfg(all(feature = "ctidh", feature = "sntrup761"))]
fn x448_ctidh1024_sntrup761_hqc() -> [Arc<dyn Scheme>; 3] {
    use crate::nike::ctidh1024::Ctidh1024;

    let x448: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X448)));
    let ctidh1024: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(Ctidh1024)));
    let sntrup761: Arc<dyn Scheme> = Arc::new(Sntrup761);
    let hybrid = |name: &str, hqc: Arc<dyn Scheme>| {
        combiner(
            name,
            [x448.clone(), ctidh1024.clone(), sntrup761.clone(), hqc],
        )
    };
    [
        hybrid("X448-CTIDH1024-sntrup761-HQC128", Arc::new(Hqc128::new())),
        hybrid("X448-CTIDH1024-sntrup761-HQC192", Arc::new(Hqc192::new())),
        hybrid("X448-CTIDH1024-sntrup761-HQC256", Arc::new(Hqc256::new())),
    ]
}

/// FrodoKEM-976-SHAKE and -1344-SHAKE, which Go registers after everything
/// above, with their X448 hybrids and MLKEM1024-X448-FrodoKEM-1344-SHAKE.
#[cfg(feature = "frodo")]
fn frodo_976_1344() -> [Arc<dyn Scheme>; 5] {
    use super::frodo::{Frodo976Shake, Frodo1344Shake};

    let x448: Arc<dyn Scheme> = Arc::new(NikeKem::new(Arc::new(X448)));
    let frodo976: Arc<dyn Scheme> = Arc::new(Frodo976Shake);
    let frodo1344: Arc<dyn Scheme> = Arc::new(Frodo1344Shake);
    [
        frodo976.clone(),
        frodo1344.clone(),
        combiner("FrodoKEM-976-SHAKE-X448", [x448.clone(), frodo976]),
        combiner(
            "FrodoKEM-1344-SHAKE-X448",
            [x448.clone(), frodo1344.clone()],
        ),
        combiner(
            "MLKEM1024-X448-FrodoKEM-1344-SHAKE",
            [Arc::new(MlKem1024::new()), x448, frodo1344],
        ),
    ]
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
