//! The registry of named password KDFs.

use alloc::sync::Arc;

use once_cell::race::OnceBox;

use super::{Argon2id, Scheme};
use crate::prelude::*;

static SCHEMES: OnceBox<Vec<Arc<dyn Scheme>>> = OnceBox::new();

fn build() -> Vec<Arc<dyn Scheme>> {
    vec![Arc::new(Argon2id)]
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
    use alloc::string::ToString;

    use super::super::Params;
    use super::*;

    fn small() -> Params {
        Params::parse("m=32,t=3,p=4").unwrap()
    }

    #[test]
    fn lookup_ignores_case() {
        assert_eq!(by_name("argon2ID").unwrap().name(), "Argon2id");
        assert!(by_name("scrypt").is_none());
    }

    #[test]
    fn argon2id_profiles() {
        let kdf = by_name("Argon2id").unwrap();
        assert_eq!(kdf.default_params().to_string(), "m=2097152,t=1,p=4");
        assert_eq!(kdf.memory_size(&kdf.default_params()).unwrap(), 2 << 30);
        let low = kdf.profile("rfc9106-low-memory").unwrap();
        assert_eq!(low.to_string(), "m=65536,t=3,p=4");
        assert_eq!(kdf.memory_size(&low).unwrap(), 64 << 20);
        for name in kdf.profiles() {
            kdf.check_params(&kdf.profile(name).unwrap()).unwrap();
        }
        assert!(kdf.profile("fast").is_none());
    }

    #[test]
    fn argon2id_rejects_bad_input() {
        let kdf = by_name("Argon2id").unwrap();
        let salt = [7u8; 16];
        let mut out = [0u8; 32];
        for bad in [
            "m=32,t=3",
            "t=3,m=32,p=4",
            "m=32,t=3,p=4,x=1",
            "m=7,t=1,p=1",
            "m=32,t=0,p=4",
            "m=32,t=1,p=0",
        ] {
            let params = Params::parse(bad).unwrap();
            assert!(kdf.check_params(&params).is_err(), "{bad}");
            assert!(
                kdf.derive(b"pw", &salt, &params, &mut out).is_err(),
                "{bad}"
            );
        }
        assert!(kdf.derive(b"pw", &salt[..15], &small(), &mut out).is_err());
        assert!(kdf.derive(b"pw", &salt, &small(), &mut out[..3]).is_err());
    }

    #[test]
    fn argon2id_depends_on_every_input() {
        let kdf = by_name("Argon2id").unwrap();
        let derive = |pw: &[u8], salt: &[u8], params: &Params, len: usize| {
            let mut out = vec![0u8; len];
            kdf.derive(pw, salt, params, &mut out).unwrap();
            out
        };
        let base = derive(b"pw", &[1; 16], &small(), 32);
        assert_eq!(base, derive(b"pw", &[1; 16], &small(), 32));
        assert_ne!(base, derive(b"pW", &[1; 16], &small(), 32));
        assert_ne!(base, derive(b"pw", &[2; 16], &small(), 32));
        assert_ne!(
            base,
            derive(b"pw", &[1; 16], &Params::parse("m=32,t=4,p=4").unwrap(), 32)
        );
        assert_ne!(base[..16], derive(b"pw", &[1; 16], &small(), 16));
    }
}
