mod common;

use hpqc::{kem, nike};
use serde_json::Value;

fn size(entry: &Value, field: &str) -> usize {
    entry[field]
        .as_u64()
        .unwrap_or_else(|| panic!("missing {field}"))
        .try_into()
        .unwrap()
}

/// The KEM registry is Go's, in Go's order, with the same sizes.
#[test]
fn kem_registry_matches_go() {
    let Some(v) = common::load("testvectors/kem/registry.json") else {
        return;
    };
    let go: Vec<&Value> = common::cases(&v)
        .iter()
        .filter(|e| !common::MISSING_KEMS.contains(&common::str(e, "name")))
        .collect();
    let names: Vec<&str> = kem::schemes::all().iter().map(|s| s.name()).collect();
    let go_names: Vec<&str> = go.iter().map(|e| common::str(e, "name")).collect();
    assert_eq!(names, go_names);
    for (scheme, e) in kem::schemes::all().iter().zip(go) {
        let name = scheme.name();
        assert_eq!(
            scheme.public_key_size(),
            size(e, "public_key_size"),
            "{name}"
        );
        assert_eq!(
            scheme.private_key_size(),
            size(e, "private_key_size"),
            "{name}"
        );
        assert_eq!(
            scheme.ciphertext_size(),
            size(e, "ciphertext_size"),
            "{name}"
        );
        assert_eq!(
            scheme.shared_secret_size(),
            size(e, "shared_secret_size"),
            "{name}"
        );
        assert_eq!(scheme.seed_size(), size(e, "seed_size"), "{name}");
    }
    for name in common::MISSING_KEMS {
        assert!(kem::schemes::by_name(name).is_none(), "{name}");
    }
}

/// The NIKE registry is Go's, in Go's order, with the same sizes.
#[test]
fn nike_registry_matches_go() {
    let Some(v) = common::load("testvectors/nike/registry.json") else {
        return;
    };
    let go = common::cases(&v);
    let names: Vec<&str> = nike::schemes::all().iter().map(|s| s.name()).collect();
    let go_names: Vec<&str> = go.iter().map(|e| common::str(e, "name")).collect();
    assert_eq!(names, go_names);
    for (scheme, e) in nike::schemes::all().iter().zip(go) {
        let name = scheme.name();
        assert_eq!(
            scheme.public_key_size(),
            size(e, "public_key_size"),
            "{name}"
        );
        assert_eq!(
            scheme.private_key_size(),
            size(e, "private_key_size"),
            "{name}"
        );
    }
}
