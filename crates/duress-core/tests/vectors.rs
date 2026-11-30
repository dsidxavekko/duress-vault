//! Conformance with `test-vectors/v1`. The unlock check needs no special features and is what other
//! implementations should replicate; the regeneration check runs with `--features insecure-test-rng`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use duress_core::*;
use serde_json::Value;

#[cfg(feature = "insecure-test-rng")]
#[allow(dead_code)]
mod common {
    pub mod vectors;
}

fn vectors() -> Vec<(PathBuf, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    let mut out: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let v = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            (p, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(out.len() >= 4, "test vectors missing in {}", dir.display());
    out
}

fn result(v: &Vault, pin: &str) -> Value {
    match v.unlock(pin.as_bytes()) {
        Ok(s) => {
            serde_json::json!({"pin": pin, "result": "ok", "secret": hex::encode(s.secret()), "settings": hex::encode(s.settings())})
        }
        Err(Error::InvalidPin) => serde_json::json!({"pin": pin, "result": "invalid_pin"}),
        Err(Error::Corrupt) => serde_json::json!({"pin": pin, "result": "corrupt"}),
        Err(e) => panic!("unexpected error for {pin}: {e}"),
    }
}

#[test]
fn stored_files_unlock_as_recorded() {
    for (path, v) in vectors() {
        let file = hex::decode(v["file"].as_str().unwrap()).unwrap();
        assert_eq!(file.len(), FILE_LEN, "{}", path.display());
        let device_secret = v["device_secret"].as_str().map(|h| <[u8; 32]>::try_from(hex::decode(h).unwrap()).unwrap());
        let st = Arc::new(MemoryStorage::new());
        st.replace(Some(file));
        let vault = Vault::new(st, VaultOptions { device_secret, min_unlock_duration: Duration::ZERO });
        for expected in v["unlocks"].as_array().unwrap() {
            let pin = expected["pin"].as_str().unwrap();
            assert_eq!(&result(&vault, pin), expected, "{} pin {pin}", path.display());
        }
    }
}

#[cfg(feature = "insecure-test-rng")]
#[test]
fn regeneration_is_byte_identical() {
    let stored = vectors();
    let scenarios = common::vectors::scenarios();
    assert_eq!(stored.len(), scenarios.len());
    for ((path, v), s) in stored.iter().zip(&scenarios) {
        assert_eq!(&common::vectors::run(s), v, "{} changed: format or RNG order drifted", path.display());
    }
}
