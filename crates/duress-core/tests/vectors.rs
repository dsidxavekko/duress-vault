//! Conformance with `test-vectors/v1`, the experimental `test-vectors/v2`, and `v1-python` and `v2-python` there: files
//! that this library did not write. The unlock check needs no special features and is what other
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

fn vectors_in(version: &str) -> Vec<(PathBuf, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors").join(version);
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
    let least = if version == "v2" { 8 } else { 4 };
    assert!(out.len() >= least, "test vectors missing in {}", dir.display());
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
    check_unlocks("v1", FILE_LEN, 1);
}

#[test]
fn v2_stored_files_unlock_as_recorded() {
    check_unlocks("v2", V2_FILE_LEN, 2);
    assert_eq!(V2_FILE_LEN, 16_929);
}

/// Files built by `reference/python/write_v1.py` from the specification alone.
#[test]
fn files_from_the_python_writer_unlock_as_recorded() {
    check_unlocks("v1-python", FILE_LEN, 1);
}

#[test]
fn files_from_the_python_writer_can_be_managed() {
    check_management("v1-python");
}

/// The same for `reference/python/write_v2.py`.
#[test]
fn v2_files_from_the_python_writer_unlock_as_recorded() {
    check_unlocks("v2-python", V2_FILE_LEN, 2);
}

#[test]
fn v2_files_from_the_python_writer_can_be_managed() {
    check_management("v2-python");
}

/// The files of a Python writer under management: the directory, the panic links and, in v2, the session change count
/// mean the same here.
fn check_management(folder: &str) {
    for (path, v) in vectors_in(folder) {
        let at = path.display();
        let device_secret = v["device_secret"].as_str().map(|h| <[u8; 32]>::try_from(hex::decode(h).unwrap()).unwrap());
        let open = || {
            let st = Arc::new(MemoryStorage::new());
            st.replace(Some(hex::decode(v["file"].as_str().unwrap()).unwrap()));
            Vault::new(
                st,
                VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
            )
        };
        let slots = v["slots"].as_array().unwrap();
        let of = |kind: &str| slots.iter().find(|s| s["kind"] == kind);
        let pin = |s: &Value| s["pin"].as_str().unwrap().as_bytes().to_vec();
        let real = of("primary").unwrap();

        let vault = open();
        if slots.iter().any(|s| s["damaged"] == true) {
            assert!(matches!(vault.open_admin(&pin(real)), Err(Error::Corrupt)), "{at}: the directory check");
            continue;
        }
        let mut admin = vault.open_admin(&pin(real)).unwrap();
        assert_eq!(hex::encode(admin.session().secret()), real["secret"].as_str().unwrap(), "{at}");
        let listed: Vec<Value> = admin
            .profiles()
            .unwrap()
            .iter()
            .map(|p| match p.kind {
                ProfileKind::Decoy => {
                    serde_json::json!({"index": p.id.to_raw(), "kind": "decoy", "secret": hex::encode(&admin.read_decoy(p.id).unwrap().secret)})
                }
                ProfileKind::Panic => {
                    serde_json::json!({"index": p.id.to_raw(), "kind": "panic", "opens": p.opens.unwrap().to_raw()})
                }
            })
            .collect();
        let expected: Vec<Value> = slots
            .iter()
            .filter(|s| s["kind"] != "primary")
            .map(|s| match s["kind"] == "decoy" {
                true => serde_json::json!({"index": s["index"], "kind": "decoy", "secret": s["secret"]}),
                false => serde_json::json!({"index": s["index"], "kind": "panic", "opens": s["opens"]}),
            })
            .collect();
        assert_eq!(listed, expected, "{at}");
        // A new PIN for the decoy re-points the panic slot, which only works if its key is where it is expected.
        let decoy = of("decoy").unwrap();
        let id = ProfileId::from_raw(decoy["index"].as_u64().unwrap() as u8);
        admin.change_pin(PinTarget::Profile(id), b"new decoy PIN").unwrap();
        admin.session_mut().save(Profile::new(b"saved".to_vec(), vec![])).unwrap();
        assert_eq!(vault.unlock(&pin(real)).unwrap().secret(), b"saved", "{at}");
        assert_eq!(hex::encode(vault.unlock(b"new decoy PIN").unwrap().secret()), decoy["secret"], "{at}");
        if let Some(panic) = of("panic") {
            assert!(vault.unlock(&pin(panic)).is_ok(), "{at}");
            assert!(matches!(vault.unlock(&pin(real)), Err(Error::InvalidPin)), "{at}: the panic PIN wiped");
        }

        // The stored count limits the changes a session may still make.
        let Some(used) = v["session_rotations"].as_u64() else { continue };
        let used = used.min(u64::from(MAX_SESSION_ROTATIONS));
        let mut session = open().unlock(&pin(decoy)).unwrap();
        for n in used..u64::from(MAX_SESSION_ROTATIONS) {
            session.change_pin(format!("change {n}").as_bytes()).unwrap();
        }
        assert!(matches!(session.change_pin(b"one more"), Err(Error::PinChangeLimit)), "{at}");
    }
}

/// The envelope-miss dummy payload key is a pure function of the candidate slot key (SPEC, experimental v2).
#[test]
fn v2_missed_envelope_dummy_key_matches() {
    for (path, v) in vectors_in("v2") {
        let m = &v["missed_envelope"];
        assert_eq!(m["info"], "duress/v2/missed-envelope", "{}", path.display());
        let slot_key = hex::decode(m["slot_key"].as_str().unwrap()).unwrap();
        let mut dummy = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, &slot_key).expand(b"duress/v2/missed-envelope", &mut dummy).unwrap();
        assert_eq!(hex::encode(dummy), m["dummy_key"].as_str().unwrap(), "{}", path.display());
    }
}

fn check_unlocks(version: &str, file_len: usize, format_version: u64) {
    for (path, v) in vectors_in(version) {
        let file = hex::decode(v["file"].as_str().unwrap()).unwrap();
        assert_eq!(file.len(), file_len, "{}", path.display());
        assert_eq!(v["format_version"].as_u64().unwrap_or(1), format_version, "{}", path.display());
        assert_eq!(u64::from(file[0]), format_version, "{}", path.display());
        let device_secret = v["device_secret"].as_str().map(|h| <[u8; 32]>::try_from(hex::decode(h).unwrap()).unwrap());
        let st = Arc::new(MemoryStorage::new());
        st.replace(Some(file));
        let vault = Vault::new(
            st,
            VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
        );
        for expected in v["unlocks"].as_array().unwrap() {
            let pin = expected["pin"].as_str().unwrap();
            let mut got = result(&vault, pin);
            if let Some(name) = expected.get("blob_name_db") {
                // Only a profile that opened has it, and none of these unlocks wipes that profile.
                got["blob_name_db"] = vault.unlock(pin.as_bytes()).unwrap().blob_name("db").into();
                assert_eq!(&got["blob_name_db"], name, "{} pin {pin}", path.display());
            }
            assert_eq!(&got, expected, "{} pin {pin}", path.display());
        }
    }
}

#[cfg(feature = "insecure-test-rng")]
#[test]
fn regeneration_is_byte_identical() {
    for (version, scenarios) in [("v1", common::vectors::scenarios()), ("v2", common::vectors::scenarios_v2())] {
        let stored = vectors_in(version);
        assert_eq!(stored.len(), scenarios.len());
        for ((path, v), s) in stored.iter().zip(&scenarios) {
            assert_eq!(&common::vectors::run(s), v, "{} changed: format or RNG order drifted", path.display());
        }
    }
}

/// A malformed panic slot must still wipe (SPEC §5 step 6): counted in writes, not only in results.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn malformed_panic_slot_wipes_in_one_write() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Default)]
    struct Counting {
        inner: MemoryStorage,
        stores: AtomicUsize,
    }
    impl Storage for Counting {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, b: &[u8]) -> std::io::Result<()> {
            self.stores.fetch_add(1, Ordering::SeqCst);
            self.inner.store(b)
        }
    }
    let kdf = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
    let st = Arc::new(Counting::default());
    let v = Vault::new(
        st.clone(),
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let mut a =
        v.create(CreateOptions { kdf, max_attempts: 0 }, b"482915", Profile::new(b"real".to_vec(), vec![])).unwrap();
    let d = a.add_decoy(b"1379", Profile::new(b"decoy".to_vec(), vec![])).unwrap();
    a.add_panic(b"0000", d, &[]).unwrap();
    drop(a);
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, None, b"0000", &[3, 0xff, 0xff, 0xff, 0xff])));
    let before = st.stores.load(Ordering::SeqCst);
    assert!(matches!(v.unlock(b"0000"), Err(Error::Corrupt)));
    assert_eq!(st.stores.load(Ordering::SeqCst) - before, 2, "counter write, then the wipe in the one final write");
    assert!(matches!(v.unlock(b"482915"), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(b"1379"), Err(Error::InvalidPin)));
}

/// A damaged panic slot (decrypts, does not decode) must not block managing the other profiles: it is listed
/// without `opens`, skipped when cleaning wipe lists, and can itself be removed. The one thing it blocks is
/// changing a decoy's PIN (`InUse`), since it might open that decoy and cannot be re-pointed.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn damaged_panic_slot_does_not_block_admin() {
    let kdf = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
    let st = Arc::new(MemoryStorage::default());
    let v = Vault::new(
        st.clone(),
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let mut a =
        v.create(CreateOptions { kdf, max_attempts: 0 }, b"482915", Profile::new(b"real".to_vec(), vec![])).unwrap();
    let da = a.add_decoy(b"1379", Profile::new(b"a".to_vec(), vec![])).unwrap();
    let db = a.add_decoy(b"2468", Profile::new(b"b".to_vec(), vec![])).unwrap();
    let damaged = a.add_panic(b"0000", da, &[db]).unwrap();
    drop(a);
    let file = st.snapshot().unwrap();
    st.replace(Some(testing::tamper_slot(&file, None, b"0000", &[3, 0xff, 0xff, 0xff, 0xff])));

    let secret = |pin: &[u8]| v.unlock(pin).map(|s| s.secret().to_vec());
    let mut a = v.open_admin(b"482915").unwrap();
    let list = a.profiles().unwrap();
    assert_eq!(list.len(), 3);
    let p = list.iter().find(|p| p.id == damaged).unwrap();
    assert_eq!((p.kind, p.opens), (ProfileKind::Panic, None));
    assert_eq!(list.iter().find(|p| p.id == da).unwrap().opens, None);

    // Whether the damaged slot opens a decoy is unknown, so no decoy's PIN can change until it is removed: the
    // panic PIN would keep the old key and then wipe and fail instead of opening the decoy. Nothing is written.
    let before = st.snapshot().unwrap();
    assert!(matches!(a.change_pin(PinTarget::Profile(db), b"8642"), Err(Error::InUse)));
    assert_eq!(st.snapshot().unwrap(), before, "a refused PIN change must not write");
    assert_eq!(secret(b"2468").unwrap(), b"b");
    assert!(matches!(secret(b"8642"), Err(Error::InvalidPin)));

    a.remove(db).unwrap(); // in the damaged slot's wipe list
    a.remove(da).unwrap(); // opened by the damaged slot
    a.remove(damaged).unwrap();
    assert!(a.profiles().unwrap().is_empty());
    drop(a);
    for pin in [&b"2468"[..], b"1379", b"0000"] {
        assert!(matches!(secret(pin), Err(Error::InvalidPin)));
    }
    assert_eq!(secret(b"482915").unwrap(), b"real");
}

/// Once the damaged panic slot is removed, the decoy's PIN can change again, and a working panic PIN that opens the
/// decoy is re-pointed: it still wipes and opens the decoy under its new PIN.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn decoy_pin_change_works_again_after_the_damaged_panic_slot_is_removed() {
    let kdf = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
    let st = Arc::new(MemoryStorage::default());
    let v = Vault::new(
        st.clone(),
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let mut a =
        v.create(CreateOptions { kdf, max_attempts: 0 }, b"482915", Profile::new(b"real".to_vec(), vec![])).unwrap();
    let d = a.add_decoy(b"1379", Profile::new(b"decoy".to_vec(), vec![])).unwrap();
    let damaged = a.add_panic(b"0000", d, &[]).unwrap();
    a.add_panic(b"5555", d, &[]).unwrap();
    drop(a);
    let file = st.snapshot().unwrap();
    st.replace(Some(testing::tamper_slot(&file, None, b"0000", &[3, 0xff, 0xff, 0xff, 0xff])));

    let mut a = v.open_admin(b"482915").unwrap();
    assert!(matches!(a.change_pin(PinTarget::Profile(d), b"2468"), Err(Error::InUse)));
    a.remove(damaged).unwrap();
    a.change_pin(PinTarget::Profile(d), b"2468").unwrap();
    drop(a);

    let secret = |pin: &[u8]| v.unlock(pin).map(|s| s.secret().to_vec());
    assert!(matches!(secret(b"1379"), Err(Error::InvalidPin)));
    assert_eq!(secret(b"2468").unwrap(), b"decoy");
    assert_eq!(secret(b"5555").unwrap(), b"decoy", "the working panic PIN was re-pointed to the new decoy key");
    assert!(matches!(secret(b"482915"), Err(Error::InvalidPin)), "and it still wiped the real profile");
}
