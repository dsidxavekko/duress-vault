//! Promises of the public API: documented defaults and limits, the minimum unlock time, known answers.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"111111";
const DECOY: &[u8] = b"222222";
const PANIC: &[u8] = b"000000";
const KDF: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };

fn options(min: Duration) -> VaultOptions {
    VaultOptions { device_secret: None, min_unlock_duration: min, allow_without_device_secret: true }
}

fn profile(s: &str) -> Profile {
    Profile::new(s.as_bytes().to_vec(), vec![])
}

fn create(vault: &Vault) -> Admin {
    vault.create(CreateOptions { kdf: KDF, max_attempts: 0 }, PRIMARY, profile("real")).unwrap()
}

/// The values an application gets when it configures nothing, and the limits the format promises (SPEC §2, §4, §5).
#[test]
fn defaults_and_limits_are_the_documented_ones() {
    let o = VaultOptions::default();
    assert_eq!(o.min_unlock_duration, Duration::from_millis(750));
    assert!(!o.allow_without_device_secret);
    assert!(o.device_secret.is_none());
    assert_eq!(KdfParams::default(), KdfParams { m_cost_kib: 65536, t_cost: 3, p_cost: 1 });
    assert_eq!((KdfParams::MAX_M_COST_KIB, KdfParams::MAX_T_COST, KdfParams::MAX_P_COST), (262_144, 8, 4));
    assert_eq!(CreateOptions::default().max_attempts, 0);
    assert_eq!((FILE_LEN, SLOT_COUNT, MAX_PROFILE_DATA_LEN), (16_637, 4, 3948));
}

/// SPEC §4: both ends of every KDF bound, as literals. The accepted extremes are cheap (small memory).
#[test]
fn kdf_bounds_are_inclusive_and_nothing_beyond_them_is_accepted() {
    let try_create = |m_cost_kib, t_cost, p_cost| {
        let vault = Vault::new(MemoryStorage::new(), options(Duration::ZERO));
        let kdf = KdfParams { m_cost_kib, t_cost, p_cost };
        vault.create(CreateOptions { kdf, max_attempts: 0 }, PRIMARY, profile("real")).map(drop)
    };
    for (m, t, p) in [(8, 1, 1), (8, 8, 1), (32, 1, 4), (32, 8, 4)] {
        assert!(try_create(m, t, p).is_ok(), "{m} {t} {p}");
    }
    for (m, t, p) in [(8, 0, 1), (8, 9, 1), (8, 1, 0), (7, 1, 1), (31, 1, 4), (40, 1, 5), (262_145, 1, 1), (0, 1, 1)] {
        assert!(matches!(try_create(m, t, p), Err(Error::InvalidArgument(_))), "{m} {t} {p}");
    }
}

/// `create` with an empty PIN would make a vault that no unlock can open.
#[test]
fn create_refuses_an_empty_pin_and_stores_nothing() {
    let storage = Arc::new(MemoryStorage::new());
    let vault = Vault::new(storage.clone(), options(Duration::ZERO));
    let r = vault.create(CreateOptions { kdf: KDF, max_attempts: 0 }, b"", profile("real"));
    assert!(matches!(r, Err(Error::InvalidArgument(_))));
    assert!(storage.snapshot().is_none(), "a vault without a usable PIN was stored");
}

/// R11: `open_admin` takes at least `min_unlock_duration` for every outcome, like `unlock`.
#[test]
fn open_admin_is_padded_for_every_outcome() {
    let min = Duration::from_millis(200);
    let vault = Vault::new(MemoryStorage::new(), options(min));
    let mut admin = create(&vault);
    let decoy = admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.add_panic(PANIC, decoy, &[]).unwrap();
    for pin in [PRIMARY, DECOY, b"999999", PANIC] {
        let start = Instant::now();
        let _ = vault.open_admin(pin);
        assert!(start.elapsed() >= min, "{pin:?} returned after {:?}", start.elapsed());
    }
}

/// R11: the minimum is a floor, not an addition. The work here takes longer than the minimum, so nothing is added.
/// Noise only makes a run longer, so the fastest of several counts.
#[test]
fn the_minimum_duration_is_a_floor() {
    struct Slow(MemoryStorage, Duration);
    impl Storage for Slow {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.0.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            std::thread::sleep(self.1);
            self.0.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StorageLock> {
            self.0.lock()
        }
    }
    let vault = Vault::new(Slow(MemoryStorage::new(), Duration::from_millis(150)), options(Duration::from_millis(300)));
    create(&vault);
    let fastest = (0..5)
        .map(|_| {
            let start = Instant::now();
            vault.unlock(PRIMARY).unwrap();
            start.elapsed()
        })
        .min()
        .unwrap();
    assert!(fastest < Duration::from_millis(550), "two writes of 150 ms and a floor of 300 ms took {fastest:?}");
}

/// SPEC §8, with values computed independently from `test-vectors/v1/01-primary-only.json`: changing a label would
/// make every SDK file an application already wrote unreachable.
#[test]
fn blob_key_and_name_known_answers() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1/01-primary-only.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let storage = Arc::new(MemoryStorage::new());
    storage.replace(Some(hex::decode(v["file"].as_str().unwrap()).unwrap()));
    let pin = v["unlocks"][0]["pin"].as_str().unwrap().as_bytes();
    let s = Vault::new(storage, options(Duration::ZERO)).unlock(pin).unwrap();
    assert_eq!(hex::encode(s.storage_key()), "32bb6714148eeb62afd86cb4f5eb8ec735a585834e979fd29c301ee54517f22d");
    assert_eq!(hex::encode(&s.blob_key()[..]), "cb424f0e83336e591796ccc6ca303e880fbbe4bfb06458335d86a628b4a26b41");
    assert_eq!(s.blob_name("bdk.sqlite"), "f4de752aae28c8783cc2c305e9b6b0bb");
}

/// BIP-85 from a seed, the only entry point the mobile bindings have. Values computed independently with HMAC-SHA-512.
#[cfg(feature = "bip85")]
#[test]
fn bip85_from_seed_known_answers() {
    use duress_core::bip85::derive_bip39_from_seed;
    let seed: Vec<u8> = (0..64).collect();
    for (words, index, expected) in [
        (12, 0, "bleak cruise sword junior lava that goose move crucial bracket grab strike"),
        (12, 1, "upset kid auto tennis letter trust acid wedding awful quick ripple purity"),
        (
            24,
            1001,
            "zoo soul tag palm embody fatal insect fault castle sell suffer vendor ghost sponsor discover \
             culture order find upon cereal coach nasty negative prison",
        ),
    ] {
        assert_eq!(*derive_bip39_from_seed(&seed, words, index).unwrap(), expected);
    }
    for len in [0, 16, 32, 63, 65] {
        assert!(derive_bip39_from_seed(&vec![1; len], 12, 0).is_err(), "a seed of {len} bytes");
    }
}

/// A documented limit, not a goal (SPEC §9): nothing outside the file records that a newer version existed, so an older
/// copy undoes a panic, an auto-wipe and the count. If this test fails, the limit is gone and the documents must change.
#[test]
fn an_older_copy_of_the_file_undoes_a_wipe() {
    let storage = Arc::new(MemoryStorage::new());
    let with_secret = VaultOptions {
        device_secret: Some([7; 32]),
        min_unlock_duration: Duration::ZERO,
        allow_without_device_secret: false,
    };
    let vault = Vault::new(storage.clone(), with_secret);
    let mut admin = vault.create(CreateOptions { kdf: KDF, max_attempts: 2 }, PRIMARY, profile("real")).unwrap();
    let decoy = admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.add_panic(PANIC, decoy, &[]).unwrap();
    let copy = storage.snapshot();

    assert_eq!(vault.unlock(PANIC).unwrap().secret(), b"decoy");
    assert!(matches!(vault.unlock(PRIMARY), Err(Error::InvalidPin)));
    storage.replace(copy.clone());
    assert_eq!(vault.unlock(PRIMARY).unwrap().secret(), b"real");

    for _ in 0..2 {
        assert!(matches!(vault.unlock(b"999999"), Err(Error::InvalidPin)));
    }
    assert!(matches!(vault.unlock(PRIMARY), Err(Error::InvalidPin)), "auto-wiped");
    storage.replace(copy);
    assert!(matches!(vault.unlock(b"999999"), Err(Error::InvalidPin)));
    assert_eq!(vault.unlock(PRIMARY).unwrap().secret(), b"real", "the count went back as well");
}

/// The name comes from a random key, not from the profile: two vaults with the same wallet have different file names.
#[test]
fn blob_names_differ_between_vaults_with_the_same_profile() {
    let name = || create(&Vault::new(MemoryStorage::new(), options(Duration::ZERO))).session().blob_name("bdk.sqlite");
    assert_ne!(name(), name());
}
