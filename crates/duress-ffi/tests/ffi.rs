//! The FFI layer called from Rust: argument conversion, error mapping and every exported method. The bindings'
//! own tests (Python, Kotlin, Dart) cover the same calls through the foreign side; this suite keeps the wrapper
//! checked by `cargo test` alone.

use std::sync::{Arc, Mutex};

use duress_ffi::*;

const FAST: fn() -> CreateConfig =
    || CreateConfig { kdf: KdfConfig { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };

fn cfg() -> VaultConfig {
    VaultConfig { device_secret: None, min_unlock_ms: 0, allow_without_device_secret: true }
}

fn prof(s: &str) -> Profile {
    Profile { secret: s.as_bytes().to_vec(), settings: b"{}".to_vec() }
}

#[derive(Default)]
struct MemStorage {
    data: Mutex<Option<Vec<u8>>>,
    fail: Mutex<bool>,
}

impl VaultStorage for MemStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.data.lock().unwrap().clone())
    }

    fn store(&self, bytes: Vec<u8>) -> Result<(), StorageError> {
        if *self.fail.lock().unwrap() {
            return Err(StorageError::Failed { msg: "disk full".into() });
        }
        *self.data.lock().unwrap() = Some(bytes);
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        *self.data.lock().unwrap() = None;
        Ok(())
    }
}

/// A vault with a real profile (PIN 482915), a decoy (1379) and a panic PIN (0000) that opens the decoy.
fn setup() -> (Arc<MemStorage>, Arc<Vault>, u32, u32) {
    let st = Arc::new(MemStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    assert!(!v.is_initialized().unwrap());
    let admin = v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    let decoy = admin.add_decoy(b"1379".to_vec(), prof("decoy")).unwrap();
    let panic = admin.add_panic(b"0000".to_vec(), decoy, vec![]).unwrap();
    assert!(v.is_initialized().unwrap());
    (st, v, decoy, panic)
}

fn secret(v: &Vault, pin: &[u8]) -> Result<Vec<u8>, DuressError> {
    v.unlock(pin.to_vec()).map(|s| s.profile().unwrap().secret)
}

#[test]
fn every_pin_opens_its_profile_and_panic_wipes_the_real_one() {
    let (_, v, _, _) = setup();
    assert_eq!(secret(&v, b"482915").unwrap(), b"real");
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy");
    assert!(matches!(secret(&v, b"9999"), Err(DuressError::InvalidPin)));
    assert_eq!(secret(&v, b"0000").unwrap(), b"decoy");
    assert!(matches!(secret(&v, b"482915"), Err(DuressError::InvalidPin)));
}

#[test]
fn session_methods_round_trip() {
    let (_, v, _, _) = setup();
    let s = v.unlock(b"1379".to_vec()).unwrap();
    assert_eq!(s.storage_key().unwrap().len(), 32);
    assert_eq!(s.blob_key().unwrap().len(), 32);
    let name = s.blob_name("wallet.db".into()).unwrap();
    assert!(!name.is_empty() && !name.contains("wallet"));
    s.set_settings(b"{\"fiat\":\"EUR\"}".to_vec()).unwrap();
    assert_eq!(s.profile().unwrap().settings, b"{\"fiat\":\"EUR\"}");
    s.save(prof("decoy-2")).unwrap();
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy-2");
    let too_big = Profile { secret: vec![0; max_profile_data_len() as usize + 1], settings: vec![] };
    assert!(matches!(s.save(too_big), Err(DuressError::ProfileTooLarge { .. })));
}

#[test]
fn conditional_save_reports_a_conflict_and_refreshes_the_session() {
    let (_, v, _, _) = setup();
    let stale = v.unlock(b"1379".to_vec()).unwrap();
    v.unlock(b"1379".to_vec()).unwrap().set_settings(b"other".to_vec()).unwrap();
    assert!(!stale.save_if_unchanged(prof("lost")).unwrap());
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy");
    assert_eq!(stale.profile().unwrap().settings, b"other");
    assert!(stale.save_if_unchanged(prof("merged")).unwrap());
    assert_eq!(secret(&v, b"1379").unwrap(), b"merged");

    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    v.unlock(b"482915".to_vec()).unwrap().save(prof("elsewhere")).unwrap();
    assert!(!admin.save_if_unchanged(prof("lost")).unwrap());
    assert_eq!(admin.profile().unwrap().secret, b"elsewhere");
    assert!(admin.save_if_unchanged(prof("real-2")).unwrap());
    assert_eq!(secret(&v, b"482915").unwrap(), b"real-2");

    stale.wipe();
    assert!(matches!(stale.save_if_unchanged(prof("x")), Err(DuressError::Wiped)));
}

#[test]
fn admin_manages_profiles() {
    let (_, v, decoy, panic) = setup();
    assert!(matches!(v.open_admin(b"1379".to_vec()), Err(DuressError::InvalidPin)));
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    assert_eq!(admin.profile().unwrap().secret, b"real");
    assert_eq!(admin.blob_key().unwrap().len(), 32);
    assert!(!admin.blob_name("wallet.db".into()).unwrap().is_empty());

    let infos = admin.profiles().unwrap();
    assert_eq!(infos.len(), 2);
    let d = infos.iter().find(|i| i.id == decoy).unwrap();
    assert_eq!((d.kind, d.opens), (ProfileKind::Decoy, None));
    let p = infos.iter().find(|i| i.id == panic).unwrap();
    assert_eq!((p.kind, p.opens), (ProfileKind::Panic, Some(decoy)));

    assert_eq!(admin.read_decoy(decoy).unwrap().secret, b"decoy");
    admin.update_decoy(decoy, prof("decoy-b")).unwrap();
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy-b");
    assert!(matches!(admin.read_decoy(panic), Err(DuressError::InvalidArgument { .. })));
    assert!(matches!(admin.read_decoy(7), Err(DuressError::UnknownProfile)));
    // Profile ids are one byte: anything larger is unknown, not truncated.
    assert!(matches!(admin.read_decoy(256 + decoy), Err(DuressError::UnknownProfile)));
    assert!(matches!(admin.add_panic(b"5555".to_vec(), decoy, vec![300]), Err(DuressError::UnknownProfile)));
    assert!(matches!(admin.add_decoy(b"1379".to_vec(), prof("x")), Err(DuressError::PinInUse)));

    admin.change_profile_pin(decoy, b"2468".to_vec()).unwrap();
    assert_eq!(secret(&v, b"2468").unwrap(), b"decoy-b");
    admin.change_primary_pin(b"135790".to_vec()).unwrap();
    assert_eq!(secret(&v, b"135790").unwrap(), b"real");
    admin.save(prof("real-2")).unwrap();
    assert_eq!(secret(&v, b"135790").unwrap(), b"real-2");
    admin.set_max_attempts(5).unwrap();

    admin.remove(panic).unwrap();
    admin.remove(decoy).unwrap();
    assert!(admin.profiles().unwrap().is_empty());
    assert!(matches!(secret(&v, b"2468"), Err(DuressError::InvalidPin)));
}

#[test]
fn vault_slots_run_out() {
    let (_, v, _, _) = setup();
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    admin.add_decoy(b"1111".to_vec(), prof("d2")).unwrap();
    assert!(matches!(admin.add_decoy(b"2222".to_vec(), prof("d3")), Err(DuressError::NoFreeSlot)));
}

#[test]
fn errors_from_storage_and_arguments_are_mapped() {
    let (st, v, _, _) = setup();
    *st.fail.lock().unwrap() = true;
    match v.unlock(b"482915".to_vec()) {
        Err(DuressError::Io { msg }) => assert!(msg.contains("disk full"), "{msg}"),
        other => panic!("expected Io, got {:?}", other.err()),
    }
    *st.fail.lock().unwrap() = false;

    // A second create on an existing vault.
    assert!(matches!(v.create(FAST(), b"111111".to_vec(), prof("x")), Err(DuressError::AlreadyInitialized)));

    // Damaged file.
    let mut bytes = st.data.lock().unwrap().clone().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    *st.data.lock().unwrap() = Some(bytes);
    assert!(matches!(v.unlock(b"482915".to_vec()), Err(DuressError::Corrupt)));

    // Empty storage.
    let empty = Vault::with_storage(Arc::new(MemStorage::default()), cfg()).unwrap();
    assert!(matches!(empty.unlock(b"482915".to_vec()), Err(DuressError::NotInitialized)));
    assert!(matches!(empty.unlock(Vec::new()), Err(DuressError::InvalidArgument { .. })));

    // Bad KDF parameters and a device secret of the wrong length.
    let bad_kdf = CreateConfig { kdf: KdfConfig { m_cost_kib: 1, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
    assert!(matches!(empty.create(bad_kdf, b"111111".to_vec(), prof("x")), Err(DuressError::InvalidArgument { .. })));
    let short = VaultConfig { device_secret: Some(vec![1; 31]), min_unlock_ms: 0, allow_without_device_secret: false };
    assert!(matches!(
        Vault::with_storage(Arc::new(MemStorage::default()), short),
        Err(DuressError::InvalidArgument { .. })
    ));

    // Every error has a message.
    for e in [
        DuressError::InvalidPin,
        DuressError::NotInitialized,
        DuressError::InUse,
        DuressError::Kdf,
        DuressError::ProfileTooLarge { max: 1 },
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn file_vault_and_device_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.bin").to_string_lossy().into_owned();
    let with = |secret: u8| VaultConfig {
        device_secret: Some(vec![secret; 32]),
        min_unlock_ms: 0,
        allow_without_device_secret: false,
    };

    let v = Vault::with_file(path.clone(), with(7)).unwrap();
    v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), vault_file_len());
    assert_eq!(secret(&v, b"482915").unwrap(), b"real");

    let other = Vault::with_file(path, with(8)).unwrap();
    assert!(matches!(secret(&other, b"482915"), Err(DuressError::Corrupt)));
}

/// `allow_without_device_secret` reaches the core: off, a vault without a device secret refuses decoys.
#[test]
fn decoys_need_a_device_secret_unless_allowed() {
    let strict = VaultConfig { device_secret: None, min_unlock_ms: 0, allow_without_device_secret: false };
    let v = Vault::with_storage(Arc::new(MemStorage::default()), strict).unwrap();
    let admin = v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    assert!(matches!(admin.add_decoy(b"1379".to_vec(), prof("decoy")), Err(DuressError::InvalidArgument { .. })));

    let with_d = VaultConfig { device_secret: Some(vec![7; 32]), min_unlock_ms: 0, allow_without_device_secret: false };
    let v = Vault::with_storage(Arc::new(MemStorage::default()), with_d).unwrap();
    let admin = v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    let d = admin.add_decoy(b"1379".to_vec(), prof("decoy")).unwrap();
    admin.add_panic(b"0000".to_vec(), d, vec![]).unwrap();
}

/// `wipe()` wipes the Rust side at once: every later call fails with `Wiped`, wiping twice is harmless, and the
/// vault itself keeps working.
#[test]
fn wiped_handles_refuse_every_call() {
    let (_, v, decoy, _) = setup();
    let s = v.unlock(b"1379".to_vec()).unwrap();
    s.wipe();
    s.wipe();
    assert!(matches!(s.profile(), Err(DuressError::Wiped)));
    assert!(matches!(s.storage_key(), Err(DuressError::Wiped)));
    assert!(matches!(s.blob_key(), Err(DuressError::Wiped)));
    assert!(matches!(s.blob_name("wallet.db".into()), Err(DuressError::Wiped)));
    assert!(matches!(s.save(prof("x")), Err(DuressError::Wiped)));
    assert!(matches!(s.set_settings(vec![]), Err(DuressError::Wiped)));
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy", "closing changes nothing in the file");

    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    admin.wipe();
    assert!(matches!(admin.profile(), Err(DuressError::Wiped)));
    assert!(matches!(admin.profiles(), Err(DuressError::Wiped)));
    assert!(matches!(admin.read_decoy(decoy), Err(DuressError::Wiped)));
    assert!(matches!(admin.remove(decoy), Err(DuressError::Wiped)));
    assert!(matches!(admin.add_decoy(b"5555".to_vec(), prof("x")), Err(DuressError::Wiped)));
    assert!(matches!(admin.set_max_attempts(3), Err(DuressError::Wiped)));
    assert!(!DuressError::Wiped.to_string().is_empty());
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy");
}

#[test]
fn mnemonic_bytes_match_the_string_and_heap_wiping_is_reported() {
    let seed = vec![0x42; 64];
    for words in [12, 18, 24] {
        let s = bip85_mnemonic_from_seed(seed.clone(), words, 1).unwrap();
        assert_eq!(bip85_mnemonic_bytes_from_seed(seed.clone(), words, 1).unwrap(), s.as_bytes());
    }
    assert!(matches!(bip85_mnemonic_bytes_from_seed(seed, 13, 0), Err(DuressError::InvalidArgument { .. })));
    assert_eq!(heap_wiping_enabled(), cfg!(feature = "wipe-alloc"));
}

#[test]
fn pin_rules_reach_the_bindings() {
    let pins = |p: &[&str]| p.iter().map(|x| x.as_bytes().to_vec()).collect::<Vec<_>>();
    assert_eq!(check_pins(pins(&["482915", "135791"]), pins(&["246802"])), []);
    let problem = |rule, blocking, panic, index| PinProblem { rule, blocking, panic, index };
    assert_eq!(
        check_pins(pins(&["4829157306", "123456"]), pins(&["246802", "482915", "123457", "2468", "246802"])),
        [
            problem(PinRule::Predictable, false, false, 1),
            problem(PinRule::PanicPrefix, true, true, 1),
            problem(PinRule::PanicTooClose, true, true, 2),
            problem(PinRule::TooShort, true, true, 3),
            problem(PinRule::Repeated, true, true, 4),
        ]
    );
}

#[test]
fn bip85_helpers() {
    let seed = vec![0x42; 64];
    let m = bip85_mnemonic_from_seed(seed.clone(), 12, 0).unwrap();
    assert_eq!(m.split(' ').count(), 12);
    assert_ne!(m, bip85_mnemonic_from_seed(seed.clone(), 12, 1).unwrap());
    assert_eq!(bip85_mnemonic_from_seed(seed.clone(), 24, 0).unwrap().split(' ').count(), 24);
    assert!(matches!(bip85_mnemonic_from_seed(seed, 13, 0), Err(DuressError::InvalidArgument { .. })));
    assert!(coldcard_decoy_index(12, 1).is_ok());
    assert!(matches!(coldcard_decoy_index(12, 0), Err(DuressError::InvalidArgument { .. })));
}

/// Separate `withStorage` vaults on one foreign storage (several `Vault` objects, threads or isolates) are
/// serialised inside the library, so no counted failed attempt is lost and auto-wipe fires on time.
#[test]
fn with_storage_vaults_count_every_attempt() {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 6;
    let st = Arc::new(MemStorage::default());
    let create = CreateConfig { max_attempts: (THREADS * PER_THREAD) as u32, ..FAST() };
    Vault::with_storage(st.clone(), cfg()).unwrap().create(create, b"482915".to_vec(), prof("real")).unwrap();
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let v = Vault::with_storage(st.clone(), cfg()).unwrap();
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    let pin = format!("9{t}{i:04}").into_bytes();
                    assert!(matches!(v.unlock(pin), Err(DuressError::InvalidPin)));
                }
            });
        }
    });
    let v = Vault::with_storage(st, cfg()).unwrap();
    assert!(matches!(secret(&v, b"482915"), Err(DuressError::InvalidPin)), "the last wrong PIN must auto-wipe");
}

/// The app's own storage in a plain file that two processes reach, written by replacing the file (atomic, as the
/// `VaultStorage` contract asks) but without any locking of its own.
struct SharedFile(std::path::PathBuf);

impl VaultStorage for SharedFile {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        match std::fs::read(&self.0) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StorageError::Failed { msg: e.to_string() }),
        }
    }

    fn store(&self, bytes: Vec<u8>) -> Result<(), StorageError> {
        let tmp = self.0.with_extension(format!("tmp{}", std::process::id()));
        std::fs::write(&tmp, bytes)
            .and_then(|()| std::fs::rename(&tmp, &self.0))
            .map_err(|e| StorageError::Failed { msg: e.to_string() })
    }

    fn delete(&self) -> Result<(), StorageError> {
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(StorageError::Failed { msg: e.to_string() }),
            _ => Ok(()),
        }
    }
}

const PROCESS_ATTEMPTS: usize = 20;

fn shared_vault(dir: &std::path::Path) -> Arc<Vault> {
    let storage = Arc::new(SharedFile(dir.join("c7")));
    let lock = dir.join("c7.lock").to_string_lossy().into_owned();
    Vault::with_storage_and_lock_file(storage, lock, cfg()).unwrap()
}

fn wrong_pins(v: &Vault, tag: u32) {
    for i in 0..PROCESS_ATTEMPTS {
        let pin = format!("9{tag}{i:04}").into_bytes();
        assert!(matches!(v.unlock(pin), Err(DuressError::InvalidPin)));
    }
}

/// One vault names a lock file and the other does not. Both are in this process, so neither may lose the other's count.
#[test]
fn vaults_with_and_without_a_lock_file_count_every_attempt() {
    const PER_THREAD: usize = 12;
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("c7.lock").to_string_lossy().into_owned();
    let st = Arc::new(MemStorage::default());
    let plain = Vault::with_storage(st.clone(), cfg()).unwrap();
    let locked = Vault::with_storage_and_lock_file(st, lock, cfg()).unwrap();
    let create = CreateConfig { max_attempts: (2 * PER_THREAD) as u32, ..FAST() };
    plain.create(create, b"482915".to_vec(), prof("real")).unwrap();
    std::thread::scope(|s| {
        for (tag, v) in [(1, &plain), (2, &locked)] {
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    let pin = format!("9{tag}{i:04}").into_bytes();
                    assert!(matches!(v.unlock(pin), Err(DuressError::InvalidPin)));
                }
            });
        }
    });
    assert!(matches!(secret(&plain, b"482915"), Err(DuressError::InvalidPin)), "the last wrong PIN must auto-wipe");
}

#[test]
fn a_file_vault_can_be_deleted_and_created_again() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_file(dir.path().join("c7").to_string_lossy().into_owned(), cfg()).unwrap();
    v.delete().unwrap();
    v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    v.delete().unwrap();
    assert!(!v.is_initialized().unwrap());
    v.create(FAST(), b"482915".to_vec(), prof("new")).unwrap();
    assert_eq!(secret(&v, b"482915").unwrap(), b"new");
}

/// Two processes on one foreign storage with a shared lock file count every failed attempt, so auto-wipe fires
/// exactly on time. Without the lock file (plain `with_storage`) they interleave read–change–write and lose
/// counted attempts.
#[test]
fn with_storage_and_lock_file_counts_attempts_across_processes() {
    use std::process::{Command, Stdio};
    if let Ok(dir) = std::env::var("DURESS_FFI_LOCK_CHILD") {
        wrong_pins(&shared_vault(std::path::Path::new(&dir)), 1);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let create = CreateConfig { max_attempts: (2 * PROCESS_ATTEMPTS) as u32, ..FAST() };
    shared_vault(dir.path()).create(create, b"482915".to_vec(), prof("real")).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["with_storage_and_lock_file_counts_attempts_across_processes", "--exact", "--test-threads=1"])
        .env("DURESS_FFI_LOCK_CHILD", dir.path())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wrong_pins(&shared_vault(dir.path()), 2);
    assert!(child.wait().unwrap().success());
    let v = shared_vault(dir.path());
    assert!(matches!(secret(&v, b"482915"), Err(DuressError::InvalidPin)), "the last wrong PIN must auto-wipe");
}

/// The lock file holds no data, and a symlink in its place is refused rather than followed.
#[test]
fn lock_file_is_empty_and_never_a_symlink() {
    let dir = tempfile::tempdir().unwrap();
    shared_vault(dir.path()).create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    assert_eq!(std::fs::metadata(dir.path().join("c7.lock")).unwrap().len(), 0);
    #[cfg(unix)]
    {
        let other = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), other.path().join("c7.lock")).unwrap();
        std::fs::copy(dir.path().join("c7"), other.path().join("c7")).unwrap();
        assert!(matches!(shared_vault(other.path()).unlock(b"482915".to_vec()), Err(DuressError::Io { .. })));
        assert!(!dir.path().join("elsewhere").exists());
    }
}

fn stored_len(st: &MemStorage) -> u64 {
    st.data.lock().unwrap().as_ref().unwrap().len() as u64
}

/// Experimental v2 through the wrapper: the primary session and the admin migrate the whole file, a decoy session
/// changes its own PIN and keeps its settings, blob key and blob names, and core errors map as for v1.
#[test]
fn v2_migration_and_session_pin_change() {
    assert_eq!((vault_file_len(), vault_v2_file_len()), (16_637, 16_929));
    let (st, v, _, _) = setup();
    assert_eq!(stored_len(&st), vault_file_len());

    let decoy = v.unlock(b"1379".to_vec()).unwrap();
    decoy.set_settings(b"{\"fiat\":\"EUR\"}".to_vec()).unwrap();
    let (key, name) = (decoy.blob_key().unwrap(), decoy.blob_name("wallet.db".into()).unwrap());
    assert!(decoy.upgrade_to_v2().is_err(), "only the primary migrates");
    assert!(decoy.change_pin(b"2468".to_vec()).is_err(), "v1 has no session PIN change");
    assert_eq!(stored_len(&st), vault_file_len());

    v.unlock(b"482915".to_vec()).unwrap().upgrade_to_v2().unwrap();
    assert_eq!(stored_len(&st), vault_v2_file_len());
    v.open_admin(b"482915".to_vec()).unwrap().upgrade_to_v2().unwrap(); // already v2: nothing to do
    assert_eq!(stored_len(&st), vault_v2_file_len());

    let decoy = v.unlock(b"1379".to_vec()).unwrap();
    for taken in [&b"482915"[..], b"0000", b"1379"] {
        assert!(matches!(decoy.change_pin(taken.to_vec()), Err(DuressError::PinInUse)));
    }
    decoy.change_pin(b"2468".to_vec()).unwrap();
    assert!(matches!(v.unlock(b"1379".to_vec()), Err(DuressError::InvalidPin)));
    let reopened = Vault::with_storage(st.clone(), cfg()).unwrap().unlock(b"2468".to_vec()).unwrap();
    let profile = reopened.profile().unwrap();
    assert_eq!((profile.secret, profile.settings), (b"decoy".to_vec(), b"{\"fiat\":\"EUR\"}".to_vec()));
    assert_eq!(reopened.blob_key().unwrap(), key);
    assert_eq!(reopened.blob_name("wallet.db".into()).unwrap(), name);

    let primary = v.unlock(b"482915".to_vec()).unwrap();
    primary.change_pin(b"135790".to_vec()).unwrap();
    assert!(matches!(v.open_admin(b"482915".to_vec()), Err(DuressError::InvalidPin)));
    assert_eq!(v.open_admin(b"135790".to_vec()).unwrap().profile().unwrap().secret, b"real");
    assert_eq!(secret(&v, b"0000").unwrap(), b"decoy"); // the panic PIN still opens the decoy and wipes the primary
    assert!(matches!(secret(&v, b"135790"), Err(DuressError::InvalidPin)));
}

#[test]
fn v2_session_pin_changes_are_limited_until_a_primary_unlock() {
    let st = Arc::new(MemStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    let create = CreateConfig { max_attempts: 3, ..FAST() };
    let admin = v.create(create, b"482915".to_vec(), prof("real")).unwrap();
    admin.add_decoy(b"1379".to_vec(), prof("decoy")).unwrap();
    v.unlock(b"482915".to_vec()).unwrap().upgrade_to_v2().unwrap();
    let limit = max_session_rotations();
    assert_eq!(limit, 5);

    // The session's own PIN is "in use": it uses up the limit but never counts toward auto-wipe.
    let decoy = v.unlock(b"1379".to_vec()).unwrap();
    for _ in 0..limit {
        assert!(matches!(decoy.change_pin(b"1379".to_vec()), Err(DuressError::PinInUse)));
    }
    let before = st.data.lock().unwrap().clone();
    assert!(matches!(decoy.change_pin(b"2000".to_vec()), Err(DuressError::PinChangeLimit)));
    assert_eq!(*st.data.lock().unwrap(), before);
    // A decoy unlock does not reset the limit.
    let relocked = v.unlock(b"1379".to_vec()).unwrap();
    assert!(matches!(relocked.change_pin(b"2000".to_vec()), Err(DuressError::PinChangeLimit)));

    // Nothing was wiped; the primary unlock resets the limit.
    // Changes in the real profile count in its own session and take none from the decoy.
    let primary = v.unlock(b"482915".to_vec()).unwrap();
    assert_eq!(primary.profile().unwrap().secret, b"real");
    for _ in 0..limit {
        assert!(matches!(primary.change_pin(b"1379".to_vec()), Err(DuressError::PinInUse)));
    }
    assert!(matches!(primary.change_pin(b"2000".to_vec()), Err(DuressError::PinChangeLimit)));
    let decoy = v.unlock(b"1379".to_vec()).unwrap();
    for i in 0..limit {
        decoy.change_pin(format!("200{i}").into_bytes()).unwrap();
    }
    assert!(matches!(decoy.change_pin(b"3000".to_vec()), Err(DuressError::PinChangeLimit)));
    v.unlock(b"482915".to_vec()).unwrap();
    decoy.change_pin(b"3000".to_vec()).unwrap();
    assert_eq!(secret(&v, b"3000").unwrap(), b"decoy");
}

/// A failed write maps to `Io` and leaves the previous file and PIN in place; a retry after the fault succeeds.
#[test]
fn v2_storage_errors_keep_the_previous_state() {
    let (st, v, _, _) = setup();
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    let before = st.data.lock().unwrap().clone();
    *st.fail.lock().unwrap() = true;
    assert!(matches!(admin.upgrade_to_v2(), Err(DuressError::Io { .. })));
    assert_eq!(*st.data.lock().unwrap(), before);
    *st.fail.lock().unwrap() = false;
    admin.upgrade_to_v2().unwrap();

    let decoy = v.unlock(b"1379".to_vec()).unwrap();
    let before = st.data.lock().unwrap().clone();
    *st.fail.lock().unwrap() = true;
    assert!(matches!(decoy.change_pin(b"2468".to_vec()), Err(DuressError::Io { .. })));
    *st.fail.lock().unwrap() = false;
    assert_eq!(*st.data.lock().unwrap(), before);
    assert_eq!(secret(&v, b"1379").unwrap(), b"decoy");
    assert!(matches!(secret(&v, b"2468"), Err(DuressError::InvalidPin)));
}

#[test]
fn v2_calls_on_wiped_handles_fail_with_wiped() {
    let (_, v, _, _) = setup();
    let session = v.unlock(b"482915".to_vec()).unwrap();
    session.wipe();
    assert!(matches!(session.upgrade_to_v2(), Err(DuressError::Wiped)));
    assert!(matches!(session.change_pin(b"2468".to_vec()), Err(DuressError::Wiped)));
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    admin.wipe();
    assert!(matches!(admin.upgrade_to_v2(), Err(DuressError::Wiped)));
}

/// A storage whose `store` and `delete` report success and may do nothing, as a callback does that ends in an error the generated
/// code cannot catch. Counts its calls.
#[derive(Default)]
struct ForgetfulStorage {
    data: Mutex<Option<Vec<u8>>>,
    forget: Mutex<bool>,
    calls: Mutex<(u32, u32)>,
}

impl VaultStorage for ForgetfulStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.calls.lock().unwrap().0 += 1;
        Ok(self.data.lock().unwrap().clone())
    }

    fn store(&self, bytes: Vec<u8>) -> Result<(), StorageError> {
        self.calls.lock().unwrap().1 += 1;
        if !*self.forget.lock().unwrap() {
            *self.data.lock().unwrap() = Some(bytes);
        }
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        if !*self.forget.lock().unwrap() {
            *self.data.lock().unwrap() = None;
        }
        Ok(())
    }
}

#[test]
fn delete_erases_the_vault_in_the_apps_storage() {
    let (st, v, _, _) = setup();
    v.delete().unwrap();
    assert!(st.data.lock().unwrap().is_none());
    assert!(!v.is_initialized().unwrap());
    assert!(matches!(secret(&v, b"482915"), Err(DuressError::NotInitialized)));
    v.delete().unwrap(); // nothing there is not an error
    v.create(FAST(), b"2468".to_vec(), prof("new")).unwrap();
    assert_eq!(secret(&v, b"2468").unwrap(), b"new");
}

#[test]
fn a_delete_that_removed_nothing_is_an_error() {
    let st = Arc::new(ForgetfulStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    *st.forget.lock().unwrap() = true;
    assert!(matches!(v.delete(), Err(DuressError::Io { .. })));
    *st.forget.lock().unwrap() = false;
    v.delete().unwrap();
    assert!(!v.is_initialized().unwrap());
}

/// Reports the next `store` and then takes its time, so that another thread can act in the middle of an unlock.
#[derive(Default)]
struct SlowStorage {
    inner: MemStorage,
    storing: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl VaultStorage for SlowStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.load()
    }

    fn store(&self, bytes: Vec<u8>) -> Result<(), StorageError> {
        if let Some(tx) = self.storing.lock().unwrap().take() {
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        self.inner.store(bytes)
    }

    fn delete(&self) -> Result<(), StorageError> {
        self.inner.delete()
    }
}

/// An unlock stores the vault again. If `delete` did not wait for it, the erased wallet would come back.
#[test]
fn delete_waits_for_a_running_unlock_on_the_apps_storage() {
    let st = Arc::new(SlowStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    let (tx, storing) = std::sync::mpsc::channel();
    *st.storing.lock().unwrap() = Some(tx);
    std::thread::scope(|s| {
        let typing = s.spawn(|| v.unlock(b"9999".to_vec()).err());
        storing.recv().unwrap();
        // Another `Vault` object on the same storage, as another screen of the app would have.
        Vault::with_storage(st.clone(), cfg()).unwrap().delete().unwrap();
        assert!(matches!(typing.join().unwrap(), Some(DuressError::InvalidPin)));
    });
    assert!(st.inner.data.lock().unwrap().is_none(), "the unlock wrote the erased vault back");
    assert!(!v.is_initialized().unwrap());
}

#[test]
fn a_store_that_kept_nothing_is_an_error() {
    let st = Arc::new(ForgetfulStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    *st.forget.lock().unwrap() = true;
    assert!(matches!(v.create(FAST(), b"482915".to_vec(), prof("real")), Err(DuressError::Io { .. })));
    *st.forget.lock().unwrap() = false;
    let admin = v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    let decoy = admin.add_decoy(b"1379".to_vec(), prof("decoy")).unwrap();
    admin.add_panic(b"0000".to_vec(), decoy, vec![]).unwrap();

    // The wipe did not reach the storage, so the panic PIN must not open the decoy as if it had.
    *st.forget.lock().unwrap() = true;
    assert!(matches!(secret(&v, b"0000"), Err(DuressError::Io { .. })));
    assert!(matches!(admin.save(prof("real-2")), Err(DuressError::Io { .. })));
    *st.forget.lock().unwrap() = false;
    assert_eq!(secret(&v, b"482915").unwrap(), b"real");
}

/// The read after each write must not become a sign of what the PIN was.
#[test]
fn every_pin_makes_the_same_storage_calls() {
    let st = Arc::new(ForgetfulStorage::default());
    let v = Vault::with_storage(st.clone(), cfg()).unwrap();
    let admin = v.create(FAST(), b"482915".to_vec(), prof("real")).unwrap();
    let decoy = admin.add_decoy(b"1379".to_vec(), prof("decoy")).unwrap();
    admin.add_panic(b"0000".to_vec(), decoy, vec![]).unwrap();
    for pin in [&b"482915"[..], b"1379", b"9999", b"0000", b"482915"] {
        *st.calls.lock().unwrap() = (0, 0);
        let _ = v.unlock(pin.to_vec());
        assert_eq!(*st.calls.lock().unwrap(), (3, 2), "loads and stores for {pin:?}");
    }
}

/// Where `needle` lies in the memory of the object itself (not in what it points to).
fn find_inline<T>(object: &Arc<T>, needle: &[u8]) -> Option<usize> {
    let start = Arc::as_ptr(object).cast::<u8>();
    // SAFETY: the object is alive and every byte read lies inside it.
    let bytes: Vec<u8> = (0..std::mem::size_of::<T>()).map(|i| unsafe { start.add(i).read_volatile() }).collect();
    bytes.windows(needle.len()).position(|w| w == needle)
}

/// Meaningful in an optimised build only (`cargo test --release`): there, moving a value out of the handle before
/// dropping it leaves the original bytes in place, which a debug build does not show.
#[test]
fn wipe_leaves_no_key_in_the_handle() {
    let (_, v, _, _) = setup();
    let session = v.unlock(b"482915".to_vec()).unwrap();
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    let key = session.storage_key().unwrap();
    assert!(find_inline(&session, &key).is_some(), "the key is no longer inline: this test checks nothing");
    assert!(find_inline(&admin, &key).is_some(), "the key is no longer inline: this test checks nothing");
    session.wipe();
    admin.wipe();
    assert_eq!(find_inline(&session, &key), None);
    assert_eq!(find_inline(&admin, &key), None);
}

#[test]
fn a_wiped_vault_refuses_every_call_but_not_its_open_handles() {
    let (st, v, _, _) = setup();
    let session = v.unlock(b"1379".to_vec()).unwrap();
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    v.wipe();
    v.wipe();
    assert!(matches!(v.is_initialized(), Err(DuressError::Wiped)));
    assert!(matches!(v.unlock(b"1379".to_vec()), Err(DuressError::Wiped)));
    assert!(matches!(v.open_admin(b"482915".to_vec()), Err(DuressError::Wiped)));
    assert!(matches!(v.create(FAST(), b"111111".to_vec(), prof("x")), Err(DuressError::Wiped)));

    session.save(prof("decoy-2")).unwrap();
    assert_eq!(admin.profiles().unwrap().len(), 2);
    let again = Vault::with_storage(st.clone(), cfg()).unwrap();
    assert_eq!(secret(&again, b"1379").unwrap(), b"decoy-2");

    // Nothing of the vault is left once its handles are gone too: the storage it owned is released.
    drop(again);
    session.wipe();
    admin.wipe();
    assert_eq!(Arc::strong_count(&st), 1);
}

/// What a failed key fetch leaves behind is not a device secret: nothing new is built on it.
#[test]
fn a_device_secret_of_zeros_is_refused() {
    let zeros =
        |allow| VaultConfig { device_secret: Some(vec![0; 32]), min_unlock_ms: 0, allow_without_device_secret: allow };
    for allow in [false, true] {
        let st = Arc::new(MemStorage::default());
        let v = Vault::with_storage(st.clone(), zeros(allow)).unwrap();
        let refused = v.create(FAST(), b"482915".to_vec(), prof("real"));
        assert!(matches!(refused, Err(DuressError::InvalidArgument { .. })));
        assert!(st.data.lock().unwrap().is_none());
    }
}

#[test]
fn text_forms_show_no_secrets() {
    let profile = Profile { secret: b"abandon".to_vec(), settings: b"{}".to_vec() };
    assert_eq!(profile.to_string(), "Profile(secret: 7 bytes, settings: 2 bytes)");
    let config = |d| VaultConfig { device_secret: d, min_unlock_ms: 750, allow_without_device_secret: false };
    assert_eq!(
        config(Some(vec![7; 32])).to_string(),
        "VaultConfig(device_secret: 32 bytes, min_unlock_ms: 750, allow_without_device_secret: false)"
    );
    assert!(config(None).to_string().starts_with("VaultConfig(device_secret: none,"));
}

fn outcomes(checks: &[StorageCheck]) -> Vec<(&str, CheckOutcome)> {
    checks.iter().map(|c| (c.name.as_str(), c.outcome)).collect()
}

#[test]
fn storage_checks_pass_for_working_storage_with_and_without_a_lock_file() {
    let st = Arc::new(MemStorage::default());
    let checks = check_storage(st.clone(), Some(st), None, true);
    assert_eq!(checks.len(), 9);
    assert!(checks.iter().all(|c| c.outcome == CheckOutcome::Passed), "{checks:?}");

    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("c7.lk").to_string_lossy().into_owned();
    let st = Arc::new(MemStorage::default());
    let checks = check_storage(st.clone(), Some(st), Some(lock), false);
    let skipped = checks.iter().find(|c| c.name == "whole_files_while_writing").unwrap();
    assert_eq!(skipped.outcome, CheckOutcome::Skipped);
    assert!(checks.iter().filter(|c| c.name != skipped.name).all(|c| c.outcome == CheckOutcome::Passed), "{checks:?}");
}

#[test]
fn storage_checks_refuse_storage_that_holds_data_and_report_broken_storage() {
    let st = Arc::new(MemStorage::default());
    *st.data.lock().unwrap() = Some(b"a real vault".to_vec());
    let checks = check_storage(st.clone(), None, None, true);
    assert_eq!(outcomes(&checks), [("starts_empty", CheckOutcome::Failed)]);
    assert_eq!(st.data.lock().unwrap().as_deref(), Some(&b"a real vault"[..]));

    let st = Arc::new(MemStorage::default());
    *st.fail.lock().unwrap() = true;
    let checks = check_storage(st, None, None, true);
    let round_trip = checks.iter().find(|c| c.name == "round_trip").unwrap();
    assert_eq!(round_trip.outcome, CheckOutcome::Failed);
    assert!(round_trip.detail.contains("disk full"), "{round_trip:?}");
}

#[test]
fn admin_names_a_decoys_files_and_refuses_unknown_or_used_profiles() {
    let (_, v, decoy, panic) = setup();
    let admin = v.open_admin(b"482915".to_vec()).unwrap();
    let from_session = v.unlock(b"1379".to_vec()).unwrap().blob_name("wallet.db".into()).unwrap();
    assert_eq!(admin.blob_name_of(decoy, "wallet.db".into()).unwrap(), from_session);
    assert!(matches!(admin.blob_name_of(panic, "wallet.db".into()), Err(DuressError::InvalidArgument { .. })));

    assert!(matches!(admin.remove(decoy), Err(DuressError::InUse)), "a panic PIN still opens it");
    admin.remove(panic).unwrap();
    admin.remove(decoy).unwrap();
    assert!(matches!(admin.remove(decoy), Err(DuressError::UnknownProfile)));
    assert!(matches!(admin.blob_name_of(decoy, "wallet.db".into()), Err(DuressError::UnknownProfile)));
}

/// The app tells "update the app" from "damaged" and "no memory" by these, so none may turn into another.
#[test]
fn rare_core_and_callback_errors_keep_their_meaning() {
    use duress_core::Error as Core;
    assert!(matches!(DuressError::from(Core::UnsupportedVersion), DuressError::UnsupportedVersion));
    assert!(matches!(DuressError::from(Core::Kdf), DuressError::Kdf));
    let StorageError::Failed { msg } = uniffi::UnexpectedUniFFICallbackError::new("the callback threw").into();
    assert_eq!(msg, "the callback threw");
}
