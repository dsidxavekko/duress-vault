use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"1379";
const PANIC: &[u8] = b"0000";

fn fast() -> CreateOptions {
    CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 }
}

fn opts() -> VaultOptions {
    VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true }
}

/// Memory storage that counts reads and writes, to check the I/O pattern.
#[derive(Default)]
struct Counting {
    inner: MemoryStorage,
    loads: AtomicUsize,
    stores: AtomicUsize,
}

impl Storage for Counting {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load()
    }
    fn store(&self, b: &[u8]) -> io::Result<()> {
        self.stores.fetch_add(1, Ordering::SeqCst);
        self.inner.store(b)
    }
}

fn p(secret: &str) -> Profile {
    Profile::new(secret.as_bytes().to_vec(), format!("settings:{secret}").into_bytes())
}

/// Vault with primary, one decoy and a panic PIN opening that decoy.
fn setup() -> (Vault, Arc<Counting>, ProfileId) {
    let st = Arc::new(Counting::default());
    let v = Vault::new(st.clone(), opts());
    let mut admin = v.create(fast(), PRIMARY, p("real")).unwrap();
    let d = admin.add_decoy(DECOY, p("decoy")).unwrap();
    admin.add_panic(PANIC, d, &[]).unwrap();
    (v, st, d)
}

fn secret(v: &Vault, pin: &[u8]) -> Result<String> {
    v.unlock(pin).map(|s| String::from_utf8(s.secret().to_vec()).unwrap())
}

/// An admin handle whose own PIN was changed through another handle says the same for a PIN in use and an unused one,
/// and writes nothing.
#[test]
fn a_stale_admin_handle_is_not_a_pin_oracle() {
    let (v, st, _) = setup();
    let mut stale = v.open_admin(PRIMARY).unwrap();
    v.open_admin(PRIMARY).unwrap().change_pin(PinTarget::Primary, b"555555").unwrap();
    let before = st.inner.snapshot();
    for pin in [b"555555".as_slice(), DECOY, PANIC, b"999999"] {
        let r = stale.change_pin(PinTarget::Primary, pin);
        assert!(matches!(r, Err(Error::Corrupt)), "{r:?}");
    }
    assert_eq!(st.inner.snapshot(), before);
}

#[test]
fn primary_decoy_and_wrong_pin() {
    let (v, _, _) = setup();
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
    assert_eq!(v.unlock(PRIMARY).unwrap().settings(), b"settings:real");
    assert!(matches!(v.unlock(b"9999"), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(b""), Err(Error::InvalidArgument(_))));
}

#[test]
fn only_primary_opens_admin() {
    let (v, _, _) = setup();
    assert!(v.open_admin(PRIMARY).is_ok());
    assert!(matches!(v.open_admin(DECOY), Err(Error::InvalidPin)));
    assert!(matches!(v.open_admin(b"9999"), Err(Error::InvalidPin)));
}

#[test]
fn panic_wipes_real_and_opens_decoy() {
    let (v, _, _) = setup();
    assert_eq!(secret(&v, PANIC).unwrap(), "decoy");
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
    assert_eq!(secret(&v, PANIC).unwrap(), "decoy");
}

#[test]
fn panic_via_admin_still_wipes() {
    let (v, _, _) = setup();
    assert!(matches!(v.open_admin(PANIC), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
}

#[test]
fn panic_can_wipe_other_decoys() {
    let st = MemoryStorage::new();
    let v = Vault::new(st, opts());
    let mut a = v.create(fast(), PRIMARY, p("real")).unwrap();
    let d1 = a.add_decoy(DECOY, p("decoy")).unwrap();
    let _d2 = a.add_decoy(b"2468", p("second")).unwrap();
    let d2 = a.profiles().unwrap().into_iter().find(|i| i.id != d1).unwrap().id;
    a.add_panic(PANIC, d1, &[d2]).unwrap();
    assert_eq!(secret(&v, PANIC).unwrap(), "decoy");
    assert!(matches!(v.unlock(b"2468"), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
}

#[test]
fn file_size_is_constant_and_whole_file_changes() {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(st.clone(), opts());
    let mut a = v.create(fast(), PRIMARY, p("real")).unwrap();
    let only_primary = st.snapshot().unwrap();
    assert_eq!(only_primary.len(), FILE_LEN);
    let d = a.add_decoy(DECOY, p("decoy")).unwrap();
    a.add_panic(PANIC, d, &[]).unwrap();
    assert_eq!(st.snapshot().unwrap().len(), FILE_LEN);

    let before = st.snapshot().unwrap();
    v.unlock(DECOY).unwrap();
    let after = st.snapshot().unwrap();
    let same = before.iter().zip(&after).filter(|(a, b)| a == b).count();
    // Only the version byte is stable; everything else is re-sealed (≈1/256 of bytes coincide).
    assert!(same < FILE_LEN / 64, "{same} bytes unchanged");
    assert_eq!(after[0], before[0]);
}

#[test]
fn same_number_of_writes_for_every_outcome() {
    let count = |pin: &[u8]| {
        let (v, st, _) = setup();
        let before = st.stores.load(Ordering::SeqCst);
        let _ = v.unlock(pin);
        st.stores.load(Ordering::SeqCst) - before
    };
    // The pre-KDF counter write, then exactly one more (SPEC §5 step 7).
    assert_eq!(count(b"9999"), 2, "a wrong PIN must look like any other outcome");
    assert_eq!(count(PRIMARY), 2);
    assert_eq!(count(DECOY), 2);
    assert_eq!(count(PANIC), 2, "panic must look like a decoy unlock");
}

/// `open_admin` reads and writes the file as often for the primary PIN as for any other: the primary's directory
/// check re-reads the file, so every other outcome re-reads it too.
#[test]
fn open_admin_has_the_same_io_pattern_for_every_outcome() {
    let io = |pin: &[u8]| {
        let (v, st, _) = setup();
        let (l, s) = (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst));
        let _ = v.open_admin(pin);
        (st.loads.load(Ordering::SeqCst) - l, st.stores.load(Ordering::SeqCst) - s)
    };
    let primary = io(PRIMARY);
    assert_eq!(io(DECOY), primary, "decoy");
    assert_eq!(io(PANIC), primary, "panic");
    assert_eq!(io(b"9999"), primary, "wrong PIN");
}

/// Storage on which another process makes one change as soon as the lock is free again after the first holder.
struct Contended {
    inner: Arc<MemoryStorage>,
    locks: AtomicUsize,
    other_process: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Storage for Contended {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, b: &[u8]) -> io::Result<()> {
        self.inner.store(b)
    }
    fn lock(&self) -> io::Result<StorageLock> {
        if self.locks.fetch_add(1, Ordering::SeqCst) > 0 {
            if let Some(change) = self.other_process.lock().unwrap().take() {
                change();
            }
        }
        self.inner.lock()
    }
}

/// `open_admin` checks the PIN and the primary's directory under one lock. With two, a decoy that another process
/// removed in between made the right PIN fail with `Corrupt`.
#[test]
fn open_admin_is_one_step_for_other_processes() {
    for v2 in [false, true] {
        let st = Arc::new(MemoryStorage::new());
        let other = Vault::new(st.clone(), opts());
        let mut admin = other.create(fast(), PRIMARY, p("real")).unwrap();
        let decoy = admin.add_decoy(DECOY, p("decoy")).unwrap();
        if v2 {
            other.unlock(PRIMARY).unwrap().upgrade_to_v2().unwrap();
            admin = other.open_admin(PRIMARY).unwrap();
        }

        let contended = Arc::new(Contended {
            inner: st.clone(),
            locks: AtomicUsize::new(0),
            other_process: Mutex::new(Some(Box::new(move || admin.remove(decoy).unwrap()))),
        });
        let v = Vault::new(contended.clone(), opts());
        let opened = v.open_admin(PRIMARY).map(|_| ());
        assert!(opened.is_ok(), "v2 {v2}: {opened:?}");
        assert_eq!(contended.locks.load(Ordering::SeqCst), 1, "v2 {v2}: locks taken by one open_admin");

        // The change lands before the next call, which sees the vault without the decoy.
        assert!(v.open_admin(PRIMARY).unwrap().profiles().unwrap().is_empty(), "v2 {v2}");
        assert!(contended.other_process.lock().unwrap().is_none(), "v2 {v2}: the other process never ran");
    }
}

/// The rare outcomes write as often as the common ones: an auto-wipe as an ordinary wrong PIN, a malformed slot or a
/// broken panic decoy as a successful unlock. Otherwise anyone who can count writes learns which edge fired.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn same_number_of_writes_for_edge_outcomes() {
    let writes = |v: &Vault, st: &Counting, pin: &[u8]| {
        let before = st.stores.load(Ordering::SeqCst);
        let r = v.unlock(pin).map(|_| ());
        (r, st.stores.load(Ordering::SeqCst) - before)
    };

    // Auto-wipe on the last allowed wrong PIN.
    let (v, st, _) = setup();
    v.open_admin(PRIMARY).unwrap().set_max_attempts(1).unwrap();
    let (r, n) = writes(&v, &st, b"9999");
    assert!(matches!(r, Err(Error::InvalidPin)));
    assert_eq!(n, 2, "auto-wipe");
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "the auto-wipe was kept");

    // A malformed decoy: fails closed, changes nothing, still writes once more.
    let (v, st, _) = setup();
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, None, DECOY, &[2, 0xff, 0xff, 0xff, 0xff])));
    let (r, n) = writes(&v, &st, DECOY);
    assert!(matches!(r, Err(Error::Corrupt)));
    assert_eq!(n, 2, "malformed decoy");
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real", "a malformed decoy must not touch other slots");

    // A malformed primary: the same.
    let (v, st, _) = setup();
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, None, PRIMARY, &[1, 0xff, 0xff, 0xff, 0xff])));
    let (r, n) = writes(&v, &st, PRIMARY);
    assert!(matches!(r, Err(Error::Corrupt)));
    assert_eq!(n, 2, "malformed primary");

    // A panic PIN whose decoy is broken: the wipe is kept, in the same single write.
    let (v, st, _) = setup();
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, None, DECOY, &[2, 0xff, 0xff, 0xff, 0xff])));
    let (r, n) = writes(&v, &st, PANIC);
    assert!(matches!(r, Err(Error::Corrupt)));
    assert_eq!(n, 2, "panic with a broken decoy");
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "the panic wipe was kept");
}

#[test]
fn decoy_unlock_does_not_reset_attempt_counter() {
    let (v, _, _) = setup();
    v.open_admin(PRIMARY).unwrap().set_max_attempts(3).unwrap();
    let _ = v.unlock(b"1111");
    let _ = v.unlock(b"2222");
    v.unlock(DECOY).unwrap(); // returns only its own attempt
    assert!(matches!(v.unlock(b"3333"), Err(Error::InvalidPin))); // third failure → wipe
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(DECOY), Err(Error::InvalidPin)));
}

#[test]
fn primary_unlock_resets_attempt_counter() {
    let (v, _, _) = setup();
    v.open_admin(PRIMARY).unwrap().set_max_attempts(3).unwrap();
    for _ in 0..3 {
        let _ = v.unlock(b"1111");
        let _ = v.unlock(b"2222");
        v.unlock(PRIMARY).unwrap();
    }
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
}

#[test]
fn empty_pin_is_rejected_without_counting_or_writing() {
    let (v, st, _) = setup();
    v.open_admin(PRIMARY).unwrap().set_max_attempts(2).unwrap();
    let writes = st.stores.load(Ordering::SeqCst);
    for _ in 0..3 {
        assert!(matches!(v.unlock(b""), Err(Error::InvalidArgument(_))));
        assert!(matches!(v.open_admin(b""), Err(Error::InvalidArgument(_))));
    }
    assert_eq!(st.stores.load(Ordering::SeqCst), writes, "an empty PIN must not write");
    // The counter is untouched: one wrong PIN stays below the limit of two.
    assert!(matches!(v.unlock(b"1111"), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
}

#[test]
fn device_secret_binds_the_file() {
    let st = Arc::new(MemoryStorage::new());
    let with = |s: Option<[u8; 32]>| Vault::new(st.clone(), VaultOptions { device_secret: s, ..opts() });
    with(Some([7; 32])).create(fast(), PRIMARY, p("real")).unwrap();
    assert!(matches!(with(None).unlock(PRIMARY), Err(Error::Corrupt)));
    assert!(matches!(with(Some([8; 32])).unlock(PRIMARY), Err(Error::Corrupt)));
    assert_eq!(secret(&with(Some([7; 32])), PRIMARY).unwrap(), "real");
}

#[test]
fn tampering_fails_closed() {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(st.clone(), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    let good = st.snapshot().unwrap();
    for pos in [0, 1, 30, FILE_LEN / 2, FILE_LEN - 1] {
        let mut bad = good.clone();
        bad[pos] ^= 1;
        st.replace(Some(bad));
        assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)), "byte {pos}");
    }
    st.replace(Some(good[..100].to_vec()));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)));
    st.replace(None);
    assert!(matches!(v.unlock(PRIMARY), Err(Error::NotInitialized)));
    assert!(!v.is_initialized().unwrap());
}

#[test]
fn create_refuses_existing_vault() {
    let (v, _, _) = setup();
    assert!(matches!(v.create(fast(), b"1", p("x")), Err(Error::AlreadyInitialized)));
}

#[test]
fn sessions_write_only_their_own_slot() {
    let (v, _, _) = setup();
    let mut s = v.unlock(DECOY).unwrap();
    s.save(p("decoy-2")).unwrap();
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy-2");
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");

    let mut s = v.unlock(PRIMARY).unwrap();
    s.set_settings(b"new".to_vec()).unwrap();
    // Primary keeps its directory: management still sees both profiles, panic still works.
    assert_eq!(v.open_admin(PRIMARY).unwrap().profiles().unwrap().len(), 2);
    assert_eq!(v.unlock(PRIMARY).unwrap().settings(), b"new");
    assert_eq!(secret(&v, PANIC).unwrap(), "decoy-2");
}

#[test]
fn session_refuses_to_write_after_its_slot_is_wiped() {
    let (v, _, _) = setup();
    let mut real = v.unlock(PRIMARY).unwrap();
    v.unlock(PANIC).unwrap();
    assert!(matches!(real.save(p("resurrect")), Err(Error::Corrupt)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
}

#[test]
fn pins_must_be_unique() {
    let (v, _, _) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    assert!(matches!(a.add_decoy(PRIMARY, p("x")), Err(Error::PinInUse)));
    assert!(matches!(a.add_decoy(DECOY, p("x")), Err(Error::PinInUse)));
    assert!(matches!(a.change_pin(PinTarget::Primary, PANIC), Err(Error::PinInUse)));
}

#[test]
fn slot_capacity() {
    let v = Vault::new(MemoryStorage::new(), opts());
    let mut a = v.create(fast(), PRIMARY, p("real")).unwrap();
    for (i, pin) in [b"11", b"22", b"33"].iter().enumerate() {
        a.add_decoy(*pin, p(&format!("d{i}"))).unwrap();
    }
    assert!(matches!(a.add_decoy(b"44", p("x")), Err(Error::NoFreeSlot)));
    assert_eq!(SLOT_COUNT, 4);
}

#[test]
fn remove_and_references() {
    let (v, _, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    assert!(matches!(a.remove(d), Err(Error::InUse)));
    let panic = a.profiles().unwrap().into_iter().find(|i| i.kind == ProfileKind::Panic).unwrap();
    assert_eq!(panic.opens, Some(d));
    a.remove(panic.id).unwrap();
    a.remove(d).unwrap();
    assert!(a.profiles().unwrap().is_empty());
    assert!(matches!(v.unlock(DECOY), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(PANIC), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
}

#[test]
fn removed_slot_is_dropped_from_wipe_lists() {
    let v = Vault::new(MemoryStorage::new(), opts());
    let mut a = v.create(fast(), PRIMARY, p("real")).unwrap();
    let d1 = a.add_decoy(DECOY, p("decoy")).unwrap();
    let d2 = a.add_decoy(b"2468", p("second")).unwrap();
    a.add_panic(PANIC, d1, &[d2]).unwrap();
    a.remove(d2).unwrap();
    a.add_decoy(b"1357", p("third")).unwrap(); // reuses the freed slot
    v.unlock(PANIC).unwrap();
    assert_eq!(secret(&v, b"1357").unwrap(), "third");
}

#[test]
fn change_pins() {
    let (v, _, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    a.change_pin(PinTarget::Primary, b"111111").unwrap();
    a.change_pin(PinTarget::Profile(d), b"2222").unwrap();
    // The admin session keeps working with the new primary key.
    a.update_decoy(d, p("decoy-x")).unwrap();
    assert_eq!(a.read_decoy(d).unwrap().secret.as_slice(), b"decoy-x");
    drop(a);
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(DECOY), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, b"111111").unwrap(), "real");
    assert_eq!(secret(&v, b"2222").unwrap(), "decoy-x");
    // Panic was re-pointed to the decoy's new key.
    assert_eq!(secret(&v, PANIC).unwrap(), "decoy-x");
    assert!(matches!(v.unlock(b"111111"), Err(Error::InvalidPin)));
}

#[test]
fn changing_a_panic_pin_keeps_what_it_wipes_and_opens() {
    let (v, _, _) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    let panic = a.profiles().unwrap().into_iter().find(|i| i.kind == ProfileKind::Panic).unwrap().id;
    a.change_pin(PinTarget::Profile(panic), b"5555").unwrap();
    drop(a);
    assert!(matches!(v.unlock(PANIC), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
    assert_eq!(secret(&v, b"5555").unwrap(), "decoy");
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
}

#[test]
fn panic_must_open_a_decoy() {
    let (v, _, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    let panic = a.profiles().unwrap().into_iter().find(|i| i.kind == ProfileKind::Panic).unwrap().id;
    assert!(matches!(a.add_panic(b"5555", panic, &[]), Err(Error::InvalidArgument(_))));
    assert!(matches!(a.add_panic(b"5555", d, &[d]), Err(Error::InvalidArgument(_))));
}

#[test]
fn blob_names_are_neutral_and_per_profile() {
    let (v, _, _) = setup();
    let real = v.unlock(PRIMARY).unwrap();
    let decoy = v.unlock(DECOY).unwrap();
    let n = real.blob_name("bdk.sqlite");
    assert_eq!(n.len(), 32);
    assert!(n.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(n, v.unlock(PRIMARY).unwrap().blob_name("bdk.sqlite"));
    assert_ne!(n, decoy.blob_name("bdk.sqlite"));
    assert_ne!(real.storage_key(), decoy.storage_key());
    assert_ne!(*real.blob_key(), *real.storage_key());
    // A panic session is the decoy session.
    assert_eq!(v.unlock(PANIC).unwrap().blob_name("bdk.sqlite"), decoy.blob_name("bdk.sqlite"));
}

#[test]
fn profile_size_limit_is_the_same_for_all_profiles() {
    let v = Vault::new(MemoryStorage::new(), opts());
    let big = Profile::new(vec![1u8; MAX_PROFILE_DATA_LEN - 10], vec![2u8; 10]);
    let mut a = v.create(fast(), PRIMARY, big.clone()).unwrap();
    for pin in [b"11", b"22", b"33"] {
        a.add_decoy(pin, big.clone()).unwrap();
    }
    let too_big = Profile::new(vec![0u8; MAX_PROFILE_DATA_LEN + 1], vec![]);
    assert!(matches!(a.session_mut().save(too_big), Err(Error::ProfileTooLarge { .. })));
    assert_eq!(v.unlock(b"33").unwrap().secret().len(), MAX_PROFILE_DATA_LEN - 10);
}

#[test]
fn minimum_unlock_duration_applies_to_every_outcome() {
    let st = Arc::new(MemoryStorage::new());
    let min = Duration::from_millis(150);
    let v = Vault::new(
        st,
        VaultOptions { device_secret: None, min_unlock_duration: min, allow_without_device_secret: true },
    );
    let mut a = v.create(fast(), PRIMARY, p("real")).unwrap();
    let d = a.add_decoy(DECOY, p("decoy")).unwrap();
    a.add_panic(PANIC, d, &[]).unwrap();
    for pin in [b"9999".as_slice(), DECOY, PRIMARY, PANIC] {
        let t = Instant::now();
        let _ = v.unlock(pin);
        assert!(t.elapsed() >= min);
    }
}

#[cfg(unix)]
#[test]
fn file_storage_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = Vault::new(FileStorage::new(&path), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    for f in [path.clone(), dir.path().join("c7.lock")] {
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", f.display());
    }
}

/// A file planted at `<name>.tmp` — another user's world-readable file, or a leftover from a crash — is removed,
/// not reused: the vault never inherits its permissions, and the leftover copy of the vault is gone afterwards.
#[cfg(unix)]
#[test]
fn file_storage_does_not_reuse_a_planted_temp_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let tmp = dir.path().join("c7.tmp");
    std::fs::write(&tmp, b"planted").unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

    let v = Vault::new(FileStorage::new(&path), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!tmp.exists(), "no temp file left behind");
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
}

/// A symlink planted at `<name>.tmp` is removed, not followed: its target is not overwritten and the vault path
/// ends up a regular file. A symlink at `<name>.lock` is refused rather than followed.
#[cfg(unix)]
#[test]
fn file_storage_does_not_follow_planted_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"do not touch").unwrap();
    std::os::unix::fs::symlink(&victim, dir.path().join("c7.tmp")).unwrap();

    let v = Vault::new(FileStorage::new(&path), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file(), "the vault must not be a symlink");
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");

    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("c7");
    let lock_target = other.path().join("elsewhere");
    std::os::unix::fs::symlink(&lock_target, other.path().join("c7.lock")).unwrap();
    let v = Vault::new(FileStorage::new(&path), opts());
    assert!(matches!(v.create(fast(), PRIMARY, p("real")), Err(Error::Io(_))));
    assert!(!lock_target.exists(), "the lock symlink's target must not be created");
    assert!(!path.exists());
}

/// A symlink at the vault path itself is refused on read, as on write: following it would let a planted link make
/// the vault read a file it never wrote.
#[cfg(unix)]
#[test]
fn file_storage_refuses_a_symlink_at_the_vault_path() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    let v = Vault::new(FileStorage::new(&real), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    let link = dir.path().join("c7");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    assert!(FileStorage::new(&link).load().is_err(), "load must not follow the link");
    let v = Vault::new(FileStorage::new(&link), opts());
    assert!(matches!(v.unlock(PRIMARY), Err(Error::Io(_))));
}

#[test]
fn file_storage_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = Vault::new(FileStorage::new(&path), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, FILE_LEN);
    let v2 = Vault::new(FileStorage::new(&path), opts());
    assert_eq!(secret(&v2, PRIMARY).unwrap(), "real");
    let mut names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["c7", "c7.lock"], "no temp files left behind; only the empty lock file");
}

/// A planted oversized file is `Corrupt`, and `FileStorage` reads no more than one byte past the vault size to find
/// that out (the 1 GiB file is sparse, so the test itself costs no disk space).
#[test]
fn file_storage_reads_an_oversized_file_only_up_to_the_vault_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = Vault::new(FileStorage::new(&path), opts());
    v.create(fast(), PRIMARY, p("real")).unwrap();
    std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(1 << 30).unwrap();

    let read = FileStorage::new(&path).load().unwrap().unwrap();
    assert_eq!(read.len(), V2_FILE_LEN + 1);
    assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)));
    assert!(v.is_initialized().unwrap());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 1 << 30, "a file that does not parse is not written");
}

#[test]
fn random_files_never_panic() {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(st.clone(), opts());
    let mut seed = 0x1234_5678_u64;
    for len in [0, 1, FILE_LEN - 1, FILE_LEN, FILE_LEN + 1] {
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        st.replace(Some(bytes));
        assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)));
    }
}

#[test]
fn default_kdf_is_memory_hard() {
    let k = KdfParams::default();
    assert_eq!((k.m_cost_kib, k.t_cost, k.p_cost), (65536, 3, 1));
    let v = Vault::new(MemoryStorage::new(), opts());
    let weak = CreateOptions { kdf: KdfParams { m_cost_kib: 1, t_cost: 0, p_cost: 1 }, max_attempts: 0 };
    assert!(matches!(v.create(weak, PRIMARY, p("x")), Err(Error::InvalidArgument(_))));
}

/// A directory entry as stored: slot index, kind byte, slot key.
#[cfg(feature = "insecure-test-rng")]
type RawEntry = (u8, u8, [u8; 32]);

/// Plaintext prefix of a `Primary` slot (SPEC §3.1) with an empty profile and the given directory.
#[cfg(feature = "insecure-test-rng")]
fn forged_primary(dir: &[RawEntry]) -> Vec<u8> {
    let mut body = vec![0u8; 32]; // storage key
    body.extend_from_slice(&0u32.to_le_bytes()); // empty secret
    body.extend_from_slice(&0u32.to_le_bytes()); // empty settings
    body.push(dir.len() as u8);
    for (index, kind, key) in dir {
        body.push(*index);
        body.push(*kind);
        body.extend_from_slice(key);
    }
    let mut pt = vec![1u8];
    pt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    pt.extend_from_slice(&body);
    pt
}

/// Without a device secret, someone who knows the decoy PIN and can replace the file re-seals the decoy's slot as
/// `Primary` with a directory naming the other slots under invented keys. The directory check refuses it, so the
/// forged "admin" cannot remove the real profile (SPEC §5, §9).
#[cfg(feature = "insecure-test-rng")]
#[test]
fn forged_primary_directory_is_refused() {
    let (v, st, d) = setup();
    let decoy = d.to_raw();
    let others: Vec<u8> = (0..SLOT_COUNT as u8).filter(|i| *i != decoy).collect();
    let original = st.inner.snapshot().unwrap();
    let cases: Vec<(&str, Vec<RawEntry>)> = vec![
        ("invented keys", others.iter().map(|&i| (i, 2, [0x42; 32])).collect()),
        ("its own slot", vec![(decoy, 2, [0x42; 32])]),
        ("a duplicate entry", vec![(others[0], 2, [0x42; 32]), (others[0], 3, [0x42; 32])]),
    ];
    for (what, dir) in cases {
        st.inner.replace(Some(testing::tamper_slot(&original, None, DECOY, &forged_primary(&dir))));
        assert!(matches!(v.open_admin(DECOY), Err(Error::Corrupt)), "{what}: management granted");
        assert_eq!(secret(&v, PRIMARY).unwrap(), "real", "{what}: the real profile must survive");
    }
}

/// A real vault always passes the directory check, before and after every kind of management change.
#[test]
fn genuine_directory_passes_the_check_through_management() {
    let (v, _, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    let d2 = a.add_decoy(b"2468", p("second")).unwrap();
    a.change_pin(PinTarget::Profile(d), b"1111").unwrap();
    a.remove(d2).unwrap();
    assert_eq!(a.profiles().unwrap().len(), 2);
    drop(a);
    let mut a = v.open_admin(PRIMARY).unwrap();
    a.change_pin(PinTarget::Primary, b"777777").unwrap();
    drop(a);
    assert!(v.open_admin(b"777777").is_ok());
    assert_eq!(secret(&v, b"1111").unwrap(), "decoy");
}

/// The accepted limit of a vault without a device secret (SPEC §9), kept as a test so that a change to it is
/// noticed: a slot whose PIN is known can be re-sealed as any kind by whoever can replace the file. A panic forged
/// into the decoy slot wipes the real profile; an empty-directory `Primary` opens management of nothing.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn without_device_secret_a_known_pin_can_reseal_its_own_slot() {
    let (v, st, d) = setup();
    let decoy = d.to_raw();
    let original = st.inner.snapshot().unwrap();

    st.inner.replace(Some(testing::tamper_slot(&original, None, DECOY, &forged_primary(&[]))));
    let a = v.open_admin(DECOY).expect("an empty directory names nothing that could be checked");
    assert!(a.profiles().unwrap().is_empty());
    drop(a);

    // Panic: decoy_index = its own slot, an invented decoy key, wipe every other slot.
    let mut panic = vec![3u8];
    let mut body = vec![decoy];
    body.extend_from_slice(&[0x42; 32]);
    let wipe: Vec<u8> = (0..SLOT_COUNT as u8).filter(|i| *i != decoy).collect();
    body.push(wipe.len() as u8);
    body.extend_from_slice(&wipe);
    panic.extend_from_slice(&(body.len() as u32).to_le_bytes());
    panic.extend_from_slice(&body);
    st.inner.replace(Some(testing::tamper_slot(&original, None, DECOY, &panic)));
    assert!(matches!(v.unlock(DECOY), Err(Error::Corrupt)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "the forged panic wiped the real profile");
}

/// A panic slot whose `decoy_index` is its own slot is malformed (SPEC §5 step 6): it fails safe like any other
/// malformed panic — every other slot is wiped and the result is `Corrupt` — instead of trying to open itself.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn panic_slot_naming_itself_as_decoy_fails_safe() {
    let (v, st, d) = setup();
    let own = d.to_raw();
    let mut pt = vec![3u8];
    let mut body = vec![own];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0); // empty wipe list: the fail-safe wipe must not depend on it
    pt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    pt.extend_from_slice(&body);
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, None, DECOY, &pt)));
    assert!(matches!(v.unlock(DECOY), Err(Error::Corrupt)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "every other slot is wiped");
}

/// `profiles()` lists the directory: a decoy slot that decrypts but no longer decodes (only a damaged or crafted
/// file has one) is still listed, so that it can be removed; reading it is `Corrupt` (`docs/API.md`).
#[cfg(feature = "insecure-test-rng")]
#[test]
fn damaged_decoy_is_listed_unreadable_and_removable() {
    let (v, st, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    let d2 = a.add_decoy(b"2468", p("second")).unwrap();
    drop(a);
    let file = st.inner.snapshot().unwrap();
    // A well-formed decoy body ("second" has 6 bytes) with one non-zero padding byte.
    let mut pt = vec![2u8, 46, 0, 0, 0];
    pt.extend_from_slice(&[0x11; 32]);
    pt.extend_from_slice(&6u32.to_le_bytes());
    pt.extend_from_slice(b"second");
    pt.extend_from_slice(&0u32.to_le_bytes());
    pt.push(1);
    st.inner.replace(Some(testing::tamper_slot(&file, None, b"2468", &pt)));

    let mut a = v.open_admin(PRIMARY).unwrap();
    let info = a.profiles().unwrap().into_iter().find(|i| i.id == d2).expect("the damaged decoy is listed");
    assert_eq!((info.kind, info.opens), (ProfileKind::Decoy, None));
    assert!(matches!(a.read_decoy(d2), Err(Error::Corrupt)));
    a.remove(d2).unwrap();
    assert!(a.profiles().unwrap().iter().all(|i| i.id != d2));
    assert_eq!(a.read_decoy(d).unwrap().secret.as_slice(), b"decoy");
    drop(a);
    assert!(matches!(v.unlock(b"2468"), Err(Error::InvalidPin)));
}

/// Without a device secret, decoys and panic PINs are refused unless the app opts in: they would not be deniable
/// (SPEC §9). Unlocking and managing an existing vault keep working either way.
#[test]
fn decoys_and_panic_pins_need_a_device_secret_unless_allowed() {
    let strict = VaultOptions { allow_without_device_secret: false, ..opts() };
    let v = Vault::new(MemoryStorage::new(), strict.clone());
    let mut admin = v.create(fast(), PRIMARY, p("real")).unwrap();
    assert!(matches!(admin.add_decoy(DECOY, p("decoy")), Err(Error::InvalidArgument(_))));
    assert!(admin.profiles().unwrap().is_empty(), "nothing was added");

    // A vault that already holds a decoy (made with the opt-in) still opens and is managed without it.
    let st = Arc::new(MemoryStorage::new());
    let mut admin = Vault::new(st.clone(), opts()).create(fast(), PRIMARY, p("real")).unwrap();
    let d = admin.add_decoy(DECOY, p("decoy")).unwrap();
    let v = Vault::new(st.clone(), strict.clone());
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
    let mut admin = v.open_admin(PRIMARY).unwrap();
    assert!(matches!(admin.add_panic(PANIC, d, &[]), Err(Error::InvalidArgument(_))));
    admin.remove(d).unwrap();

    // With a device secret no opt-in is needed.
    let with_d = VaultOptions { device_secret: Some([9; 32]), ..strict };
    let mut admin = Vault::new(MemoryStorage::new(), with_d).create(fast(), PRIMARY, p("real")).unwrap();
    let d = admin.add_decoy(DECOY, p("decoy")).unwrap();
    admin.add_panic(PANIC, d, &[]).unwrap();

    assert!(!VaultOptions::default().allow_without_device_secret, "the default must be the safe one");
}

#[test]
fn settings_merge_with_the_current_profile_under_lock() {
    let (v, _, id) = setup();
    for pin in [PRIMARY, DECOY] {
        let mut stale = v.unlock(pin).unwrap();
        let key = *stale.storage_key();
        v.unlock(pin).unwrap().save(p("new secret")).unwrap();
        stale.set_settings(b"changed").unwrap();
        assert_eq!(stale.secret(), b"new secret");
        let current = v.unlock(pin).unwrap();
        assert_eq!(current.secret(), b"new secret");
        assert_eq!(current.settings(), b"changed");
        assert_eq!(current.storage_key(), &key);
    }
    let mut stale = v.unlock(DECOY).unwrap();
    v.open_admin(PRIMARY).unwrap().update_decoy(id, p("admin edit")).unwrap();
    stale.set_settings(b"last").unwrap();
    assert_eq!(secret(&v, DECOY).unwrap(), "admin edit");
    assert_eq!(v.open_admin(PRIMARY).unwrap().read_decoy(id).unwrap().settings.as_slice(), b"last");
}

#[test]
fn settings_limit_uses_current_secret_and_failure_preserves_both_views() {
    let (v, st, _) = setup();
    let mut stale = v.unlock(PRIMARY).unwrap();
    let mut current = v.unlock(PRIMARY).unwrap();
    current.save(Profile::new(vec![1; MAX_PROFILE_DATA_LEN], vec![])).unwrap();
    let writes = st.stores.load(Ordering::SeqCst);
    assert!(matches!(stale.set_settings(b"x"), Err(Error::ProfileTooLarge { .. })));
    assert_eq!(st.stores.load(Ordering::SeqCst), writes);
    assert_eq!(stale.secret(), b"real");
    assert_eq!(v.unlock(PRIMARY).unwrap().secret(), current.secret());
}

#[test]
fn conditional_save_refuses_a_stale_view_and_then_holds_the_stored_profile() {
    let (v, st, id) = setup();
    for pin in [PRIMARY, DECOY] {
        let mut stale = v.unlock(pin).unwrap();
        let mut other = v.unlock(pin).unwrap();
        other.set_settings(b"other").unwrap();
        let writes = st.stores.load(Ordering::SeqCst);
        assert!(!stale.save_if_unchanged(p("lost update")).unwrap());
        assert_eq!(st.stores.load(Ordering::SeqCst), writes, "a conflict writes nothing");
        assert_eq!(v.unlock(pin).unwrap().settings(), b"other");
        // The session now holds the stored profile, so a retry after merging succeeds.
        assert_eq!(stale.settings(), b"other");
        let merged = Profile::new(stale.secret().to_vec(), b"other+mine".to_vec());
        assert!(stale.save_if_unchanged(merged).unwrap());
        let current = v.unlock(pin).unwrap();
        assert_eq!(current.settings(), b"other+mine");
        // A session's own writes never make its next conditional save conflict.
        assert!(stale.save_if_unchanged(p("again")).unwrap());
        assert!(stale.save_if_unchanged(p("and again")).unwrap());
        // Another handle's change of the secret alone is a conflict too.
        let mut late = v.unlock(pin).unwrap();
        other.save(Profile::new(b"rotated".to_vec(), late.settings().to_vec())).unwrap();
        assert!(!late.save_if_unchanged(p("x")).unwrap());
        assert_eq!(late.secret(), b"rotated");
    }
    // An admin edit of a decoy is seen by the decoy's own sessions.
    let mut stale = v.unlock(DECOY).unwrap();
    v.open_admin(PRIMARY).unwrap().update_decoy(id, p("admin edit")).unwrap();
    assert!(!stale.save_if_unchanged(p("decoy edit")).unwrap());
    assert_eq!(secret(&v, DECOY).unwrap(), "admin edit");
}

#[test]
fn conditional_save_keeps_the_other_checks() {
    let (v, _, _) = setup();
    let mut s = v.unlock(PRIMARY).unwrap();
    let too_big = Profile::new(vec![1; MAX_PROFILE_DATA_LEN + 1], vec![]);
    assert!(matches!(s.save_if_unchanged(too_big), Err(Error::ProfileTooLarge { .. })));
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let id = admin.add_decoy(b"third", p("old")).unwrap();
    let mut stale = v.unlock(b"third").unwrap();
    admin.remove(id).unwrap();
    admin.add_decoy(b"third", p("replacement")).unwrap();
    assert!(matches!(stale.save_if_unchanged(p("old")), Err(Error::Corrupt)));
    assert_eq!(secret(&v, b"third").unwrap(), "replacement");
    // Unchanged data is still saved.
    assert!(s.save_if_unchanged(p("real-2")).unwrap());
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real-2");
}

#[test]
fn io_error_can_precede_or_follow_replacement() {
    struct Fault {
        inner: MemoryStorage,
        calls: AtomicUsize,
        fail_on: usize,
        after: bool,
    }
    impl Storage for Fault {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> io::Result<()> {
            let fail = self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_on;
            if !fail || self.after {
                self.inner.store(bytes)?;
            }
            if fail {
                return Err(io::Error::other("simulated storage error"));
            }
            Ok(())
        }
    }

    // Creation is write 1. A successful unlock persists its counter then the outcome.
    for (fail_on, after, changed) in [(2, false, false), (2, true, true), (3, false, true), (3, true, true)] {
        let st = Arc::new(Fault { inner: MemoryStorage::default(), calls: AtomicUsize::new(0), fail_on, after });
        let v = Vault::new(st.clone(), opts());
        v.create(fast(), PRIMARY, p("real")).unwrap();
        let before = st.load().unwrap();
        assert!(matches!(v.unlock(PRIMARY), Err(Error::Io(_))));
        assert_eq!(st.load().unwrap() != before, changed);
        assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
    }
}

#[test]
fn old_handle_cannot_write_a_replacement_profile_with_the_same_pin() {
    let (v, _, _) = setup();
    let mut admin = v.open_admin(PRIMARY).unwrap();
    // Only one free slot, so the replacement necessarily occupies the original index.
    let id = admin.add_decoy(b"third", p("old")).unwrap();
    let mut stale = v.unlock(b"third").unwrap();
    admin.remove(id).unwrap();
    assert_eq!(admin.add_decoy(b"third", p("replacement")).unwrap(), id);
    assert!(matches!(stale.set_settings(b"old"), Err(Error::Corrupt)));
    assert!(matches!(stale.save(p("old")), Err(Error::Corrupt)));
    assert_eq!(secret(&v, b"third").unwrap(), "replacement");
}

#[test]
fn v2_rotation_preserves_admin_panic_settings_and_blob_keys() {
    let (v, st, id) = setup();
    let mut legacy = v.unlock(DECOY).unwrap();
    let name = legacy.blob_name("db");
    let key = legacy.blob_key();
    assert!(legacy.upgrade_to_v2().is_err());
    assert!(legacy.change_pin(b"2468").is_err());
    assert_eq!(st.inner.snapshot().unwrap().len(), FILE_LEN);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    assert_eq!(st.inner.snapshot().unwrap().len(), V2_FILE_LEN);
    assert!(legacy.save(p("stale")).is_err());
    let mut stale = v.unlock(DECOY).unwrap();
    let mut session = v.unlock(DECOY).unwrap();
    for pin in [PRIMARY, PANIC, DECOY] {
        assert!(matches!(session.change_pin(pin), Err(Error::PinInUse)));
    }
    session.change_pin(b"2468").unwrap();
    assert!(stale.change_pin(b"8642").is_err());
    assert!(stale.set_settings(b"bad").is_err());
    session.set_settings(b"latest").unwrap();
    assert!(matches!(v.unlock(DECOY), Err(Error::InvalidPin)));
    let next = v.unlock(b"2468").unwrap();
    assert_eq!(next.blob_key(), key);
    assert_eq!(next.blob_name("db"), name);
    assert_eq!(next.settings(), b"latest");
    assert_eq!(&*admin.read_decoy(id).unwrap().secret, b"decoy");
    admin.change_pin(PinTarget::Profile(id), b"8642").unwrap();
    assert!(v.unlock(b"2468").is_err());
    assert_eq!(secret(&v, b"8642").unwrap(), "decoy");
    admin.change_pin(PinTarget::Primary, b"new").unwrap();
    assert!(v.open_admin(PRIMARY).is_err());
    assert!(v.open_admin(b"new").is_ok());
    let mut panic = v.unlock(PANIC).unwrap();
    assert_eq!(panic.secret(), b"decoy");
    // The PIN that was typed is the one that changes, as in every other session; the decoy's own PIN stays.
    panic.change_pin(b"another").unwrap();
    assert!(v.unlock(b"new").is_err());
    assert!(matches!(v.unlock(PANIC), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, b"another").unwrap(), "decoy");
    assert_eq!(secret(&v, b"8642").unwrap(), "decoy");
    assert!(v.open_admin(b"new").is_err());
}

/// Whatever kind of PIN opened the session, "Change PIN" replaces exactly that PIN: a typed PIN that kept working
/// would show that it was a panic PIN.
#[test]
fn v2_change_pin_replaces_the_pin_that_was_typed() {
    for (typed, opens) in [(PRIMARY, "real"), (DECOY, "decoy"), (PANIC, "decoy")] {
        let (v, _, _) = setup();
        v.open_admin(PRIMARY).unwrap().session_mut().upgrade_to_v2().unwrap();
        let mut session = v.unlock(typed).unwrap();
        let mut other = v.unlock(typed).unwrap();
        session.change_pin(b"2468").unwrap();
        assert!(matches!(v.unlock(typed), Err(Error::InvalidPin)), "{typed:?} still opens the vault");
        assert_eq!(secret(&v, b"2468").unwrap(), opens);
        // The session that changed the PIN keeps working and can change it again; an older one is refused.
        session.set_settings(b"after").unwrap();
        session.change_pin(b"8642").unwrap();
        assert!(matches!(v.unlock(b"2468"), Err(Error::InvalidPin)));
        assert_eq!(v.unlock(b"8642").unwrap().settings(), b"after");
        assert!(matches!(other.change_pin(b"9999"), Err(Error::InvalidPin)));
        assert!(matches!(other.set_settings(b"late"), Err(Error::InvalidPin)));
    }
}

/// What an observer can learn from a session's calls: the same on a v2 decoy and on the panic session that opens it,
/// including how often storage is read and written. (Only PINs of slots the panic wiped differ, and testing those
/// takes already knowing them.)
#[test]
fn v2_panic_session_matches_decoy_session() {
    let (v, st, _) = setup();
    let count = || (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst));
    let outcomes = |session: &mut Session, fresh: &[u8]| {
        let mut out = Vec::new();
        let mut step = |r: Result<()>| {
            let _ = &r;
            out.push(format!("{:?}", r.map_err(|e| e.to_string())));
        };
        let mut deltas = Vec::new();
        macro_rules! call {
            ($e:expr) => {{
                let (l, s) = count();
                step($e);
                let (l2, s2) = count();
                deltas.push((l2 - l, s2 - s));
            }};
        }
        call!(session.upgrade_to_v2());
        call!(session.change_pin(PANIC));
        call!(session.change_pin(b""));
        call!(session.save(p("same")));
        call!(session.set_settings(b"s"));
        call!(session.change_pin(fresh));
        (out, deltas)
    };
    v.open_admin(PRIMARY).unwrap().session_mut().upgrade_to_v2().unwrap();
    let mut decoy = v.unlock(DECOY).unwrap();
    let from_decoy = outcomes(&mut decoy, b"2468");
    let mut panic = v.unlock(PANIC).unwrap();
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "the primary is wiped");
    assert_eq!(outcomes(&mut panic, b"8642"), from_decoy);
    assert_eq!(secret(&v, b"8642").unwrap(), "same");
}

fn timed_opts(min: Duration) -> VaultOptions {
    VaultOptions { min_unlock_duration: min, ..opts() }
}

#[test]
fn v2_change_pin_is_padded_to_the_minimum_unlock_time() {
    let st = Arc::new(MemoryStorage::new());
    let setup_v = Vault::new(st.clone(), opts());
    let mut admin = setup_v.create(fast(), PRIMARY, p("real")).unwrap();
    admin.add_decoy(DECOY, p("decoy")).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    let v = Vault::new(st, timed_opts(Duration::from_millis(300)));
    let mut decoy = v.unlock(DECOY).unwrap();
    for (pin, ok) in [(&b"2468"[..], true), (PRIMARY, false)] {
        let t = Instant::now();
        assert_eq!(decoy.change_pin(pin).is_ok(), ok);
        assert!(t.elapsed() >= Duration::from_millis(300), "{pin:?}");
    }
    let t = Instant::now();
    assert!(decoy.change_pin(b"").is_err());
    assert!(t.elapsed() < Duration::from_millis(300), "an empty PIN is rejected without padding");
}

#[test]
fn upgrade_to_v2_from_each_session_kind() {
    // v1: decoy and panic are refused like each other and change nothing.
    let (v, st, _) = setup();
    let before = st.inner.snapshot();
    assert!(matches!(v.unlock(DECOY).unwrap().upgrade_to_v2(), Err(Error::InvalidPin)));
    let mut panic = v.unlock(PANIC).unwrap();
    assert!(matches!(panic.upgrade_to_v2(), Err(Error::InvalidPin)));
    assert_eq!(st.inner.snapshot().unwrap().len(), FILE_LEN);
    assert_ne!(before, st.inner.snapshot());
    // v2: primary, decoy and panic sessions all return Ok(()) and leave the format alone.
    let (v, st, _) = setup();
    v.open_admin(PRIMARY).unwrap().session_mut().upgrade_to_v2().unwrap();
    v.unlock(PRIMARY).unwrap().upgrade_to_v2().unwrap();
    v.unlock(DECOY).unwrap().upgrade_to_v2().unwrap();
    v.unlock(PANIC).unwrap().upgrade_to_v2().unwrap();
    assert_eq!(st.inner.snapshot().unwrap().len(), V2_FILE_LEN);
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
}

#[test]
fn v2_panic_session_saves_like_the_decoy() {
    let (v, _, _) = setup();
    v.open_admin(PRIMARY).unwrap().session_mut().upgrade_to_v2().unwrap();
    let mut panic = v.unlock(PANIC).unwrap();
    panic.save(p("edited")).unwrap();
    assert_eq!(secret(&v, DECOY).unwrap(), "edited");
    // A stale panic session is refused after the decoy PIN rotates, as a stale decoy session is.
    let mut stale = v.unlock(PANIC).unwrap();
    v.unlock(DECOY).unwrap().change_pin(b"2468").unwrap();
    assert!(stale.save(p("late")).is_err());
    assert_eq!(secret(&v, b"2468").unwrap(), "edited");
}

#[test]
fn change_pin_rejects_an_empty_pin_without_touching_storage() {
    let (v, st, _) = setup();
    let mut session = v.unlock(DECOY).unwrap();
    let count = || (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst));
    let before = count();
    assert!(matches!(session.change_pin(b""), Err(Error::InvalidArgument("PIN must not be empty"))));
    assert_eq!(before, count(), "v1");
    v.open_admin(PRIMARY).unwrap().session_mut().upgrade_to_v2().unwrap();
    let mut session = v.unlock(DECOY).unwrap();
    let before = count();
    assert!(matches!(session.change_pin(b""), Err(Error::InvalidArgument("PIN must not be empty"))));
    assert_eq!(before, count(), "v2");
}

#[test]
fn open_admin_rejects_an_empty_pin_like_unlock() {
    let (v, st, _) = setup();
    let (loads, stores) = (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst));
    assert!(matches!(v.open_admin(b""), Err(Error::InvalidArgument(_))));
    assert_eq!((loads, stores), (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst)));
}

/// Two primary sessions: one saves new settings, the other migrates. The migration reads the stored profile, so the
/// new settings survive; the migrating handle refreshes its copy too, but other open handles keep theirs, which is why
/// docs/API.md says to close every handle and reopen after a migration.
#[test]
fn v2_migration_keeps_settings_saved_by_another_session() {
    let (v, st, _) = setup();
    let mut saver = v.unlock(PRIMARY).unwrap();
    let mut migrator = v.unlock(PRIMARY).unwrap();
    saver.set_settings(b"saved elsewhere").unwrap();
    migrator.upgrade_to_v2().unwrap();
    assert_eq!(st.inner.snapshot().unwrap().len(), V2_FILE_LEN);
    let reopened = v.unlock(PRIMARY).unwrap();
    assert_eq!(reopened.settings(), b"saved elsewhere");
    assert_eq!(reopened.secret(), b"real");
    assert_eq!(v.open_admin(PRIMARY).unwrap().session().settings(), b"saved elsewhere");
    // The migrating handle itself now holds the stored profile.
    assert_eq!(migrator.settings(), b"saved elsewhere");
}

#[test]
fn v2_new_profiles_and_reuse() {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(st.clone(), opts());
    let mut admin = v.create(fast(), PRIMARY, p("real")).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    let id = admin.add_decoy(DECOY, p("first")).unwrap();
    let mut old = v.unlock(DECOY).unwrap();
    admin.remove(id).unwrap();
    let id = admin.add_decoy(DECOY, p("second")).unwrap();
    assert!(old.change_pin(b"evil").is_err());
    let panic = admin.add_panic(PANIC, id, &[]).unwrap();
    admin.change_pin(PinTarget::Profile(panic), b"wipe").unwrap();
    let reopened = Vault::new(st, opts());
    assert!(reopened.unlock(PANIC).is_err());
    reopened.unlock(DECOY).unwrap().change_pin(b"next").unwrap();
    assert_eq!(secret(&reopened, b"wipe").unwrap(), "second");
    assert_eq!(secret(&reopened, b"next").unwrap(), "second");
}

#[test]
fn v2_device_bound_file_reopens_and_preserves_attempt_budget() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    let open = |byte| {
        Vault::new(
            FileStorage::new(&path),
            VaultOptions { device_secret: Some([byte; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() },
        )
    };
    let vault = open(1);
    let mut admin = vault.create(CreateOptions { max_attempts: 2, ..fast() }, PRIMARY, p("real")).unwrap();
    admin.add_decoy(DECOY, p("other")).unwrap();
    let mut primary = vault.unlock(PRIMARY).unwrap();
    assert!(vault.unlock(b"wrong").is_err());
    primary.upgrade_to_v2().unwrap();
    assert!(open(2).unlock(PRIMARY).is_err());
    let mut other = open(1).unlock(DECOY).unwrap();
    other.change_pin(b"2468").unwrap();
    assert_eq!(secret(&open(1), b"2468").unwrap(), "other");
    assert!(open(1).unlock(DECOY).is_err());
    assert!(open(1).unlock(PRIMARY).is_err());
    assert!(open(1).unlock(b"2468").is_err());
}

#[test]
fn failed_v2_writes_leave_the_previous_credentials_usable() {
    #[derive(Default)]
    struct Fault {
        inner: MemoryStorage,
        fail: std::sync::atomic::AtomicBool,
    }
    impl Storage for Fault {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> io::Result<()> {
            if self.fail.swap(false, Ordering::SeqCst) {
                return Err(io::Error::other("write refused"));
            }
            self.inner.store(bytes)
        }
    }
    let st = Arc::new(Fault::default());
    let v = Vault::new(st.clone(), opts());
    let mut admin = v.create(fast(), PRIMARY, p("real")).unwrap();
    admin.add_decoy(DECOY, p("other")).unwrap();
    let before = st.inner.snapshot();
    st.fail.store(true, Ordering::SeqCst);
    assert!(admin.session_mut().upgrade_to_v2().is_err());
    assert_eq!(before, st.inner.snapshot());
    assert_eq!(secret(&v, DECOY).unwrap(), "other");
    admin.session_mut().upgrade_to_v2().unwrap();
    let mut session = v.unlock(DECOY).unwrap();
    let before = st.inner.snapshot();
    st.fail.store(true, Ordering::SeqCst);
    assert!(session.change_pin(b"next").is_err());
    assert_eq!(before, st.inner.snapshot());
    assert!(v.unlock(b"next").is_err());
    assert_eq!(secret(&v, DECOY).unwrap(), "other");
    assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
}

#[test]
fn upgrade_with_decoys_needs_a_device_secret_but_a_primary_only_vault_does_not() {
    let strict = || VaultOptions { allow_without_device_secret: false, ..opts() };
    let st = Arc::new(MemoryStorage::new());
    let mut admin = Vault::new(st.clone(), opts()).create(fast(), PRIMARY, p("real")).unwrap();
    admin.add_decoy(DECOY, p("decoy")).unwrap();
    let v = Vault::new(st.clone(), strict());
    let mut admin = v.open_admin(PRIMARY).unwrap();
    assert!(matches!(admin.session_mut().upgrade_to_v2(), Err(Error::InvalidArgument(_))));
    assert_eq!(st.snapshot().unwrap().len(), FILE_LEN);
    let solo = Vault::new(MemoryStorage::new(), strict());
    let mut admin = solo.create(fast(), PRIMARY, p("real")).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
}

/// `Admin::session_mut` lets a caller put another session into the handle. A decoy's session there must not become an
/// uncounted way to test PINs.
#[test]
fn v2_admin_with_a_decoy_session_tells_nothing_about_other_pins() {
    let (v, _, _) = setup();
    let mut admin = v.open_admin(PRIMARY).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    for typed in [DECOY, PANIC] {
        *admin.session_mut() = v.unlock(typed).unwrap();
        for guess in [PRIMARY, DECOY, PANIC, b"2468"] {
            assert!(matches!(admin.change_pin(PinTarget::Primary, guess), Err(Error::Corrupt)), "{guess:?}");
        }
    }
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
}

/// A storage sized for v1 files only loses a vault that is migrated: the conformance check has to find it.
#[test]
fn conformance_finds_a_storage_that_cannot_hold_a_v2_file() {
    struct Short(MemoryStorage);
    impl Storage for Short {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            self.0.load()
        }
        fn store(&self, bytes: &[u8]) -> io::Result<()> {
            self.0.store(&bytes[..bytes.len().min(FILE_LEN)])
        }
    }
    use duress_core::conformance::{check_storage, Outcome};
    let checks = check_storage(Arc::new(Short(MemoryStorage::new())), None, false);
    let failed: Vec<_> = checks.iter().filter(|c| c.outcome == Outcome::Failed).map(|c| c.name).collect();
    assert_eq!(failed, ["round_trip", "binary_safe", "replaces"], "{checks:?}");
}

/// Management refuses an empty new PIN before it reads the vault.
#[test]
fn management_rejects_an_empty_pin_without_touching_storage() {
    let (v, st, d) = setup();
    let mut a = v.open_admin(PRIMARY).unwrap();
    let count = || (st.loads.load(Ordering::SeqCst), st.stores.load(Ordering::SeqCst));
    let before = count();
    assert!(matches!(a.add_decoy(b"", p("x")), Err(Error::InvalidArgument(_))));
    assert!(matches!(a.add_panic(b"", d, &[]), Err(Error::InvalidArgument(_))));
    assert!(matches!(a.change_pin(PinTarget::Primary, b""), Err(Error::InvalidArgument(_))));
    assert!(matches!(a.change_pin(PinTarget::Profile(d), b""), Err(Error::InvalidArgument(_))));
    assert_eq!(count(), before);
}

/// 32 zero bytes are what a failed key fetch or a buffer wiped too early leaves behind, and they give the same outer
/// key as no secret at all. No new vault and no new decoy or panic PIN is built on them, but a vault that already
/// exists stays readable.
#[test]
fn an_all_zero_device_secret_counts_as_missing() {
    let with = |device_secret, allow| VaultOptions {
        device_secret,
        min_unlock_duration: Duration::ZERO,
        allow_without_device_secret: allow,
    };
    let st = Arc::new(MemoryStorage::new());
    for allow in [false, true] {
        let v = Vault::new(st.clone(), with(Some([0; 32]), allow));
        assert!(matches!(v.create(fast(), PRIMARY, p("real")), Err(Error::InvalidArgument(_))));
        assert!(st.snapshot().is_none());
    }
    // Any other secret is accepted, a repeated byte included: the test vectors use such secrets.
    Vault::new(st, with(Some([1; 32]), false)).create(fast(), PRIMARY, p("real")).unwrap();
}

/// A file of a newer version is not damage: it has its own error for every call and is never written, so an app does
/// not answer an app downgrade with "restore from the seed".
#[test]
fn a_file_of_a_newer_version_has_its_own_error() {
    let (v, st, _) = setup();
    let original = st.inner.snapshot().unwrap();
    let with = |version: u8, len: usize| {
        let mut f = original.clone();
        f.resize(len, 0);
        f[0] = version;
        f
    };
    let mut session = v.unlock(PRIMARY).unwrap();
    for file in [with(3, FILE_LEN), with(3, V2_FILE_LEN), with(4, 1), with(15, FILE_LEN - 1)] {
        st.inner.replace(Some(file.clone()));
        assert!(matches!(v.unlock(PRIMARY), Err(Error::UnsupportedVersion)));
        assert!(matches!(v.open_admin(b"9999"), Err(Error::UnsupportedVersion)));
        assert!(matches!(session.set_settings(b"x".to_vec()), Err(Error::UnsupportedVersion)));
        assert!(matches!(v.create(fast(), PRIMARY, p("real")), Err(Error::AlreadyInitialized)));
        assert_eq!(st.inner.snapshot().unwrap(), file);
    }
    // Version 0 never existed, a high byte is damage, and versions 1 and 2 have one length each.
    let damaged = [with(0, FILE_LEN), with(16, FILE_LEN), with(0xff, FILE_LEN), with(1, FILE_LEN + 1), with(1, 1)];
    let damaged_v2 = [with(1, V2_FILE_LEN), with(2, FILE_LEN), with(2, V2_FILE_LEN), with(2, 1)];
    for file in damaged.into_iter().chain(damaged_v2) {
        st.inner.replace(Some(file));
        assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)));
    }
}

/// The names of a decoy's files are available to the primary profile, so that removing the decoy can delete exactly
/// those files.
#[test]
fn admin_names_a_decoys_files() {
    let (v, st, d) = setup();
    let a = v.open_admin(PRIMARY).unwrap();
    let expected = v.unlock(DECOY).unwrap().blob_name("db");
    let before = st.inner.snapshot();
    assert_eq!(a.blob_name(d, "db").unwrap(), expected);
    assert_ne!(a.blob_name(d, "db").unwrap(), a.session().blob_name("db"));
    let panic = a.profiles().unwrap().into_iter().find(|i| i.kind == ProfileKind::Panic).unwrap().id;
    assert!(matches!(a.blob_name(panic, "db"), Err(Error::InvalidArgument(_))));
    let free =
        (0..=SLOT_COUNT as u8).map(ProfileId::from_raw).find(|i| a.profiles().unwrap().iter().all(|p| p.id != *i));
    assert!(matches!(a.blob_name(free.unwrap(), "db"), Err(Error::UnknownProfile)));
    assert_eq!(st.inner.snapshot(), before);
}

#[test]
fn delete_removes_the_vault_and_a_new_one_can_be_created() {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(st.clone(), opts());
    v.delete().unwrap(); // nothing there: not an error
    let mut old = v.create(fast(), PRIMARY, p("real")).unwrap();
    v.delete().unwrap();
    assert!(!v.is_initialized().unwrap());
    assert!(matches!(v.unlock(PRIMARY), Err(Error::NotInitialized)));
    assert!(matches!(old.session_mut().set_settings(b"x".to_vec()), Err(Error::NotInitialized)));
    assert!(st.snapshot().is_none(), "a session of the deleted vault wrote it back");

    v.create(fast(), PRIMARY, p("new")).unwrap();
    assert!(matches!(old.session_mut().set_settings(b"x".to_vec()), Err(Error::Corrupt)));
    assert_eq!(secret(&v, PRIMARY).unwrap(), "new");
    // A damaged vault can be deleted too.
    st.replace(Some(vec![0xff; 10]));
    v.delete().unwrap();
    assert!(st.snapshot().is_none());
}

/// A storage that does not implement `delete` says so and keeps its data.
#[test]
fn delete_is_an_error_where_the_storage_does_not_support_it() {
    let (v, st, _) = setup();
    assert!(matches!(v.delete(), Err(Error::Io(e)) if e.kind() == io::ErrorKind::Unsupported));
    assert!(st.inner.snapshot().is_some());
}

/// Giving up management leaves an ordinary session of the primary profile that still saves.
#[test]
fn an_admin_handle_becomes_the_primary_session() {
    let (v, _, _) = setup();
    let admin = v.open_admin(PRIMARY).unwrap();
    let name = admin.session().blob_name("db");
    let mut session = admin.into_session();
    assert_eq!(session.blob_name("db"), name);
    session.save(p("saved")).unwrap();
    assert_eq!(v.unlock(PRIMARY).unwrap().secret(), b"saved");
}

/// A panic PIN wipes the other decoys it was told to, once each, and keeps the one it opens.
#[test]
fn panic_also_wipes_the_listed_decoys() {
    let (v, _, opens) = setup();
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let panics: Vec<_> =
        admin.profiles().unwrap().into_iter().filter(|i| i.kind == ProfileKind::Panic).map(|i| i.id).collect();
    for id in panics {
        admin.remove(id).unwrap();
    }
    let other = admin.add_decoy(b"5550", p("other")).unwrap();
    admin.add_panic(b"9119", opens, &[other, other]).unwrap();
    v.unlock(b"9119").unwrap();
    assert!(matches!(v.unlock(b"5550"), Err(Error::InvalidPin)));
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
    assert!(v.unlock(DECOY).is_ok());
}
