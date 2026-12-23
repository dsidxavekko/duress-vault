//! Handles, locks and interrupted writes around the v2 migration and session PIN changes (SPEC, "Experimental v2").

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use duress_core::{
    CreateOptions, Error, KdfParams, LockFile, MemoryStorage, PinTarget, Profile, Storage, StorageLock, Vault,
    VaultOptions, MAX_SESSION_ROTATIONS,
};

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

fn create(vault: &Vault) -> duress_core::Admin {
    vault.create(CreateOptions { kdf: KDF, max_attempts: 0 }, PRIMARY, profile("real")).unwrap()
}

/// A handle opened before the migration, or before a PIN change, must not report a successful upgrade.
#[test]
fn a_stale_handle_cannot_upgrade() {
    let vault = Vault::new(MemoryStorage::new(), options(Duration::ZERO));
    let mut a = create(&vault);
    let mut stale = vault.unlock(PRIMARY).unwrap();
    a.session_mut().upgrade_to_v2().unwrap();
    assert!(matches!(stale.upgrade_to_v2(), Err(Error::InvalidPin)), "opened on v1");
    let mut stale = vault.unlock(PRIMARY).unwrap();
    vault.open_admin(PRIMARY).unwrap().change_pin(PinTarget::Primary, b"121212").unwrap();
    assert!(matches!(stale.upgrade_to_v2(), Err(Error::InvalidPin)), "opened before a PIN change");
}

/// A storage whose `n`-th lock call first lets another handle act: a change between the two locked parts of a call.
struct Interleave {
    inner: Arc<MemoryStorage>,
    countdown: Arc<AtomicUsize>,
    act: Box<dyn Fn(&Vault) + Send + Sync>,
    other: Vault,
}

impl Storage for Interleave {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.store(bytes)
    }
    fn lock(&self) -> std::io::Result<StorageLock> {
        if self.countdown.load(SeqCst) > 0 && self.countdown.fetch_sub(1, SeqCst) == 1 {
            (self.act)(&self.other);
        }
        self.inner.lock()
    }
}

/// A session PIN change checks its handle again under the second lock: a PIN that another handle set, or a panic that
/// ran, while Argon2id was running is not overwritten.
#[test]
fn a_change_made_while_argon2id_runs_is_not_overwritten() {
    let inner = Arc::new(MemoryStorage::new());
    let setup = Vault::new(inner.clone(), options(Duration::ZERO));
    let mut admin = create(&setup);
    let decoy = admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.add_panic(PANIC, decoy, &[]).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();

    let countdown = Arc::new(AtomicUsize::new(0));
    let act = Box::new(|v: &Vault| v.unlock(DECOY).unwrap().change_pin(b"333333").unwrap());
    let other = Vault::new(inner.clone(), options(Duration::ZERO));
    let vault = Vault::new(
        Interleave { inner: inner.clone(), countdown: countdown.clone(), act, other },
        options(Duration::ZERO),
    );
    let mut s = vault.unlock(DECOY).unwrap();
    countdown.store(2, SeqCst);
    assert!(matches!(s.change_pin(b"444444"), Err(Error::InvalidPin)));
    assert_eq!(countdown.load(SeqCst), 0, "the other handle never acted");
    assert!(setup.unlock(b"333333").is_ok(), "the other handle's PIN was overwritten");
    assert!(setup.unlock(b"444444").is_err());
}

/// The count of a session PIN change is on disk before the answer is known: with the second write failing, the count
/// has still gone up, and the stored PINs are the old ones.
#[test]
fn a_session_change_is_counted_before_it_answers() {
    struct FailAt(Arc<MemoryStorage>, Arc<AtomicU64>);
    impl Storage for FailAt {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.0.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            if self.1.load(SeqCst) > 0 && self.1.fetch_sub(1, SeqCst) == 1 {
                return Err(std::io::Error::other("disk full"));
            }
            self.0.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StorageLock> {
            self.0.lock()
        }
    }
    let inner = Arc::new(MemoryStorage::new());
    let fail = Arc::new(AtomicU64::new(0));
    let vault = Vault::new(FailAt(inner.clone(), fail.clone()), options(Duration::ZERO));
    let mut admin = create(&vault);
    admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    for n in 0..MAX_SESSION_ROTATIONS {
        let mut s = vault.unlock(DECOY).unwrap();
        fail.store(2, SeqCst); // the second write of this call fails
        let guess: &[u8] = if n % 2 == 0 { PRIMARY } else { b"444444" };
        assert!(matches!(s.change_pin(guess), Err(Error::Io(_))), "change {n}");
    }
    let mut s = vault.unlock(DECOY).unwrap();
    assert!(matches!(s.change_pin(b"555555"), Err(Error::PinChangeLimit)), "an interrupted change was not counted");
}

/// Every read and write of these calls happens while the storage lock is held, or another process could slip in
/// between them.
#[test]
fn every_access_holds_the_storage_lock() {
    struct Watched {
        inner: MemoryStorage,
        lock: LockFile,
        path: std::path::PathBuf,
        accesses: AtomicUsize,
    }
    impl Watched {
        fn check(&self) {
            // The lock belongs to an open file, so a second one gets it exactly when nobody holds it.
            let second = std::fs::File::options().write(true).open(&self.path).expect("the lock was never taken");
            assert!(second.try_lock().is_err(), "storage access without the lock");
            self.accesses.fetch_add(1, SeqCst);
        }
    }
    impl Storage for Watched {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.check();
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.check();
            self.inner.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StorageLock> {
            self.lock.acquire()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.lock");
    let st = Arc::new(Watched {
        inner: MemoryStorage::new(),
        lock: LockFile::new(&path),
        path,
        accesses: AtomicUsize::new(0),
    });
    let vault = Vault::new(st.clone(), options(Duration::ZERO));
    let mut admin = create(&vault);
    let decoy = admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.add_panic(PANIC, decoy, &[]).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    admin.change_pin(PinTarget::Primary, b"121212").unwrap();
    admin.change_pin(PinTarget::Profile(decoy), b"232323").unwrap();
    for (pin, new) in [(&b"121212"[..], b"111111"), (b"232323", b"222222"), (PANIC, b"333333")] {
        let mut s = vault.unlock(pin).unwrap();
        s.change_pin(new).unwrap();
        s.save(profile("saved")).unwrap();
    }
    assert!(st.accesses.load(SeqCst) > 20);
}
