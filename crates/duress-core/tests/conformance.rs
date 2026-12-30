//! The storage conformance checks: the library's own storages pass, and each kind of broken storage fails the check
//! meant for it (and is not reported as passing anywhere it matters).

use std::io;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use duress_core::conformance::{check_storage, Check, Outcome};
use duress_core::*;

fn outcome(checks: &[Check], name: &str) -> Outcome {
    checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}: {checks:?}")).outcome
}

fn assert_clean(checks: &[Check]) {
    for c in checks {
        assert!(matches!(c.outcome, Outcome::Passed), "{c:?}");
    }
}

const ALL: [&str; 9] = [
    "starts_empty",
    "vault_round_trip",
    "round_trip",
    "binary_safe",
    "replaces",
    "deletes",
    "same_location",
    "whole_files_while_writing",
    "lock_excludes",
];

#[test]
fn memory_storage_passes_every_check() {
    let st = Arc::new(MemoryStorage::new());
    let checks = check_storage(st.clone(), Some(st), true);
    assert_eq!(checks.iter().map(|c| c.name).collect::<Vec<_>>(), ALL);
    assert_clean(&checks);
}

#[test]
fn file_storage_passes_every_check_through_a_second_instance() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let checks = check_storage(Arc::new(FileStorage::new(&path)), Some(Arc::new(FileStorage::new(&path))), true);
    assert_clean(&checks);
}

#[test]
fn optional_checks_are_skipped_not_passed() {
    let checks = check_storage(Arc::new(MemoryStorage::new()), None, false);
    assert_eq!(outcome(&checks, "same_location"), Outcome::Skipped);
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Skipped);
    assert_eq!(outcome(&checks, "vault_round_trip"), Outcome::Passed);
}

#[test]
fn storage_that_holds_data_is_refused_and_left_untouched() {
    let st = Arc::new(MemoryStorage::new());
    st.replace(Some(b"a real vault".to_vec()));
    let checks = check_storage(st.clone(), Some(st.clone()), true);
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].outcome, Outcome::Failed);
    assert!(checks[0].detail.contains("nothing was written"), "{:?}", checks[0]);
    assert_eq!(st.snapshot().unwrap(), b"a real vault");
}

type Bytes = Mutex<Option<Vec<u8>>>;
type LoadFn = fn(&Bytes) -> io::Result<Option<Vec<u8>>>;
type StoreFn = fn(&Bytes, &[u8]) -> io::Result<()>;
type DeleteFn = fn(&Bytes) -> io::Result<()>;

/// A storage whose operations are given by closures over shared bytes, with a working in-process lock.
struct Fake {
    data: Arc<Mutex<Option<Vec<u8>>>>,
    lock: Option<InProcessLock>,
    load: LoadFn,
    store: StoreFn,
    delete: DeleteFn,
}

impl Fake {
    fn new(load: LoadFn, store: StoreFn) -> Self {
        Self { data: Arc::default(), lock: Some(InProcessLock::new()), load, store, delete: plain_delete }
    }
}

fn plain_load(d: &Mutex<Option<Vec<u8>>>) -> io::Result<Option<Vec<u8>>> {
    Ok(d.lock().unwrap().clone())
}

fn plain_store(d: &Mutex<Option<Vec<u8>>>, b: &[u8]) -> io::Result<()> {
    *d.lock().unwrap() = Some(b.to_vec());
    Ok(())
}

fn plain_delete(d: &Mutex<Option<Vec<u8>>>) -> io::Result<()> {
    *d.lock().unwrap() = None;
    Ok(())
}

impl Storage for Fake {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        (self.load)(&self.data)
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        (self.store)(&self.data, bytes)
    }
    fn delete(&self) -> io::Result<()> {
        (self.delete)(&self.data)
    }
    fn lock(&self) -> io::Result<StorageLock> {
        Ok(match &self.lock {
            Some(l) => l.acquire(),
            None => StorageLock::none(),
        })
    }
}

fn run(fake: Fake) -> Vec<Check> {
    let st = Arc::new(fake);
    check_storage(st.clone(), Some(st), true)
}

#[test]
fn the_fake_with_plain_operations_passes() {
    assert_clean(&run(Fake::new(plain_load, plain_store)));
}

#[test]
fn a_storage_that_drops_the_last_byte_fails_round_trip() {
    let checks = run(Fake::new(plain_load, |d, b| plain_store(d, &b[..b.len() - 1])));
    assert_eq!(outcome(&checks, "round_trip"), Outcome::Failed);
    assert!(checks[2].detail.contains("bytes"), "{:?}", checks[2]);
    assert_eq!(outcome(&checks, "vault_round_trip"), Outcome::Failed);
}

#[test]
fn a_storage_that_goes_through_text_fails_binary_safe() {
    let checks = run(Fake::new(plain_load, |d, b| plain_store(d, String::from_utf8_lossy(b).as_bytes())));
    assert_eq!(outcome(&checks, "binary_safe"), Outcome::Failed);
}

#[test]
fn a_storage_that_ignores_later_stores_fails_replaces() {
    let checks = run(Fake::new(plain_load, |d, b| {
        let mut d = d.lock().unwrap();
        if d.is_none() {
            *d = Some(b.to_vec());
        }
        Ok(())
    }));
    assert_eq!(outcome(&checks, "replaces"), Outcome::Failed);
}

#[test]
fn a_delete_that_does_not_delete_fails_deletes() {
    let cases: [(DeleteFn, &str); 4] = [
        (|_| Ok(()), "still returned"),
        // Overwritten with nothing instead of removed: a later `load` returns empty bytes, not `None`.
        (|d| plain_store(d, b""), "still returned 0 bytes"),
        (|_| Err(io::Error::other("busy")), "delete failed: busy"),
        (
            |d| match d.lock().unwrap().take() {
                Some(_) => Ok(()),
                None => Err(io::Error::other("no such file")),
            },
            "delete of the empty storage failed: no such file",
        ),
    ];
    for (delete, reason) in cases {
        let checks = run(Fake { delete, ..Fake::new(plain_load, plain_store) });
        assert_only_failure(&checks, "deletes", reason);
    }
}

/// An instance that deletes only its own copy leaves the vault for every other instance.
#[test]
fn a_delete_the_second_instance_does_not_see_fails_deletes() {
    let kept = Arc::new(Fake::new(plain_load, plain_store));
    let keeps = Fake { data: kept.data.clone(), delete: |_| Ok(()), ..Fake::new(plain_load, plain_store) };
    let checks = check_storage(Arc::new(keeps), Some(kept), false);
    assert_eq!(outcome(&checks, "deletes"), Outcome::Failed);
}

#[test]
fn a_storage_without_delete_gets_a_warning() {
    let checks = run(Fake {
        delete: |_| Err(io::Error::from(io::ErrorKind::Unsupported)),
        ..Fake::new(plain_load, plain_store)
    });
    assert_eq!(outcome(&checks, "deletes"), Outcome::Warning);
}

#[test]
fn a_storage_kept_only_in_the_instance_fails_same_location() {
    let a = Arc::new(Fake::new(plain_load, plain_store));
    let b = Arc::new(Fake::new(plain_load, plain_store));
    let checks = check_storage(a, Some(b), true);
    assert_eq!(outcome(&checks, "round_trip"), Outcome::Passed);
    assert_eq!(outcome(&checks, "same_location"), Outcome::Failed);
    assert_eq!(outcome(&checks, "vault_round_trip"), Outcome::Failed);
}

#[test]
fn a_storage_that_writes_in_place_fails_whole_files_while_writing() {
    let checks = run(Fake::new(plain_load, |d, b| {
        let half = b.len() / 2;
        {
            let mut d = d.lock().unwrap();
            let file = d.get_or_insert_with(Vec::new);
            file.resize(b.len(), 0);
            file[..half].copy_from_slice(&b[..half]);
        }
        std::thread::sleep(Duration::from_micros(200));
        d.lock().unwrap().as_mut().unwrap()[half..].copy_from_slice(&b[half..]);
        Ok(())
    }));
    assert_eq!(outcome(&checks, "round_trip"), Outcome::Passed);
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Failed);
}

#[test]
fn a_storage_that_empties_before_writing_fails_whole_files_while_writing() {
    let checks = run(Fake::new(plain_load, |d, b| {
        *d.lock().unwrap() = None;
        std::thread::sleep(Duration::from_micros(200));
        plain_store(d, b)
    }));
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Failed);
}

#[test]
fn a_storage_without_a_lock_gets_a_warning() {
    let mut fake = Fake::new(plain_load, plain_store);
    fake.lock = None;
    let checks = run(fake);
    assert_eq!(outcome(&checks, "lock_excludes"), Outcome::Warning);
    assert_eq!(outcome(&checks, "vault_round_trip"), Outcome::Passed);
}

#[test]
fn errors_are_reported_with_the_operation() {
    let checks = run(Fake::new(plain_load, |_, _| Err(io::Error::other("disk full"))));
    let round_trip = &checks[2];
    assert_eq!(round_trip.outcome, Outcome::Failed);
    assert!(round_trip.detail.contains("store failed: disk full"), "{round_trip:?}");
    let checks = run(Fake::new(|_| Err(io::Error::other("denied")), plain_store));
    assert_eq!(checks.len(), 1);
    assert!(checks[0].detail.contains("denied"), "{:?}", checks[0]);
}

#[test]
fn file_storage_with_a_lock_file_excludes_across_instances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    // Two instances never share an in-process lock: only the lock file can make the second wait.
    struct Two(FileStorage);
    impl Storage for Two {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            self.0.load()
        }
        fn store(&self, b: &[u8]) -> io::Result<()> {
            self.0.store(b)
        }
        fn delete(&self) -> io::Result<()> {
            self.0.delete()
        }
        fn lock(&self) -> io::Result<StorageLock> {
            LockFile::new(self.0.path().with_extension("lk")).acquire()
        }
    }
    let checks =
        check_storage(Arc::new(Two(FileStorage::new(&path))), Some(Arc::new(Two(FileStorage::new(&path)))), true);
    assert_clean(&checks);
}

/// Two instances on one location whose `store` writes in place behind a monitor that belongs to the instance (a
/// `@Synchronized` method, a Swift actor): only a read through the other instance can see the half-written file.
#[test]
fn an_in_place_storage_behind_a_per_instance_monitor_fails_whole_files_while_writing() {
    struct Monitored {
        data: Arc<Bytes>,
        monitor: Mutex<()>,
        lock: InProcessLock,
    }
    impl Storage for Monitored {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            let _m = self.monitor.lock().unwrap();
            plain_load(&self.data)
        }
        fn store(&self, b: &[u8]) -> io::Result<()> {
            let _m = self.monitor.lock().unwrap();
            let half = b.len() / 2;
            {
                let mut data = self.data.lock().unwrap();
                let file = data.get_or_insert_with(Vec::new);
                file.resize(b.len(), 0); // v1 and v2 files differ in length
                file[..half].copy_from_slice(&b[..half]);
            }
            std::thread::sleep(Duration::from_micros(200));
            self.data.lock().unwrap().as_mut().unwrap()[half..].copy_from_slice(&b[half..]);
            Ok(())
        }
        fn lock(&self) -> io::Result<StorageLock> {
            Ok(self.lock.acquire())
        }
    }
    let (data, lock) = (Arc::<Bytes>::default(), InProcessLock::new());
    let make = || Arc::new(Monitored { data: data.clone(), monitor: Mutex::new(()), lock: lock.clone() });
    let checks = check_storage(make(), Some(make()), true);
    assert_eq!(outcome(&checks, "same_location"), Outcome::Passed);
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Failed);
}

/// A lock that belongs to the instance instead of the location lets a second instance write at the same time.
#[test]
fn a_lock_that_covers_only_one_instance_fails_lock_excludes() {
    let data = Arc::<Bytes>::default();
    let make = || {
        let mut fake = Fake::new(plain_load, plain_store);
        fake.data = data.clone();
        Arc::new(fake)
    };
    let checks = check_storage(make(), Some(make()), true);
    assert_eq!(outcome(&checks, "same_location"), Outcome::Passed);
    assert_eq!(outcome(&checks, "lock_excludes"), Outcome::Failed);
}

#[test]
fn a_storage_that_deletes_before_it_writes_fails_whole_files_while_writing() {
    let checks = run(Fake::new(plain_load, |d, b| {
        *d.lock().unwrap() = None;
        std::thread::sleep(Duration::from_millis(2));
        plain_store(d, b)
    }));
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Failed);
    assert_eq!(outcome(&checks, "replaces"), Outcome::Passed, "only a load during the store can see it");
}

/// Its lock cannot be taken, as with a lock file in a directory that is gone.
struct NoLock(MemoryStorage);

impl Storage for NoLock {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.0.load()
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.0.store(bytes)
    }
    fn lock(&self) -> io::Result<StorageLock> {
        Err(io::Error::other("no lock today"))
    }
}

#[test]
fn a_lock_that_fails_is_reported_with_its_reason() {
    let checks = check_storage(Arc::new(NoLock(MemoryStorage::new())), None, false);
    for name in ["lock_excludes", "vault_round_trip"] {
        assert_eq!(outcome(&checks, name), Outcome::Failed);
    }
    let lock = checks.iter().find(|c| c.name == "lock_excludes").unwrap();
    assert!(lock.detail.contains("no lock today"), "{lock:?}");
}

type Lock = dyn Fn() -> io::Result<StorageLock> + Send + Sync;

/// Memory storage in which each call can be made to misbehave.
struct Scripted {
    data: Arc<MemoryStorage>,
    load: Box<dyn Fn() -> io::Result<()> + Send + Sync>,
    store: Box<dyn Fn() -> io::Result<()> + Send + Sync>,
    lock: Box<Lock>,
}

impl Scripted {
    fn new(data: Arc<MemoryStorage>) -> Self {
        let lock = InProcessLock::new();
        Self { data, load: Box::new(|| Ok(())), store: Box::new(|| Ok(())), lock: Box::new(move || Ok(lock.acquire())) }
    }
}

impl Storage for Scripted {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        (self.load)()?;
        self.data.load()
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        (self.store)()?;
        self.data.store(bytes)
    }
    fn lock(&self) -> io::Result<StorageLock> {
        (self.lock)()
    }
}

/// Whether a call comes from another thread than the one that called this.
fn elsewhere() -> impl Fn() -> bool + Send + Sync {
    let here = std::thread::current().id();
    move || std::thread::current().id() != here
}

fn assert_only_failure(checks: &[Check], name: &str, reason: &str) {
    for c in checks {
        assert_eq!(c.outcome == Outcome::Failed, c.name == name, "{c:?}");
    }
    let failed = checks.iter().find(|c| c.name == name).unwrap();
    assert!(failed.detail.contains(reason), "{failed:?}");
}

#[test]
fn a_load_that_fails_during_a_store_is_reported() {
    let busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut s = Scripted::new(Arc::default());
    let (other, b) = (elsewhere(), busy.clone());
    s.store = Box::new(move || {
        if other() {
            b.store(true, std::sync::atomic::Ordering::SeqCst); // the writer thread of the check
        }
        Ok(())
    });
    s.load = Box::new(move || match busy.load(std::sync::atomic::Ordering::SeqCst) {
        true => Err(io::Error::other("file is busy")),
        false => Ok(()),
    });
    let checks = check_storage(Arc::new(s), None, true);
    assert_only_failure(&checks, "whole_files_while_writing", "load during a store failed: file is busy");
}

#[test]
fn a_store_that_fails_on_another_thread_is_reported() {
    let mut s = Scripted::new(Arc::default());
    let other = elsewhere();
    s.store = Box::new(move || if other() { Err(io::Error::other("wrong thread")) } else { Ok(()) });
    let checks = check_storage(Arc::new(s), None, true);
    assert_only_failure(&checks, "whole_files_while_writing", "store while another thread loads failed: wrong thread");
}

#[test]
fn a_second_lock_that_fails_or_never_comes_is_reported() {
    // Fails at once, fails only after the first holder has let go, and is never granted.
    for (case, reason) in ["failed: no lock", "failed: no lock", "still blocked"].into_iter().enumerate() {
        let mut s = Scripted::new(Arc::default());
        let (other, lock) = (elsewhere(), InProcessLock::new());
        s.lock = Box::new(move || {
            if other() {
                match case {
                    0 => {}
                    1 => drop(lock.acquire()),
                    _ => loop {
                        std::thread::park();
                    },
                }
                return Err(io::Error::other("no lock"));
            }
            Ok(lock.acquire())
        });
        assert_only_failure(&check_storage(Arc::new(s), None, false), "lock_excludes", reason);
    }
}

/// A second instance that shows some other vault: the round trip must compare what the PINs open, not only that they do.
#[test]
fn a_second_instance_with_another_vault_fails_the_round_trip() {
    let elsewhere = |primary: &[u8], extra: Option<&[u8]>| {
        let st = Arc::new(MemoryStorage::new());
        let options =
            VaultOptions { device_secret: Some([0x5a; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() };
        let create = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
        let mut admin = Vault::new(st.clone(), options)
            .create(create, b"conformance-primary", Profile::new(primary, vec![]))
            .unwrap();
        admin.add_decoy(b"conformance-decoy", Profile::new(b"decoy".to_vec(), vec![])).unwrap();
        if let Some(pin) = extra {
            admin.add_decoy(pin, Profile::new(b"extra".to_vec(), vec![])).unwrap();
        }
        st
    };
    for (other, reason) in [
        (elsewhere(b"not this one", None), "a PIN opened the wrong profile"),
        (elsewhere(b"primary", Some(b"conformance-wrong")), "a wrong PIN opened a profile"),
    ] {
        let checks = check_storage(Arc::new(MemoryStorage::new()), Some(other), false);
        let c = checks.iter().find(|c| c.name == "vault_round_trip").unwrap();
        assert_eq!((c.outcome, c.detail.as_str()), (Outcome::Failed, reason));
    }
}

#[test]
fn a_wrong_pin_must_be_refused_as_such_and_not_by_an_io_error() {
    let data = Arc::new(MemoryStorage::new());
    let mut second = Scripted::new(data.clone());
    let loads = std::sync::atomic::AtomicUsize::new(0);
    // One load for each unlock: the two right PINs work, the wrong one meets an error, everything later works again.
    second.load = Box::new(move || match loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
        2 => Err(io::Error::other("read error")),
        _ => Ok(()),
    });
    let checks = check_storage(Arc::new(Scripted::new(data)), Some(Arc::new(second)), false);
    let c = checks.iter().find(|c| c.name == "vault_round_trip").unwrap();
    assert_eq!(c.outcome, Outcome::Failed);
    assert!(c.detail.starts_with("a wrong PIN failed") && c.detail.contains("read error"), "{c:?}");
}

/// Panics in one method when another thread calls it, as an app's storage might on a thread it did not expect.
struct PanicsOffThread {
    inner: MemoryStorage,
    caller: ThreadId,
    in_lock: bool,
}

impl Storage for PanicsOffThread {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        assert!(self.in_lock || std::thread::current().id() == self.caller, "store on another thread");
        self.inner.store(bytes)
    }

    fn lock(&self) -> io::Result<StorageLock> {
        assert!(!self.in_lock || std::thread::current().id() == self.caller, "lock on another thread");
        self.inner.lock()
    }
}

/// Runs the checks on a thread of their own, so that a check that never ends fails the test instead of hanging it.
fn run_off_thread_panic(in_lock: bool) -> Vec<Check> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let caller = std::thread::current().id();
        let storage = PanicsOffThread { inner: MemoryStorage::new(), caller, in_lock };
        let _ = tx.send(check_storage(Arc::new(storage), None, true));
    });
    rx.recv_timeout(Duration::from_secs(60)).expect("check_storage did not return")
}

fn detail<'a>(checks: &'a [Check], name: &str) -> &'a str {
    &checks.iter().find(|c| c.name == name).unwrap().detail
}

#[test]
fn a_store_that_panics_on_the_writing_thread_fails_the_check() {
    let checks = run_off_thread_panic(false);
    assert_eq!(outcome(&checks, "whole_files_while_writing"), Outcome::Failed, "{checks:?}");
    assert!(detail(&checks, "whole_files_while_writing").contains("panicked"), "{checks:?}");
}

#[test]
fn a_lock_that_panics_on_the_second_thread_fails_the_check() {
    let checks = run_off_thread_panic(true);
    assert_eq!(outcome(&checks, "lock_excludes"), Outcome::Failed, "{checks:?}");
    assert!(detail(&checks, "lock_excludes").contains("panicked"), "{checks:?}");
}
