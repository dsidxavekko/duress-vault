//! Locking (`Storage::lock`): two `Vault`s on one file or one in-memory storage must not lose updates, and the
//! file lock must hold against another process.
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"482915";

fn opts() -> VaultOptions {
    VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true }
}

/// Without a shared lock, two vaults on one file interleave read–change–write and lose counted attempts, so
/// auto-wipe would come late or never. With it, exactly `max_attempts` wrong PINs wipe the vault.
#[test]
fn two_vaults_on_one_file_count_every_attempt() {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 6;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let create = CreateOptions {
        kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 },
        max_attempts: (THREADS * PER_THREAD) as u32,
    };
    Vault::new(FileStorage::new(&path), opts())
        .create(create, PRIMARY, Profile::new(b"real".to_vec(), b"{}".to_vec()))
        .unwrap();

    std::thread::scope(|s| {
        for t in 0..THREADS {
            // A separate Vault (and file handle) per thread, as separate processes or Flutter isolates would have.
            let v = Vault::new(FileStorage::new(&path), opts());
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    let pin = format!("9{t}{i:04}");
                    assert!(matches!(v.unlock(pin.as_bytes()), Err(Error::InvalidPin)));
                }
            });
        }
    });

    let v = Vault::new(FileStorage::new(&path), opts());
    assert!(
        matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)),
        "every attempt must be counted, so the last one triggers auto-wipe"
    );
}

/// Many wrong PINs, from `THREADS` separate `Vault`s on `storage`: with a shared lock every attempt is counted, so
/// exactly `THREADS * PER_THREAD` of them trigger auto-wipe.
fn every_attempt_counts<S: Storage + Clone + 'static>(storage: S) {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 6;
    let create = CreateOptions {
        kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 },
        max_attempts: (THREADS * PER_THREAD) as u32,
    };
    Vault::new(storage.clone(), opts())
        .create(create, PRIMARY, Profile::new(b"real".to_vec(), b"{}".to_vec()))
        .unwrap();
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let v = Vault::new(storage.clone(), opts());
            s.spawn(move || {
                for i in 0..PER_THREAD {
                    let pin = format!("9{t}{i:04}");
                    assert!(matches!(v.unlock(pin.as_bytes()), Err(Error::InvalidPin)));
                }
            });
        }
    });
    let v = Vault::new(storage, opts());
    assert!(
        matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)),
        "every attempt must be counted, so the last one triggers auto-wipe"
    );
}

/// `MemoryStorage` shared through an `Arc` locks like a file: separate `Vault`s on it cannot lose attempts.
#[test]
fn two_vaults_on_one_memory_storage_count_every_attempt() {
    every_attempt_counts(Arc::new(MemoryStorage::new()));
}

/// A storage implemented in Rust gets the same guarantee by returning an `InProcessLock` from `lock`.
#[test]
fn custom_storage_with_an_in_process_lock_counts_every_attempt() {
    #[derive(Default)]
    struct Custom {
        bytes: std::sync::Mutex<Option<Vec<u8>>>,
        lock: InProcessLock,
    }
    impl Storage for Custom {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.bytes.lock().unwrap().clone())
        }
        fn store(&self, b: &[u8]) -> std::io::Result<()> {
            *self.bytes.lock().unwrap() = Some(b.to_vec());
            Ok(())
        }
        fn lock(&self) -> std::io::Result<StorageLock> {
            Ok(self.lock.acquire())
        }
    }
    every_attempt_counts(Arc::new(Custom::default()));
}

/// `is_initialized` reads under the storage lock like every other operation (docs/API.md): it waits for a holder,
/// and a storage sees `lock` before `load`.
#[test]
fn is_initialized_takes_the_storage_lock() {
    #[derive(Default)]
    struct Tracing {
        calls: std::sync::Mutex<Vec<&'static str>>,
        lock: InProcessLock,
    }
    impl Storage for Tracing {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.calls.lock().unwrap().push("load");
            Ok(None)
        }
        fn store(&self, _: &[u8]) -> std::io::Result<()> {
            self.calls.lock().unwrap().push("store");
            Ok(())
        }
        fn lock(&self) -> std::io::Result<StorageLock> {
            self.calls.lock().unwrap().push("lock");
            Ok(self.lock.acquire())
        }
    }
    let storage = Arc::new(Tracing::default());
    let vault = Vault::new(storage.clone(), opts());
    assert!(!vault.is_initialized().unwrap());
    assert_eq!(*storage.calls.lock().unwrap(), ["lock", "load"]);

    let held = storage.lock.acquire(); // another process or vault in the middle of a write
    let query = std::thread::spawn(move || {
        let t = Instant::now();
        assert!(!vault.is_initialized().unwrap());
        t.elapsed()
    });
    std::thread::sleep(Duration::from_millis(300));
    drop(held);
    assert!(query.join().unwrap() >= Duration::from_millis(250), "the query did not wait for the lock");
}

/// The in-process lock is released when its holder is dropped, including on a panic, and is exclusive meanwhile.
#[test]
fn in_process_lock_is_exclusive_and_released_on_drop() {
    let lock = InProcessLock::new();
    let held = lock.acquire();
    let other = lock.clone();
    let waiter = std::thread::spawn(move || {
        let t = Instant::now();
        let _l = other.acquire();
        t.elapsed()
    });
    std::thread::sleep(Duration::from_millis(300));
    drop(held);
    assert!(waiter.join().unwrap() >= Duration::from_millis(250), "the second holder did not wait");

    let l = lock.clone();
    let _ = std::thread::spawn(move || {
        let _held = l.acquire();
        panic!("holder panics");
    })
    .join();
    let _again = lock.acquire(); // would block forever if the panicking holder kept it
}

/// The lock blocks another process until it is released.
#[test]
fn lock_excludes_another_process() {
    if let Ok(path) = std::env::var("DURESS_LOCK_CHILD") {
        let _lock = FileStorage::new(&path).lock().unwrap();
        std::fs::write(format!("{path}.ready"), b"").unwrap();
        std::thread::sleep(Duration::from_millis(800));
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["lock_excludes_another_process", "--exact", "--test-threads=1"])
        .env("DURESS_LOCK_CHILD", &path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let ready = format!("{}.ready", path.display());
    let start = Instant::now();
    while !Path::new(&ready).exists() {
        assert!(start.elapsed() < Duration::from_secs(30), "child never took the lock");
        std::thread::sleep(Duration::from_millis(10));
    }

    let t = Instant::now();
    let _lock = FileStorage::new(&path).lock().unwrap();
    let waited = t.elapsed();
    assert!(child.wait().unwrap().success());
    assert!(waited >= Duration::from_millis(400), "lock was not exclusive across processes (waited {waited:?})");
}

/// The lock file holds no data and does not depend on any profile: its name is fixed by the vault file's name.
#[test]
fn lock_file_is_neutral() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    Vault::new(FileStorage::new(&path), opts())
        .create(
            CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 },
            PRIMARY,
            Profile::new(b"real".to_vec(), b"{}".to_vec()),
        )
        .unwrap();
    let mut names: Vec<_> =
        std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["c7", "c7.lock"]);
    assert_eq!(std::fs::metadata(dir.path().join("c7.lock")).unwrap().len(), 0);
}
