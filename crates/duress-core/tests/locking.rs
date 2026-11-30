//! Cross-process locking of `FileStorage` (`Storage::lock`): two `Vault`s on one file must not lose updates, and
//! the lock must hold against another process.
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use duress_core::*;

const PRIMARY: &[u8] = b"482915";

fn opts() -> VaultOptions {
    VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO }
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
