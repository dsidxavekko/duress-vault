//! `FileStorage` and `LockFile` against what can go wrong around the vault file: a lock file that is deleted while it
//! is held, planted files, a directory that cannot be synced.
#![cfg(unix)]

use std::io;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use duress_core::*;

const REAL: &[u8] = b"482915";
const DECOY: &[u8] = b"137900";
const PANIC: &[u8] = b"000000";

fn opts() -> VaultOptions {
    VaultOptions { device_secret: Some([7; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() }
}

fn fast() -> CreateOptions {
    CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 }
}

fn profile(secret: &str) -> Profile {
    Profile::new(secret.as_bytes().to_vec(), b"{}".to_vec())
}

fn vault(path: &Path) -> Vault {
    Vault::new(FileStorage::new(path), opts())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// Runs `f` on its own thread: a storage call that blocks for ever fails the test instead of hanging it.
fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{what} blocked"))
}

fn fifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// Within one process the lock belongs to the path, so deleting the file does not let a second holder in.
#[test]
fn deleting_the_lock_file_does_not_admit_a_second_holder_in_this_process() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7.lock");
    let first = LockFile::new(&path).acquire().unwrap();
    std::fs::remove_file(&path).unwrap();
    let (tx, rx) = mpsc::channel();
    // Another spelling of the same path.
    let other = dir.path().join(".").join("c7.lock");
    std::thread::spawn(move || {
        let second = LockFile::new(other).acquire();
        tx.send(second.map(drop)).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "two holders at once");
    drop(first);
    rx.recv_timeout(Duration::from_secs(20)).expect("the lock was never released").unwrap();
}

/// A holder whose lock file was deleted or replaced no longer excludes other processes, so it must not write.
#[test]
fn a_holder_whose_lock_file_is_gone_does_not_write() {
    struct Interfering {
        inner: FileStorage,
        armed: AtomicBool,
        replace: bool,
    }
    impl Storage for Interfering {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let lock = sibling(self.inner.path(), ".lock");
                std::fs::remove_file(&lock)?;
                if self.replace {
                    std::fs::write(&lock, b"")?;
                }
            }
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> io::Result<()> {
            self.inner.store(bytes)
        }
        fn lock(&self) -> io::Result<StorageLock> {
            self.inner.lock()
        }
    }
    for replace in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c7");
        vault(&path).create(fast(), REAL, profile("real")).unwrap();
        let storage = Arc::new(Interfering { inner: FileStorage::new(&path), armed: AtomicBool::new(false), replace });
        let v = Vault::new(storage.clone(), opts());
        let mut session = v.unlock(REAL).unwrap();
        let before = std::fs::read(&path).unwrap();

        storage.armed.store(true, Ordering::SeqCst);
        assert!(matches!(v.unlock(REAL), Err(Error::Io(_))), "replace = {replace}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        storage.armed.store(true, Ordering::SeqCst);
        assert!(matches!(session.set_settings(b"new".to_vec()), Err(Error::Io(_))));
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // The next call locks the file that is there now, so nothing stays broken.
        assert_eq!(v.unlock(REAL).unwrap().secret(), b"real");
    }
}

fn child(test: &str, path: &Path, pin: &[u8]) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--test-threads=1"])
        .env("DURESS_FILE_CHILD", path)
        .env("DURESS_FILE_CHILD_PIN", std::str::from_utf8(pin).unwrap())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

/// In the child: one ordinary unlock, whatever its result, then exit.
fn is_child() -> bool {
    let Ok(path) = std::env::var("DURESS_FILE_CHILD") else { return false };
    let _ = vault(Path::new(&path)).unlock(std::env::var("DURESS_FILE_CHILD_PIN").unwrap().as_bytes());
    true
}

/// Waits until the child has counted its attempt, that is, until it runs Argon2id while holding the lock.
fn wait_for_first_write(path: &Path, before: &[u8]) {
    let t = Instant::now();
    while std::fs::read(path).unwrap() == before {
        assert!(t.elapsed() < Duration::from_secs(30), "the child never wrote");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Slow enough that the child is still in Argon2id when the parent acts.
fn slow() -> CreateOptions {
    CreateOptions { kdf: KdfParams { m_cost_kib: 64 * 1024, t_cost: 4, p_cost: 1 }, max_attempts: 0 }
}

/// Another process is in the middle of an attempt when something deletes the lock file and a panic PIN is entered.
/// The older process must not write its copy of the file back over the completed wipe.
#[test]
fn a_completed_panic_is_not_undone_by_an_older_process() {
    if is_child() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = vault(&path);
    let mut admin = v.create(slow(), REAL, profile("real")).unwrap();
    let d = admin.add_decoy(DECOY, profile("decoy")).unwrap();
    admin.add_panic(PANIC, d, &[]).unwrap();
    let before = std::fs::read(&path).unwrap();

    let mut c = child("a_completed_panic_is_not_undone_by_an_older_process", &path, b"999999");
    wait_for_first_write(&path, &before);
    let signal = |s: &str| assert!(Command::new("kill").args([s, &c.id().to_string()]).status().unwrap().success());
    signal("-STOP");
    std::fs::remove_file(sibling(&path, ".lock")).unwrap();
    assert_eq!(v.unlock(PANIC).unwrap().secret(), b"decoy");
    signal("-CONT");
    assert!(c.wait().unwrap().success());
    assert!(matches!(v.unlock(REAL), Err(Error::InvalidPin)), "the wipe was undone");
}

/// "Reset and restore" while another process unlocks: `delete` waits for it, so the old vault does not come back over
/// the new one.
#[test]
fn delete_waits_for_a_running_unlock_of_another_process() {
    if is_child() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = vault(&path);
    v.create(slow(), REAL, profile("old")).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut c = child("delete_waits_for_a_running_unlock_of_another_process", &path, REAL);
    wait_for_first_write(&path, &before);
    v.delete().unwrap();
    v.create(fast(), b"777777", profile("new")).unwrap();
    assert!(c.wait().unwrap().success());
    assert_eq!(v.unlock(b"777777").unwrap().secret(), b"new");
    assert!(matches!(v.unlock(REAL), Err(Error::InvalidPin)));
}

/// `delete` takes the vault and a leftover temporary file (an older version of it) and leaves the lock file, unchanged.
#[test]
fn delete_keeps_the_lock_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = vault(&path);
    v.create(fast(), REAL, profile("real")).unwrap();
    std::fs::write(sibling(&path, ".tmp"), b"left by a crash").unwrap();
    let lock = std::fs::metadata(sibling(&path, ".lock")).unwrap().ino();
    for _ in 0..2 {
        v.delete().unwrap();
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["c7.lock"]);
        assert_eq!(std::fs::metadata(sibling(&path, ".lock")).unwrap().ino(), lock);
    }
}

/// Anything at the vault or lock path that is not a regular file is an error, at once.
#[test]
fn a_fifo_or_directory_at_the_vault_or_lock_path_is_refused_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("v");
    fifo(&p);
    let s = FileStorage::new(&p);
    assert!(within("load of a FIFO", move || s.load()).is_err());
    let s = FileStorage::new(dir.path());
    assert!(within("load of a directory", move || s.load()).is_err());

    let lock = dir.path().join("w.lock");
    fifo(&lock);
    let l = LockFile::new(&lock);
    assert!(within("lock of a FIFO", move || l.acquire().is_err()));
}

#[test]
fn a_path_without_a_file_name_is_refused() {
    for p in ["", "/", ".."] {
        let s = FileStorage::new(p);
        assert_eq!(s.load().unwrap_err().kind(), io::ErrorKind::InvalidInput, "{p:?}");
        assert_eq!(s.store(b"x").unwrap_err().kind(), io::ErrorKind::InvalidInput, "{p:?}");
        assert!(s.lock().is_err());
    }
}

/// The temporary file is always created anew: whatever was planted in its place keeps its content, and the vault does
/// not take over its permissions or its second name.
#[test]
fn a_planted_temporary_file_passes_nothing_on() {
    let dir = tempfile::tempdir().unwrap();
    let (p, tmp, spy) = (dir.path().join("v"), dir.path().join("v.tmp"), dir.path().join("spy"));
    let s = FileStorage::new(&p);
    std::fs::write(&spy, b"old").unwrap();
    std::fs::set_permissions(&spy, std::fs::Permissions::from_mode(0o666)).unwrap();
    std::fs::hard_link(&spy, &tmp).unwrap();
    s.store(b"secret").unwrap();
    assert_eq!(std::fs::read(&spy).unwrap(), b"old", "written through a planted hard link");
    let m = std::fs::metadata(&p).unwrap();
    assert_eq!((m.mode() & 0o777, m.nlink()), (0o600, 1));

    symlink(&spy, &tmp).unwrap();
    s.store(b"secret").unwrap();
    assert_eq!(std::fs::read(&spy).unwrap(), b"old", "written through a planted symlink");
    assert!(!tmp.exists());
}

/// Each write replaces the file: a reader that opened the old one keeps reading the old bytes (R8, SPEC §6).
#[test]
fn a_write_replaces_the_file_and_never_changes_it_in_place() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("v");
    let s = FileStorage::new(&p);
    s.store(&[1; 1000]).unwrap();
    let mut open = std::fs::File::open(&p).unwrap();
    s.store(&[2; 1000]).unwrap();
    let mut old = vec![];
    open.read_to_end(&mut old).unwrap();
    assert_eq!(old, [1; 1000], "the old file was changed in place");
    assert_ne!(std::fs::metadata(&p).unwrap().ino(), open.metadata().unwrap().ino());
}

/// A directory that cannot be opened for the final sync fails the store before anything is replaced: an error must not
/// hide a write that took place.
#[test]
fn a_store_that_cannot_sync_the_directory_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let p = sub.join("v");
    let s = FileStorage::new(&p);
    s.store(b"old").unwrap();
    // Files can be created and renamed in it, but the directory itself cannot be opened.
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o300)).unwrap();
    let privileged = std::fs::File::open(&sub).is_ok(); // root ignores the mode
    let r = s.store(b"new");
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    if privileged {
        return;
    }
    assert!(r.is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"old");
    assert!(!sibling(&p, ".tmp").exists());
}

/// A file that cannot be removed must not be reported as deleted. A directory in its place makes the removal fail for
/// every user, root included.
#[test]
fn delete_reports_a_file_it_cannot_remove() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let v = vault(&path);
    v.create(fast(), REAL, profile("real")).unwrap();

    // The leftover of an older version goes first: if it stays, so does the vault, and the call can be repeated.
    let tmp = sibling(&path, ".tmp");
    std::fs::create_dir(&tmp).unwrap();
    assert!(matches!(v.delete(), Err(Error::Io(_))));
    assert_eq!(v.unlock(REAL).map(|s| s.secret().to_vec()).ok(), None, "a write needs the temporary file");
    std::fs::remove_dir(&tmp).unwrap();
    assert_eq!(v.unlock(REAL).unwrap().secret(), b"real");

    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(v.delete(), Err(Error::Io(_))));
    assert!(path.is_dir());
    std::fs::remove_dir(&path).unwrap();
    v.delete().unwrap();
}
