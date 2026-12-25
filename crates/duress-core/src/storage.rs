//! Where the vault file lives. Every write replaces the whole file atomically (R8).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex, Weak};

use crate::format::V2_FILE_LEN as FILE_LEN;

pub trait Storage: Send + Sync {
    /// Returns the stored bytes, or `None` if nothing has been stored yet.
    fn load(&self) -> io::Result<Option<Vec<u8>>>;
    /// Atomically replaces the stored bytes: a reader sees either the old or the new content.
    fn store(&self, bytes: &[u8]) -> io::Result<()>;
    /// Takes an exclusive lock for one read–change–write of the vault, blocking until it is free, so that another
    /// process (or another [`crate::Vault`] on the same file) cannot interleave with it and lose an update — for
    /// example a counted failed attempt. The lock is released when the returned value is dropped.
    ///
    /// The default does nothing. A storage that can be reached through more than one [`crate::Vault`] in a process
    /// should return an [`InProcessLock`] here; one that can be opened from more than one process must also
    /// serialise across processes itself.
    fn lock(&self) -> io::Result<StorageLock> {
        Ok(StorageLock::none())
    }
    /// Removes the stored bytes, so that [`Storage::load`] returns `None` again; storage that holds nothing is not an
    /// error. [`crate::Vault::delete`] calls this while it holds [`Storage::lock`]. Whatever the lock is made of, a
    /// lock file above all, must stay.
    ///
    /// The default is an [`io::ErrorKind::Unsupported`] error.
    fn delete(&self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "this storage cannot delete the vault"))
    }
}

/// An exclusive lock on a vault's storage, held while it is alive. See [`Storage::lock`].
#[must_use = "the lock is released as soon as this value is dropped"]
pub struct StorageLock {
    /// Released in this order.
    parts: Vec<Held>,
}

impl StorageLock {
    /// A lock that holds nothing, for storages that need no locking.
    pub fn none() -> Self {
        Self { parts: Vec::new() }
    }

    /// Both locks as one, for a storage that needs two (an [`InProcessLock`] and a [`LockFile`]). `later`, which was
    /// taken second, is released first. Take them in the same order everywhere, or two holders can wait for each other.
    pub fn and(self, later: StorageLock) -> Self {
        let mut parts = later.parts;
        parts.extend(self.parts);
        Self { parts }
    }

    /// Fails if a lock file held here is no longer the file at its path. Then another process can hold "the same" lock,
    /// so this holder must not write.
    pub(crate) fn check(&self) -> io::Result<()> {
        for part in &self.parts {
            if let Held::File(f) = part {
                if !f.is_at_its_path()? {
                    return Err(io::Error::other("the lock file was deleted or replaced while it was held"));
                }
            }
        }
        Ok(())
    }
}

enum Held {
    File(HeldFile),
    InProcess(#[expect(dead_code, reason = "held only to be released on drop")] HeldState),
}

struct HeldState(Arc<LockState>);

impl Drop for HeldState {
    fn drop(&mut self) {
        *self.0.locked.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0.released.notify_one();
    }
}

/// A lock file that is open and locked.
struct HeldFile {
    file: File,
    path: PathBuf,
}

impl HeldFile {
    /// Blocks until the lock on the file at `path` is free and takes it. The lock belongs to the open file, not to its
    /// name: when the file was deleted while this call waited, the lock it got excludes nobody, so it starts again with
    /// the file that is at the path now.
    fn acquire(path: &Path) -> io::Result<Self> {
        for _ in 0..MAX_LOCK_FILE_CHANGES {
            let file = private(OpenOptions::new().read(true).write(true).create(true).truncate(false)).open(path)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "lock path is not a regular file"));
            }
            retry_interrupted(|| file.lock())?;
            let held = Self { file, path: path.into() };
            if held.is_at_its_path()? {
                return Ok(held);
            }
        }
        Err(io::Error::other("the lock file keeps being replaced"))
    }

    /// Whether the path still names the locked file. Elsewhere than on Unix this only sees that a file is there.
    fn is_at_its_path(&self) -> io::Result<bool> {
        let there = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = self.file.metadata()?;
            Ok((held.dev(), held.ino()) == (there.dev(), there.ino()))
        }
        #[cfg(not(unix))]
        {
            Ok(there.is_file())
        }
    }
}

impl Drop for HeldFile {
    /// Closing the file is not enough: a copy of the descriptor (in a child process, for one) would keep the lock.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// How often one [`LockFile::acquire`] accepts that the file was deleted while it waited.
const MAX_LOCK_FILE_CHANGES: usize = 100;

/// Repeats a call that a signal interrupted.
fn retry_interrupted<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

#[derive(Default)]
struct LockState {
    locked: Mutex<bool>,
    released: Condvar,
}

/// An exclusive lock shared by every [`crate::Vault`] in this process that uses the same storage: each clone
/// refers to the same lock. [`Storage::lock`] of a storage implemented in Rust can return [`InProcessLock::acquire`]
/// so that two `Vault` objects on it cannot interleave a read–change–write (and lose a counted failed attempt). It
/// does not reach other processes.
#[derive(Clone, Default)]
pub struct InProcessLock {
    state: Arc<LockState>,
}

impl InProcessLock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Blocks until the lock is free, then holds it until the returned value is dropped. Not reentrant.
    pub fn acquire(&self) -> StorageLock {
        let mut locked = self.state.locked.lock().unwrap_or_else(|e| e.into_inner());
        while *locked {
            locked = self.state.released.wait(locked).unwrap_or_else(|e| e.into_inner());
        }
        *locked = true;
        StorageLock { parts: vec![Held::InProcess(HeldState(self.state.clone()))] }
    }

    /// The one lock this process has for the lock file at `path`, however the directory is spelled. Threads then
    /// exclude each other even if the file is deleted while one of them holds it.
    fn for_file(path: &Path) -> io::Result<Self> {
        static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<LockState>>>> = LazyLock::new(Mutex::default);
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "lock path has no file name"))?;
        // A directory that cannot be resolved is left to the open call to report.
        let dir = fs::canonicalize(parent(path)).or_else(|_| std::path::absolute(parent(path)))?;
        let key = dir.join(name);
        let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, state| state.strong_count() > 0);
        if let Some(state) = locks.get(&key).and_then(Weak::upgrade) {
            return Ok(Self { state });
        }
        let new = Self::new();
        locks.insert(key, Arc::downgrade(&new.state));
        Ok(new)
    }
}

/// The directory of `path`; `.` for a bare file name.
fn parent(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// A single file. Pick a neutral file name in the app (R10): nothing about the name should hint at
/// duress or at the number of profiles.
///
/// Two more names next to it are taken: `<name>.tmp`, which every write removes and creates anew, and `<name>.lock`.
/// **Never delete the lock file**, not even when the wallet is reset: a process that still holds it would no longer
/// exclude the others. It is empty and says nothing about the vault. Remove a vault with [`crate::Vault::delete`].
pub struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn tmp_path(&self) -> PathBuf {
        self.sibling(".tmp")
    }

    /// The lock file next to the vault (`<name>.lock`). It holds no data; it exists because the vault file itself
    /// is replaced by rename on every write, so a lock on it would not survive the write.
    fn lock_path(&self) -> PathBuf {
        self.sibling(".lock")
    }

    /// `<name><suffix>` next to the vault. Callers check [`FileStorage::check_path`] first.
    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(suffix);
        self.path.with_file_name(name)
    }

    /// A vault path must name a file: `/`, `..` or an empty path would put the temporary and lock files somewhere
    /// unrelated.
    fn check_path(&self) -> io::Result<()> {
        if self.path.file_name().is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "vault path has no file name"));
        }
        Ok(())
    }

    /// Opens the vault's directory for the sync that makes a rename or removal durable. Done before anything changes:
    /// if it fails afterwards, the call reports an error although the change has taken place.
    #[cfg(unix)]
    fn open_dir(&self) -> io::Result<File> {
        File::open(parent(&self.path))
    }
}

/// Removes a file; one that is not there is fine.
fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// New files are readable by their owner only (`0o600` on Unix), and a symlink in place of the file is refused
/// rather than followed. On Android and iOS the app sandbox already keeps other users out; on a desktop the default
/// umask would leave the files readable by them, and anyone who can write the directory could plant a symlink.
fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    no_block_no_follow(o)
}

/// Refuses a symlink at the opened path instead of following it, and does not wait for the other end when the path
/// names a FIFO (Unix; elsewhere a no-op). `O_NONBLOCK` stays set: it has no effect on a regular file, and anything
/// else is refused after opening.
fn no_block_no_follow(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    o
}

impl Storage for FileStorage {
    /// Reads at most `FILE_LEN + 1` bytes: a vault file has a fixed size, so a longer file is corrupt whatever follows,
    /// and a planted multi-gigabyte file must not be read into memory to find that out. A symlink at the vault path
    /// is refused (`Io` error), as for the temporary and lock files: a write would replace the link, not its target,
    /// so following it on read would let a planted link make the vault read something it never wrote.
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.check_path()?;
        let f = match no_block_no_follow(OpenOptions::new().read(true)).open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "vault path is not a regular file"));
        }
        let mut b = Vec::with_capacity(FILE_LEN + 1);
        f.take(FILE_LEN as u64 + 1).read_to_end(&mut b)?;
        Ok(Some(b))
    }

    /// The vault calls this while holding [`Storage::lock`]. A leftover temporary file (from a crash, or planted in
    /// its place: another user's file, a symlink) is removed first, so the new one is always created by this call:
    /// `create_new` never follows a symlink and never reuses a file whose permissions someone else chose.
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.check_path()?;
        #[cfg(unix)]
        let dir = self.open_dir()?;
        let tmp = self.tmp_path();
        remove_if_present(&tmp)?;
        {
            let mut f = private(OpenOptions::new().write(true).create_new(true)).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        #[cfg(unix)]
        dir.sync_all()?;
        Ok(())
    }

    /// `flock` on Unix, `LockFileEx` on Windows, on `<name>.lock`. Advisory: it excludes other users of this
    /// library (any process, any `Vault` instance), not arbitrary programs.
    fn lock(&self) -> io::Result<StorageLock> {
        self.check_path()?;
        LockFile::new(self.lock_path()).acquire()
    }

    /// Removes the vault file and a leftover temporary file, which can hold an older version of it. The lock file stays.
    /// As with every write, the old blocks are released, not overwritten (SPEC §9).
    fn delete(&self) -> io::Result<()> {
        self.check_path()?;
        #[cfg(unix)]
        let dir = self.open_dir()?;
        remove_if_present(&self.tmp_path())?;
        remove_if_present(&self.path)?;
        #[cfg(unix)]
        dir.sync_all()?;
        Ok(())
    }
}

/// A lock file for storage that more than one process can reach, when the bytes themselves do not live in a
/// [`FileStorage`] (a database row, a keychain item, an app-group container). [`Storage::lock`] of such a storage
/// can return [`LockFile::acquire`]; every process must name the same path. Takes the same lock as
/// [`FileStorage`]: `flock` on Unix, `LockFileEx` on Windows, advisory, so it excludes other users of this library,
/// not arbitrary programs. Two acquisitions in one process exclude each other too, but the lock is not reentrant.
///
/// The file holds no data and is created readable by its owner only; a symlink at the path is refused. Pick a
/// neutral name (R10), and never the path of the vault data itself if that file is replaced on write.
///
/// Never delete the file, not even when the vault is deleted: the lock belongs to the file, not to its name, so a
/// process that holds the old file and one that opens a new file do not exclude each other. As a safeguard, a vault
/// checks before every write that the file it locked is still the one at the path, and fails with an I/O error if not.
#[derive(Clone, Debug)]
pub struct LockFile {
    path: PathBuf,
}

impl LockFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Blocks until no other holder has the lock, then holds it until the returned value is dropped.
    pub fn acquire(&self) -> io::Result<StorageLock> {
        let threads = InProcessLock::for_file(&self.path)?.acquire();
        let file = StorageLock { parts: vec![Held::File(HeldFile::acquire(&self.path)?)] };
        Ok(threads.and(file))
    }
}

/// In-memory storage for tests and for platforms that persist bytes themselves. Every [`crate::Vault`] on the same
/// `MemoryStorage` (shared through an `Arc`) is serialised by its [`InProcessLock`].
#[derive(Default)]
pub struct MemoryStorage {
    data: Mutex<Option<Vec<u8>>>,
    lock: InProcessLock,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Option<Vec<u8>> {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn replace(&self, bytes: Option<Vec<u8>>) {
        *self.data.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
    }
}

impl Storage for MemoryStorage {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.snapshot())
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.replace(Some(bytes.to_vec()));
        Ok(())
    }

    fn lock(&self) -> io::Result<StorageLock> {
        Ok(self.lock.acquire())
    }

    fn delete(&self) -> io::Result<()> {
        self.replace(None);
        Ok(())
    }
}

impl<S: Storage + ?Sized> Storage for std::sync::Arc<S> {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        (**self).load()
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        (**self).store(bytes)
    }

    fn lock(&self) -> io::Result<StorageLock> {
        (**self).lock()
    }

    fn delete(&self) -> io::Result<()> {
        (**self).delete()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_storage_works_after_a_panic_while_its_bytes_were_held() {
        let s = std::sync::Arc::new(MemoryStorage::new());
        s.store(b"old").unwrap();
        let held = s.clone();
        let panicked = std::thread::spawn(move || {
            let _bytes = held.data.lock().unwrap();
            panic!("expected by this test");
        });
        assert!(panicked.join().is_err());
        assert!(s.data.is_poisoned());
        assert_eq!(s.load().unwrap().unwrap(), b"old");
        s.store(b"new").unwrap();
        assert_eq!(s.snapshot().unwrap(), b"new");
    }

    #[test]
    fn an_interrupted_lock_call_is_repeated() {
        let mut left = 3;
        let r = retry_interrupted(|| {
            left -= 1;
            if left > 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok("locked")
        });
        assert_eq!((r.unwrap(), left), ("locked", 0));
        let r = retry_interrupted(|| Err::<(), _>(io::ErrorKind::Unsupported.into()));
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    /// Dropping the lock releases it even while a copy of the descriptor is open, as in a child process.
    #[test]
    fn dropping_the_lock_releases_it_although_a_copy_of_the_descriptor_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c7.lock");
        let held = HeldFile::acquire(&path).unwrap();
        let _copy = held.file.try_clone().unwrap();
        drop(held);
        File::open(&path).unwrap().try_lock().expect("the lock is still held through the copy");
    }

    /// Another process that waits for a lock file which is then deleted must end up waiting for the new file. Below
    /// [`InProcessLock`] two threads stand for two processes here: the file lock belongs to the open file.
    #[cfg(unix)]
    #[test]
    fn a_waiter_on_a_deleted_lock_file_moves_on_to_the_new_one() {
        use std::sync::mpsc;
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c7.lock");
        let old = HeldFile::acquire(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let waiting = path.clone();
        std::thread::spawn(move || tx.send(HeldFile::acquire(&waiting).unwrap().is_at_its_path().unwrap()));
        std::thread::sleep(Duration::from_millis(200)); // the thread now waits for the old file
        fs::remove_file(&path).unwrap();
        let new = HeldFile::acquire(&path).unwrap();
        assert!(!old.is_at_its_path().unwrap());
        drop(old);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "two holders at once");
        drop(new);
        assert!(rx.recv_timeout(Duration::from_secs(20)).unwrap());
    }

    #[test]
    fn two_locks_joined_are_both_held_and_both_released() {
        let (a, b) = (InProcessLock::new(), InProcessLock::new());
        let both = a.acquire().and(b.acquire());
        assert!(*a.state.locked.lock().unwrap() && *b.state.locked.lock().unwrap());
        drop(both);
        assert!(!*a.state.locked.lock().unwrap() && !*b.state.locked.lock().unwrap());
    }

    #[test]
    fn a_lock_file_needs_a_name_and_reports_its_path() {
        let lock = LockFile::new("some/dir/..");
        assert_eq!(lock.path(), Path::new("some/dir/.."));
        assert_eq!(lock.acquire().err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    /// Only a missing file means "replaced, try again"; anything else that hides the lock file is an error.
    #[cfg(unix)]
    #[test]
    fn a_lock_path_that_cannot_be_examined_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let file = File::create(&path).unwrap();
        let held = |path| HeldFile { file: file.try_clone().unwrap(), path };
        assert!(held(path.clone()).is_at_its_path().unwrap());
        assert!(!held(dir.path().join("gone")).is_at_its_path().unwrap());
        assert_eq!(held(path.join("below")).is_at_its_path().unwrap_err().kind(), io::ErrorKind::NotADirectory);
    }
}
