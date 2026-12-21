//! Where the vault file lives. Every write replaces the whole file atomically (R8).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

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
}

/// An exclusive lock on a vault's storage, held while it is alive. See [`Storage::lock`].
#[must_use = "the lock is released as soon as this value is dropped"]
pub struct StorageLock {
    _file: Option<File>,
    held: Option<Arc<LockState>>,
}

impl StorageLock {
    /// A lock that holds nothing, for storages that need no locking.
    pub fn none() -> Self {
        Self { _file: None, held: None }
    }
}

impl Drop for StorageLock {
    fn drop(&mut self) {
        if let Some(state) = self.held.take() {
            *state.locked.lock().unwrap_or_else(|e| e.into_inner()) = false;
            state.released.notify_one();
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
        StorageLock { _file: None, held: Some(self.state.clone()) }
    }
}

/// A single file. Pick a neutral file name in the app (R10): nothing about the name should hint at
/// duress or at the number of profiles.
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

    /// `<name><suffix>` next to the vault. Callers check [`FileStorage::check_path`] first, so a path without a file
    /// name never gets here; if it does, the result is still a path that cannot name the vault itself.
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
    no_follow(o)
}

/// Refuses a symlink at the opened path instead of following it (Unix; elsewhere a no-op).
fn no_follow(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    o
}

/// [`no_follow`] plus `O_NONBLOCK`, for reads: opening a FIFO must not wait for a writer.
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
        // `O_NONBLOCK` (in `no_block_no_follow`): opening a FIFO planted at the path must not block; it is refused below.
        let f = match no_block_no_follow(OpenOptions::new().read(true)).open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "vault path is not a regular file"));
        }
        // `O_NONBLOCK` stays set: it has no effect on reads of a regular file, and clearing it needs `fcntl`, which
        // is unsafe (this crate forbids unsafe code).
        let mut b = Vec::with_capacity(FILE_LEN + 1);
        f.take(FILE_LEN as u64 + 1).read_to_end(&mut b)?;
        Ok(Some(b))
    }

    /// The vault calls this while holding [`Storage::lock`]. A leftover temporary file (from a crash, or planted in
    /// its place: another user's file, a symlink) is removed first, so the new one is always created by this call:
    /// `create_new` never follows a symlink and never reuses a file whose permissions someone else chose.
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.check_path()?;
        let tmp = self.tmp_path();
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        {
            let mut f = private(OpenOptions::new().write(true).create_new(true)).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        #[cfg(unix)]
        if let Some(dir) = self.path.parent() {
            let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// `flock` on Unix, `LockFileEx` on Windows, on `<name>.lock`. Advisory: it excludes other users of this
    /// library (any process, any `Vault` instance), not arbitrary programs.
    fn lock(&self) -> io::Result<StorageLock> {
        self.check_path()?;
        LockFile::new(self.lock_path()).acquire()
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
        let f = private(OpenOptions::new().read(true).write(true).create(true).truncate(false)).open(&self.path)?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "lock path is not a regular file"));
        }
        f.lock()?;
        Ok(StorageLock { _file: Some(f), held: None })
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
        self.data.lock().unwrap().clone()
    }

    pub fn replace(&self, bytes: Option<Vec<u8>>) {
        *self.data.lock().unwrap() = bytes;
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
}
