//! Where the vault file lives. Every write replaces the whole file atomically (R8).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub trait Storage: Send + Sync {
    /// Returns the stored bytes, or `None` if nothing has been stored yet.
    fn load(&self) -> io::Result<Option<Vec<u8>>>;
    /// Atomically replaces the stored bytes: a reader sees either the old or the new content.
    fn store(&self, bytes: &[u8]) -> io::Result<()>;
    /// Takes an exclusive lock for one read–change–write of the vault, blocking until it is free, so that another
    /// process (or another [`crate::Vault`] on the same file) cannot interleave with it and lose an update — for
    /// example a counted failed attempt. The lock is released when the returned value is dropped.
    ///
    /// The default does nothing. Storage provided by the app must serialise writers itself if the vault can be
    /// opened from more than one process.
    fn lock(&self) -> io::Result<StorageLock> {
        Ok(StorageLock::none())
    }
}

/// An exclusive lock on a vault's storage, held while it is alive. See [`Storage::lock`].
#[must_use = "the lock is released as soon as this value is dropped"]
pub struct StorageLock {
    _file: Option<File>,
}

impl StorageLock {
    /// A lock that holds nothing, for storages that need no cross-process locking.
    pub fn none() -> Self {
        Self { _file: None }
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

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(suffix);
        self.path.with_file_name(name)
    }
}

/// New files are readable by their owner only (`0o600` on Unix). On Android and iOS the app sandbox already does
/// this; on a desktop the default umask would leave them readable by other users.
fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(o, 0o600);
    o
}

impl Storage for FileStorage {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        match fs::read(&self.path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        let tmp = self.tmp_path();
        {
            let mut f = private(OpenOptions::new().write(true).create(true).truncate(true)).open(&tmp)?;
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
        let f =
            private(OpenOptions::new().read(true).write(true).create(true).truncate(false)).open(self.lock_path())?;
        f.lock()?;
        Ok(StorageLock { _file: Some(f) })
    }
}

/// In-memory storage for tests and for platforms that persist bytes themselves.
#[derive(Default)]
pub struct MemoryStorage {
    data: Mutex<Option<Vec<u8>>>,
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
