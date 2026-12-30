//! Conformance checks for a [`Storage`] written by an app: run them once in a test or a debug build, on a new and
//! empty location of the same kind the app will use (the same file API, database table or keychain class).
//!
//! The checks write test data and leave it behind, so they refuse to run on storage that already
//! holds anything: the first check reads, and if it finds bytes nothing is written. Delete the location afterwards.
//!
//! ```
//! use std::sync::Arc;
//! use duress_core::conformance::{check_storage, Outcome};
//! use duress_core::MemoryStorage;
//!
//! let storage = Arc::new(MemoryStorage::new());
//! let checks = check_storage(storage.clone(), Some(storage), true);
//! assert!(checks.iter().all(|c| c.outcome != Outcome::Failed), "{checks:?}");
//! ```

use std::io;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use crate::crypto;
use crate::format::{FILE_LEN, V2_FILE_LEN};
use crate::{CreateOptions, Error, KdfParams, Profile, Storage, Vault, VaultOptions};

/// How one check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    /// Acceptable in some setups only; the detail says which.
    Warning,
    Failed,
    /// Not run: the detail says why.
    Skipped,
}

/// The result of one check. `name` is stable and can be matched on; `detail` is for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub outcome: Outcome,
    pub detail: String,
}

/// How long a second lock request must stay blocked while the first lock is held.
const LOCK_HOLD: Duration = Duration::from_millis(200);
/// How long a second lock request may take once the first lock is released.
const LOCK_RELEASE: Duration = Duration::from_secs(5);
const LOCK_PANICKED: &str = "lock panicked on a second thread";
/// Writes made while another thread reads, for [`check_storage`]'s `threads` check.
const CONCURRENT_WRITES: usize = 200;

/// Runs every check on `storage`, which must be empty, and returns one [`Check`] per check, in order. Use a new
/// location and delete it afterwards: the checks create a test vault with PINs that are public in this source, then
/// overwrite it with test bytes, which stay.
///
/// `reopen` is a second instance on the same location (as the app would create after a restart, or in another
/// part of the app): it shows that data reaches the location and is not only kept in the instance. The checks with
/// threads read and take the second lock through it, because a lock or monitor that belongs to one instance does not
/// protect the location. Without it the first check is skipped and the others see one instance only.
///
/// With `threads`, one check calls `load` on one thread while another thread calls `store`, to see that a reader
/// never gets a half-written file. Pass `false` when `load` and `store` must not be called from other threads (a
/// storage written in Dart). The lock check uses threads either way but calls only [`Storage::lock`].
pub fn check_storage(storage: Arc<dyn Storage>, reopen: Option<Arc<dyn Storage>>, threads: bool) -> Vec<Check> {
    let mut checks = Vec::new();
    let empty = starts_empty(storage.as_ref());
    let stop = empty.outcome != Outcome::Passed;
    checks.push(empty);
    if stop {
        return checks;
    }
    // First, while the storage is still empty: a vault can only be created there.
    checks.push(vault_round_trip(storage.clone(), reopen.clone().unwrap_or_else(|| storage.clone())));
    checks.push(round_trip(storage.as_ref()));
    checks.push(binary_safe(storage.as_ref()));
    checks.push(replaces(storage.as_ref()));
    checks.push(deletes(storage.as_ref(), reopen.as_deref()));
    checks.push(match &reopen {
        Some(other) => same_location(storage.as_ref(), other.as_ref()),
        None => skipped("same_location", "no second instance was given"),
    });
    checks.push(if threads {
        whole_files_while_writing(&storage, reopen.as_ref().unwrap_or(&storage))
    } else {
        skipped("whole_files_while_writing", "threads were not allowed")
    });
    checks.push(lock_excludes(&storage, reopen.as_ref()));
    checks
}

fn check(name: &'static str, result: Result<(), String>) -> Check {
    match result {
        Ok(()) => Check { name, outcome: Outcome::Passed, detail: String::new() },
        Err(detail) => Check { name, outcome: Outcome::Failed, detail },
    }
}

fn skipped(name: &'static str, why: &str) -> Check {
    Check { name, outcome: Outcome::Skipped, detail: why.into() }
}

/// Both sizes a vault file can have: the storage has to keep the larger one too, or a migration loses the vault.
const LENGTHS: [usize; 2] = [FILE_LEN, V2_FILE_LEN];

fn random_file() -> Vec<u8> {
    random_bytes(FILE_LEN)
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    crypto::random_bytes(&mut b);
    b
}

fn io(what: &str, e: io::Error) -> String {
    format!("{what} failed: {e}")
}

/// Compares what `load` returned with what was stored, describing the first difference.
fn expect(what: &str, got: io::Result<Option<Vec<u8>>>, want: &[u8]) -> Result<(), String> {
    match got.map_err(|e| io(what, e))? {
        None => Err(format!("{what} returned nothing after a store")),
        Some(got) if got == want => Ok(()),
        Some(got) if got.len() != want.len() => {
            Err(format!("{what} returned {} bytes, {} were stored", got.len(), want.len()))
        }
        Some(got) => {
            let at = got.iter().zip(want).position(|(a, b)| a != b).unwrap_or(0);
            Err(format!("{what} returned different bytes, first at offset {at}"))
        }
    }
}

fn starts_empty(s: &dyn Storage) -> Check {
    match s.load() {
        Ok(None) => check("starts_empty", Ok(())),
        Ok(Some(b)) => check(
            "starts_empty",
            Err(format!(
                "the storage already holds {} bytes; nothing was written. Run the checks on a new, empty location",
                b.len()
            )),
        ),
        Err(e) => check("starts_empty", Err(io("load of the empty storage", e))),
    }
}

fn round_trip(s: &dyn Storage) -> Check {
    let result = LENGTHS.into_iter().try_for_each(|len| {
        let file = random_bytes(len);
        s.store(&file).map_err(|e| io("store", e))?;
        expect("load", s.load(), &file)
    });
    check("round_trip", result)
}

/// Byte values that text encodings, string types and line-ending conversions damage.
fn binary_safe(s: &dyn Storage) -> Check {
    let cycle = |bytes: &[u8]| bytes.iter().copied().cycle().take(V2_FILE_LEN).collect::<Vec<u8>>();
    let patterns = [
        ("all zero bytes", vec![0; V2_FILE_LEN]),
        ("all 0xFF bytes", vec![0xFF; V2_FILE_LEN]),
        ("every byte value in turn", cycle(&(0..=255).collect::<Vec<u8>>())),
        ("text-like bytes with CR, LF, NUL and invalid UTF-8", cycle(b"a\r\nb\n\0\xC3\x28\xFE")),
    ];
    let result = patterns.into_iter().try_for_each(|(what, bytes)| {
        s.store(&bytes).map_err(|e| io(&format!("store of {what}"), e))?;
        expect(&format!("load of {what}"), s.load(), &bytes)
    });
    check("binary_safe", result)
}

fn replaces(s: &dyn Storage) -> Check {
    // Growing, shrinking and replacing by the same length.
    let files = [FILE_LEN, V2_FILE_LEN, V2_FILE_LEN, FILE_LEN].map(random_bytes);
    let result = (0..12).try_for_each(|i| {
        let file = &files[i % files.len()];
        s.store(file).map_err(|e| io("store", e))?;
        expect("load after replacing the bytes", s.load(), file)
    });
    check("replaces", result)
}

/// Leaves bytes behind like the other checks, so that a second run is still refused.
fn deletes(s: &dyn Storage, reopen: Option<&dyn Storage>) -> Check {
    const NAME: &str = "deletes";
    let nothing = |what: &str, s: &dyn Storage| match s.load().map_err(|e| io(what, e))? {
        None => Ok(()),
        Some(b) => Err(format!("{what} still returned {} bytes", b.len())),
    };
    let (first, second) = (random_file(), random_file());
    if let Err(e) = s.store(&first) {
        return check(NAME, Err(io("store", e)));
    }
    match s.delete() {
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            return Check {
                name: NAME,
                outcome: Outcome::Warning,
                detail: "the storage has no delete, so Vault::delete fails: implement Storage::delete".into(),
            }
        }
        Err(e) => return check(NAME, Err(io("delete", e))),
        Ok(()) => {}
    }
    let result = nothing("load after a delete", s)
        .and_then(|()| reopen.map_or(Ok(()), |other| nothing("load through the second instance after a delete", other)))
        .and_then(|()| s.delete().map_err(|e| io("delete of the empty storage", e)))
        .and_then(|()| s.store(&second).map_err(|e| io("store after a delete", e)))
        .and_then(|()| expect("load after a delete and a store", s.load(), &second));
    check(NAME, result)
}

fn same_location(a: &dyn Storage, b: &dyn Storage) -> Check {
    let (first, second) = (random_file(), random_file());
    let result = a
        .store(&first)
        .map_err(|e| io("store", e))
        .and_then(|()| expect("load through the second instance", b.load(), &first))
        .and_then(|()| b.store(&second).map_err(|e| io("store through the second instance", e)))
        .and_then(|()| expect("load through the first instance", a.load(), &second));
    check("same_location", result)
}

/// Writes through `s` and reads through `reader`, the second instance if there is one.
fn whole_files_while_writing(s: &Arc<dyn Storage>, reader: &Arc<dyn Storage>) -> Check {
    let files = Arc::new([random_file(), random_file()]);
    if let Err(e) = s.store(&files[0]) {
        return check("whole_files_while_writing", Err(io("store", e)));
    }
    let (done_tx, done_rx) = mpsc::channel();
    let writer = {
        let (s, files) = (s.clone(), files.clone());
        std::thread::spawn(move || {
            let r = (1..=CONCURRENT_WRITES).try_for_each(|i| s.store(&files[i % 2]));
            let _ = done_tx.send(());
            r
        })
    };
    let mut reads = 0usize;
    let mut problem = None;
    loop {
        // A writer that panics drops the sender without sending, so a closed channel means finished too.
        let finished = done_rx.try_recv() != Err(mpsc::TryRecvError::Empty);
        reads += 1;
        match reader.load() {
            Ok(Some(b)) if b == files[0] || b == files[1] => {}
            Ok(Some(b)) => {
                problem = Some(format!(
                    "a load during a store returned {} bytes that are neither the old nor the new file: store must \
                     write elsewhere and then replace (write and rename), or a crash can leave a broken vault",
                    b.len()
                ));
                break;
            }
            Ok(None) => {
                problem = Some("a load during a store returned nothing: the old bytes must stay until replaced".into());
                break;
            }
            Err(e) => {
                problem = Some(io("load during a store", e));
                break;
            }
        }
        if finished {
            break;
        }
    }
    let written = writer.join().unwrap_or_else(|_| Err(io::Error::other("the writing thread panicked")));
    let result = match (problem, written) {
        (Some(p), _) => Err(p),
        (None, Err(e)) => Err(io("store while another thread loads", e)),
        (None, Ok(())) => Ok(()),
    };
    let mut c = check("whole_files_while_writing", result);
    if c.outcome == Outcome::Passed {
        c.detail = format!("{reads} loads during {CONCURRENT_WRITES} stores");
    }
    c
}

/// The lock must exclude a second holder in the same instance and in a second one. No lock at all is a warning (one
/// `Vault` needs none), but a lock that only its own instance sees looks like protection and is not.
fn lock_excludes(s: &Arc<dyn Storage>, reopen: Option<&Arc<dyn Storage>>) -> Check {
    let same = second_lock_waits(s, s);
    match reopen {
        Some(other) if same.outcome == Outcome::Passed => {
            let mut across = second_lock_waits(s, other);
            if across.outcome == Outcome::Warning {
                across.outcome = Outcome::Failed;
                across.detail =
                    "the lock excludes only within one instance: a second instance on the same location got \
                                 it while the first held it. Share one InProcessLock between the instances, or use \
                                 LockFile"
                        .into();
            }
            across
        }
        _ => same,
    }
}

fn second_lock_waits(s: &Arc<dyn Storage>, other: &Arc<dyn Storage>) -> Check {
    const NAME: &str = "lock_excludes";
    let first = match s.lock() {
        Ok(l) => l,
        Err(e) => return check(NAME, Err(io("lock", e))),
    };
    let (tx, rx) = mpsc::channel();
    let other = other.clone();
    // Detached: if the lock is never released, the thread stays blocked rather than this check hanging.
    std::thread::spawn(move || {
        let second = other.lock();
        let _ = tx.send(second.map(|_| ()));
    });
    match rx.recv_timeout(LOCK_HOLD) {
        Ok(Err(e)) => return check(NAME, Err(io("lock from a second thread", e))),
        // The thread ended without an answer.
        Err(mpsc::RecvTimeoutError::Disconnected) => return check(NAME, Err(LOCK_PANICKED.into())),
        Ok(Ok(())) => {
            return Check {
                name: NAME,
                outcome: Outcome::Warning,
                detail: "a second lock was granted while the first was held: fine only if a single Vault in a \
                         single process ever uses this storage; otherwise return InProcessLock or LockFile from \
                         Storage::lock"
                    .into(),
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }
    drop(first);
    let result = match rx.recv_timeout(LOCK_RELEASE) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(io("lock from a second thread", e)),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            Err(format!("a second lock was still blocked {LOCK_RELEASE:?} after the first was released"))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(LOCK_PANICKED.into()),
    };
    check(NAME, result)
}

/// A real vault on the storage: create it with a decoy through one instance, then unlock each PIN through the other.
fn vault_round_trip(storage: Arc<dyn Storage>, reopen: Arc<dyn Storage>) -> Check {
    let options = || VaultOptions {
        device_secret: Some([0x5a; 32]),
        min_unlock_duration: Duration::ZERO,
        allow_without_device_secret: false,
    };
    let create = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
    let result = (|| -> Result<(), String> {
        let fail = |what: &str, e: Error| format!("{what} failed: {e}");
        let vault = Vault::new(storage, options());
        let mut admin = vault
            .create(create, b"conformance-primary", Profile::new(b"primary".to_vec(), b"{}".to_vec()))
            .map_err(|e| fail("creating a vault", e))?;
        admin
            .add_decoy(b"conformance-decoy", Profile::new(b"decoy".to_vec(), b"{}".to_vec()))
            .map_err(|e| fail("adding a decoy", e))?;
        let vault = Vault::new(reopen, options());
        for (pin, secret) in [(&b"conformance-primary"[..], &b"primary"[..]), (b"conformance-decoy", b"decoy")] {
            let s = vault.unlock(pin).map_err(|e| fail("unlocking the stored vault", e))?;
            if s.secret() != secret {
                return Err("a PIN opened the wrong profile".into());
            }
        }
        match vault.unlock(b"conformance-wrong") {
            Err(Error::InvalidPin) => Ok(()),
            Err(e) => Err(fail("a wrong PIN", e)),
            Ok(_) => Err("a wrong PIN opened a profile".into()),
        }
    })();
    check("vault_round_trip", result)
}
