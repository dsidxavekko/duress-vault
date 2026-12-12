//! Reopen a real vault after process exit with its lock held. This models application termination,
//! not power loss. Partial temporary files are staged by the test before FileStorage replaces the vault.
use std::io;
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"1379";
const PANIC: &[u8] = b"0000";
const EXIT: i32 = 42;

fn opts() -> VaultOptions {
    VaultOptions { device_secret: Some([7; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() }
}

struct Interrupt {
    file: FileStorage,
    writes: AtomicUsize,
    completed: usize,
}

impl Storage for Interrupt {
    fn lock(&self) -> io::Result<StorageLock> {
        self.file.lock()
    }

    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.file.load()
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        let prior = self.writes.fetch_add(1, Ordering::SeqCst);
        if prior == self.completed {
            std::fs::write("c7.tmp", &bytes[..bytes.len() / 2])?;
            process::exit(EXIT);
        }
        self.file.store(bytes)?;
        if prior + 1 == 2 {
            process::exit(EXIT);
        }
        Ok(())
    }
}

#[test]
fn reopen_after_interrupted_unlock() {
    if let Ok(stage) = std::env::var("DURESS_RECOVERY_CHILD") {
        let storage =
            Interrupt { file: FileStorage::new("c7"), writes: AtomicUsize::new(0), completed: stage.parse().unwrap() };
        let pin = if std::env::var_os("DURESS_RECOVERY_PANIC").is_some() { PANIC } else { PRIMARY };
        let _ = Vault::new(storage, opts()).unlock(pin);
        panic!("child returned before the interruption");
    }

    for panic_pin in [false, true] {
        for completed in 0..=2 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("c7");
            let tmp = dir.path().join("c7.tmp");
            let config = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 2 };
            let mut admin = Vault::new(FileStorage::new(&path), opts())
                .create(config, PRIMARY, Profile::new(b"real", b"{}"))
                .unwrap();
            let decoy = admin.add_decoy(DECOY, Profile::new(b"other", b"{}")).unwrap();
            admin.add_panic(PANIC, decoy, &[]).unwrap();
            drop(admin);

            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .current_dir(dir.path())
                .args(["--exact", "reopen_after_interrupted_unlock"])
                .env("DURESS_RECOVERY_CHILD", completed.to_string())
                .env_remove("DURESS_RECOVERY_PANIC")
                .stdout(Stdio::null());
            if panic_pin {
                child.env("DURESS_RECOVERY_PANIC", "1");
            }
            assert_eq!(child.status().unwrap().code(), Some(EXIT));
            assert_eq!(tmp.exists(), completed < 2);

            let v = Vault::new(FileStorage::new(&path), opts());
            let wiped = if panic_pin {
                assert_eq!(v.unlock(DECOY).unwrap().secret(), b"other");
                completed == 2
            } else {
                // A wrong PIN reaches the limit only between the counter write and the primary reset.
                assert!(matches!(v.unlock(b"wrong"), Err(Error::InvalidPin)));
                completed == 1
            };
            assert!(!tmp.exists());
            if wiped {
                assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)));
            } else {
                assert_eq!(v.unlock(PRIMARY).unwrap().secret(), b"real");
            }
        }
    }
}
