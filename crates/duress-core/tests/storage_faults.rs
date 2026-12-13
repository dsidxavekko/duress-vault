// Faults are injected at the Storage boundary. No filesystem permissions or disk space are changed.
use duress_core::{CreateOptions, Error, KdfParams, MemoryStorage, Profile, Storage, StorageLock, Vault, VaultOptions};
use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Backend {
    bytes: MemoryStorage,
    fault: Mutex<Option<Fault>>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    Lock,
    Read,
    Full,
    ReadOnly,
}

impl Backend {
    fn check(&self, operation: Fault, kind: ErrorKind) -> io::Result<()> {
        let mut fault = self.fault.lock().unwrap();
        if *fault == Some(operation) {
            *fault = None;
            return Err(kind.into());
        }
        Ok(())
    }
}

impl Storage for Backend {
    fn lock(&self) -> io::Result<StorageLock> {
        self.check(Fault::Lock, ErrorKind::WouldBlock)?;
        self.bytes.lock()
    }

    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.check(Fault::Read, ErrorKind::PermissionDenied)?;
        self.bytes.load()
    }

    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.check(Fault::Full, ErrorKind::StorageFull)?;
        self.check(Fault::ReadOnly, ErrorKind::ReadOnlyFilesystem)?;
        self.bytes.store(bytes)
    }
}

fn open(backend: &Arc<Backend>) -> Vault {
    Vault::new(backend.clone(), VaultOptions { min_unlock_duration: Duration::ZERO, ..Default::default() })
}

fn create(vault: &Vault) -> duress_core::Result<duress_core::Admin> {
    let options = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
    vault.create(options, b"482915", Profile::new(vec![1], vec![2]))
}

const CASES: [(Fault, ErrorKind); 4] = [
    (Fault::Lock, ErrorKind::WouldBlock),
    (Fault::Read, ErrorKind::PermissionDenied),
    (Fault::Full, ErrorKind::StorageFull),
    (Fault::ReadOnly, ErrorKind::ReadOnlyFilesystem),
];

#[test]
fn failed_creation_can_be_retried() {
    for (fault, kind) in CASES {
        let backend = Arc::new(Backend::default());
        *backend.fault.lock().unwrap() = Some(fault);
        assert!(matches!(create(&open(&backend)), Err(Error::Io(e)) if e.kind() == kind), "{fault:?}");
        assert!(backend.load().unwrap().is_none());
        create(&open(&backend)).unwrap();
    }
}

#[test]
fn failed_settings_write_preserves_session_and_storage() {
    for (fault, kind) in CASES {
        let backend = Arc::new(Backend::default());
        let vault = open(&backend);
        create(&vault).unwrap();
        let mut session = vault.unlock(b"482915").unwrap();
        let before = backend.load().unwrap();
        *backend.fault.lock().unwrap() = Some(fault);
        assert!(matches!(session.set_settings(vec![3]), Err(Error::Io(e)) if e.kind() == kind), "{fault:?}");
        assert_eq!(session.settings(), &[2]);
        assert_eq!(backend.load().unwrap(), before);
        session.set_settings(vec![3]).unwrap();
        assert_eq!(session.settings(), &[3]);
        let mut reopened = open(&backend).unlock(b"482915").unwrap();
        assert_eq!(reopened.settings(), &[3]);
        reopened.set_settings(vec![4]).unwrap();
        assert_eq!(open(&backend).unlock(b"482915").unwrap().settings(), &[4]);
    }
}
