// The same deterministic file was produced by alpha.1 through alpha.10.
// See scripts/check-v1-writers.sh. Never regenerate this with the reader under test.
use duress_core::{Error, FileStorage, Vault, VaultOptions};
use std::time::Duration;

#[test]
fn released_v1_reopens_and_keeps_profiles_separate_after_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let bytes = include_bytes!("../../../tests/compat/v1.bin");
    std::fs::write(&path, bytes).unwrap();
    let open = || {
        Vault::new(
            FileStorage::new(&path),
            VaultOptions { device_secret: Some([42; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() },
        )
    };
    let mut other = open().unlock(b"1379").unwrap();
    assert_eq!(other.secret(), &[2; 32]);
    assert_eq!(other.settings(), &[2; 4]);
    other.set_settings(b"changed".to_vec()).unwrap();
    drop(other);

    let primary = open().unlock(b"482915").unwrap();
    assert_eq!(primary.secret(), &[1; 32]);
    assert_eq!(primary.settings(), &[1; 4]);
    drop(primary);
    assert_eq!(open().unlock(b"1379").unwrap().settings(), b"changed");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), bytes.len() as u64);
    assert_eq!(open().unlock(b"0000").unwrap().settings(), b"changed");
    assert!(matches!(open().unlock(b"482915"), Err(Error::InvalidPin)));
    assert_eq!(open().unlock(b"1379").unwrap().secret(), &[2; 32]);
}
