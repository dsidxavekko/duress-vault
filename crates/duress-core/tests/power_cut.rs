//! A power cut at every point of every write of a v2 operation, simulated on the files it can leave behind.
//!
//! `FileStorage::store` writes and syncs `<name>.tmp`, renames it over the vault and syncs the directory. A cut leaves the
//! vault as it was before that write or as it is after it, next to a temporary file in any state. Each test records the
//! writes of one operation, lays out each of those directories and opens it again: every PIN must do exactly what it did
//! before the operation or what it does after it, never a mix. The model trusts the disk to keep what it has synced; it
//! does not replace a cut on a real phone.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"1379";
const PANIC: &[u8] = b"0000";
const NEW: &[u8] = b"7531";
const WRONG: &[u8] = b"9999";
const PINS: [&[u8]; 5] = [PRIMARY, DECOY, PANIC, NEW, WRONG];

/// Memory storage that keeps a copy of every write.
#[derive(Default)]
struct Recorder {
    inner: MemoryStorage,
    writes: Mutex<Vec<Vec<u8>>>,
}

impl Storage for Recorder {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.writes.lock().unwrap().push(bytes.to_vec());
        self.inner.store(bytes)
    }
}

fn open(storage: impl Storage + 'static) -> Vault {
    let options =
        VaultOptions { device_secret: Some([7; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() };
    Vault::new(storage, options)
}

/// A vault with the real profile, a decoy and a panic PIN that opens it.
fn setup(v2: bool, max_attempts: u32) -> (Vault, Arc<Recorder>) {
    let st = Arc::new(Recorder::default());
    let v = open(st.clone());
    let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts };
    let mut admin = v.create(fast, PRIMARY, Profile::new(b"real", b"real settings")).unwrap();
    let decoy = admin.add_decoy(DECOY, Profile::new(b"decoy", b"decoy settings")).unwrap();
    admin.add_panic(PANIC, decoy, &[]).unwrap();
    if v2 {
        admin.session_mut().upgrade_to_v2().unwrap();
    }
    (v, st)
}

/// What each PIN does with the vault at `path`: the profile it opens with its storage key, or the error. Every PIN
/// starts from the same files, which `lay_out` writes.
fn view(path: &Path, lay_out: &dyn Fn()) -> Vec<String> {
    PINS.iter()
        .map(|pin| {
            lay_out();
            match open(FileStorage::new(path)).unlock(pin) {
                Ok(s) => format!("{:?} {:?} {:?}", s.secret(), s.settings(), s.storage_key()),
                Err(e) => format!("{e:?}"),
            }
        })
        .collect()
}

/// Runs `operation` and checks every state a power cut during its writes can leave.
fn cut_everywhere(
    v2: bool,
    max_attempts: u32,
    prepare: impl FnOnce(&Vault),
    operation: impl FnOnce(&Vault, &Recorder),
) {
    let (v, st) = setup(v2, max_attempts);
    prepare(&v);
    let first = st.inner.snapshot().unwrap();
    st.writes.lock().unwrap().clear();
    operation(&v, &st);
    let writes = std::mem::take(&mut *st.writes.lock().unwrap());
    assert!(!writes.is_empty(), "the operation wrote nothing");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c7");
    let tmp = dir.path().join("c7.tmp");
    let states: Vec<&Vec<u8>> = std::iter::once(&first).chain(&writes).collect();
    let clean = |bytes: &[u8]| {
        view(&path, &|| {
            let _ = std::fs::remove_file(&tmp);
            std::fs::write(&path, bytes).unwrap();
        })
    };
    let (before, after) = (clean(&first), clean(states[states.len() - 1]));
    let mut finished = false;
    for (i, vault) in states.iter().enumerate() {
        // The write that was cut off: the next one, or for the last state a leftover of the one just made.
        let next = states.get(i + 1).unwrap_or(vault);
        let mut flipped = next.to_vec();
        flipped[next.len() / 2] ^= 1;
        let leftovers: [Option<Vec<u8>>; 6] = [
            None,
            Some(vec![]),
            Some(next[..next.len() / 2].to_vec()),
            Some(vec![0; next.len()]),
            Some(flipped),
            Some(next.to_vec()),
        ];
        for (kind, leftover) in leftovers.iter().enumerate() {
            let lay_out = || {
                let _ = std::fs::remove_file(&tmp);
                std::fs::write(&path, vault).unwrap();
                if let Some(bytes) = leftover {
                    std::fs::write(&tmp, bytes).unwrap();
                }
            };
            let seen = view(&path, &lay_out);
            assert!(seen == before || seen == after, "cut {i}, leftover {kind}: a mix of before and after\n{seen:#?}");
            // Once a write has completed the operation, no later cut may undo it.
            assert!(!finished || seen == after, "cut {i}, leftover {kind}: the finished operation was undone");
            // The view ends with an unlock, which writes: nothing is left of the interrupted write.
            assert!(!tmp.exists(), "cut {i}, leftover {kind}: the temporary file is still there");
            if kind == 0 && before != after {
                finished = seen == after;
            }
        }
    }
    assert!(before == after || finished);
}

#[test]
fn migration() {
    cut_everywhere(
        false,
        0,
        |_| {},
        |v, st| {
            v.unlock(PRIMARY).unwrap().upgrade_to_v2().unwrap();
            assert_eq!(st.inner.snapshot().unwrap()[0], 2);
        },
    );
}

#[test]
fn unlocks() {
    for pin in [PRIMARY, DECOY, WRONG] {
        cut_everywhere(true, 0, |_| {}, |v, _| drop(v.unlock(pin)));
    }
}

#[test]
fn panic_wipe() {
    cut_everywhere(
        true,
        0,
        |_| {},
        |v, _| {
            assert_eq!(v.unlock(PANIC).unwrap().secret(), b"decoy");
            assert!(v.unlock(PRIMARY).is_err());
        },
    );
}

#[test]
fn session_pin_changes() {
    for pin in [PRIMARY, DECOY] {
        cut_everywhere(true, 0, |_| {}, |v, _| v.unlock(pin).unwrap().change_pin(NEW).unwrap());
    }
}

#[test]
fn admin_changes() {
    cut_everywhere(true, 0, |_| {}, |v, _| v.open_admin(PRIMARY).unwrap().change_pin(PinTarget::Primary, NEW).unwrap());
    for kind in [ProfileKind::Decoy, ProfileKind::Panic] {
        cut_everywhere(
            true,
            0,
            |_| {},
            |v, _| {
                let mut admin = v.open_admin(PRIMARY).unwrap();
                let id = admin.profiles().unwrap().iter().find(|p| p.kind == kind).unwrap().id;
                admin.change_pin(PinTarget::Profile(id), NEW).unwrap();
            },
        );
    }
    cut_everywhere(
        true,
        0,
        |_| {},
        |v, _| {
            v.open_admin(PRIMARY).unwrap().add_decoy(NEW, Profile::new(b"second", b"")).unwrap();
        },
    );
}

#[test]
fn saved_settings() {
    cut_everywhere(true, 0, |_| {}, |v, _| v.unlock(DECOY).unwrap().set_settings(b"changed").unwrap());
}

/// The last wrong PIN before the limit: the wipe is there or it is not.
#[test]
fn auto_wipe() {
    cut_everywhere(
        true,
        3,
        |v| (0..2).for_each(|_| assert!(v.unlock(WRONG).is_err())),
        |v, _| {
            assert!(v.unlock(WRONG).is_err());
            assert!(v.unlock(PRIMARY).is_err());
        },
    );
}
