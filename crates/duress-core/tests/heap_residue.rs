//! No key or profile secret is left in a heap block that is freed, in a build without the zeroing allocator of the
//! bindings. A test allocator searches every block at the moment it is freed for the known secrets; a growing vector
//! counts, because the old block is freed as it is. One test only: the allocator is shared by the whole binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use duress_core::*;
use hkdf::Hkdf;
use sha2::Sha256;

const MAX_SECRETS: usize = 48;

static WATCH: AtomicBool = AtomicBool::new(false);
static SECRETS: [OnceLock<[u8; 32]>; MAX_SECRETS] = [const { OnceLock::new() }; MAX_SECRETS];
/// How often each secret was found, by its index in `SECRETS`.
static FOUND: [AtomicUsize; MAX_SECRETS] = [const { AtomicUsize::new(0) }; MAX_SECRETS];

struct Searching;

// SAFETY: every call goes to `System` with the caller's layout. Blocks are handed out zeroed, so a block is initialised
// for its whole length when it is searched, and it is only read while it is still allocated.
unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() >= 32 && WATCH.load(Ordering::SeqCst) {
            let block = std::slice::from_raw_parts(ptr, layout.size());
            for (secret, found) in SECRETS.iter().zip(&FOUND) {
                let Some(secret) = secret.get() else { break };
                if block.windows(32).any(|w| w == secret) {
                    found.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        System.dealloc(ptr, layout)
    }
    // `realloc` keeps its default: allocate, copy, `dealloc`. That is the worst case of the system's own.
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

const D: [u8; 32] = *b"device-secret-device-secret-0123";
const KDF: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };

fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> [u8; 32] {
    let mut out = <[u8; 32]>::default();
    Hkdf::<Sha256>::new(salt, ikm).expand(info, &mut out).unwrap();
    out
}

fn outer_key() -> [u8; 32] {
    hkdf32(&D, Some(b"duress/v1/outer"), b"outer-key")
}

fn kdf_secret() -> [u8; 32] {
    hkdf32(&D, Some(b"duress/v1/kdf"), b"kdf-secret")
}

/// The file as stored, without its outer layer.
fn inner(storage: &MemoryStorage) -> Vec<u8> {
    let file = storage.snapshot().unwrap();
    XChaCha20Poly1305::new((&outer_key()).into())
        .decrypt(XNonce::from_slice(&file[1..25]), Payload { msg: &file[25..], aad: &file[..1] })
        .unwrap()
}

/// The slot key of `pin` (SPEC §1, §3, §4), computed from the file as stored.
fn slot_key(storage: &MemoryStorage, pin: &[u8]) -> [u8; 32] {
    let inner = inner(storage);
    let params = Params::new(KDF.m_cost_kib, KDF.t_cost, KDF.p_cost, Some(32)).unwrap();
    let secret = kdf_secret();
    let argon = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut k = [0u8; 32];
    argon.hash_password_into(pin, &inner[20..52], &mut k).unwrap();
    hkdf32(&k, None, b"duress/v1/slot-key")
}

/// The data key in the v2 envelope that `pin` opens.
fn data_key(storage: &MemoryStorage, pin: &[u8]) -> [u8; 32] {
    let (inner, key) = (inner(storage), slot_key(storage, pin));
    let envelopes = &inner[inner.len() - 4 - 4 * 72..inner.len() - 4];
    let open = |(i, e): (usize, &[u8])| {
        let mut aad = b"duress/v2/slot".to_vec();
        aad.push(i as u8);
        for cost in [KDF.m_cost_kib, KDF.t_cost, KDF.p_cost] {
            aad.extend_from_slice(&cost.to_le_bytes());
        }
        aad.extend_from_slice(&inner[20..52]);
        aad.extend_from_slice(b"/pin-wrap");
        let payload = Payload { msg: &e[24..], aad: &aad };
        XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(&e[..24]), payload).ok()
    };
    envelopes.chunks(72).enumerate().find_map(open).expect("the PIN opens an envelope").try_into().unwrap()
}

#[derive(Default)]
struct Watcher {
    names: Vec<String>,
    problems: Vec<String>,
}

impl Watcher {
    fn secret(&mut self, name: &str, secret: [u8; 32]) {
        SECRETS[self.names.len()].set(secret).unwrap();
        self.names.push(name.into());
    }

    /// Runs `f` with the search on and notes every secret that a freed block still held.
    fn during<R>(&mut self, what: &str, f: impl FnOnce() -> R) -> R {
        WATCH.store(true, Ordering::SeqCst);
        let r = f();
        WATCH.store(false, Ordering::SeqCst);
        for (name, found) in self.names.iter().zip(&FOUND) {
            if found.swap(0, Ordering::SeqCst) > 0 {
                self.problems.push(format!("{what}: {name}"));
            }
        }
        r
    }
}

/// Built on the stack, so that the test itself frees no block with the text in it.
fn text(s: &str) -> [u8; 32] {
    let mut out = [b'-'; 32];
    out[..s.len()].copy_from_slice(s.as_bytes());
    out
}

fn profile(secret: &str) -> Profile {
    Profile::new(text(secret), text("settings"))
}

#[test]
fn no_secret_is_left_in_a_freed_heap_block() {
    let mut w = Watcher::default();
    for name in ["real", "real-2", "decoy-a", "decoy-b", "decoy-a-2", "settings"] {
        w.secret(name, text(name));
    }
    w.secret("device secret", D);
    w.secret("outer key", outer_key());
    w.secret("kdf secret", kdf_secret());

    // The search itself works: this block is freed with a secret in it.
    w.during("control", || drop(std::hint::black_box(text("real").to_vec())));
    assert_eq!(std::mem::take(&mut w.problems), ["control: real"]);

    let st = Arc::new(MemoryStorage::new());
    let options = VaultOptions {
        device_secret: Some(D),
        min_unlock_duration: Duration::ZERO,
        allow_without_device_secret: false,
    };
    let v = Vault::new(st.clone(), options);
    let create = CreateOptions { kdf: KDF, max_attempts: 0 };
    let mut a = w.during("create", || v.create(create, b"primary", profile("real")).unwrap());
    w.secret("primary slot key", slot_key(&st, b"primary"));
    w.secret("primary storage key", *a.session().storage_key());

    let ida = w.during("add decoy A", || a.add_decoy(b"decoy-a", profile("decoy-a")).unwrap());
    w.secret("decoy A slot key", slot_key(&st, b"decoy-a"));
    w.secret("decoy A storage key", *v.unlock(b"decoy-a").unwrap().storage_key());
    let idb = w.during("add decoy B", || a.add_decoy(b"decoy-b", profile("decoy-b")).unwrap());
    w.secret("decoy B slot key", slot_key(&st, b"decoy-b"));
    w.secret("decoy B storage key", *v.unlock(b"decoy-b").unwrap().storage_key());
    w.during("add panic", || a.add_panic(b"panic", ida, &[idb]).unwrap());
    w.secret("panic slot key", slot_key(&st, b"panic"));

    w.during("change a decoy PIN", || a.change_pin(PinTarget::Profile(ida), b"decoy-a2").unwrap());
    w.secret("new decoy A slot key", slot_key(&st, b"decoy-a2"));
    w.during("change the primary PIN", || a.change_pin(PinTarget::Primary, b"primary2").unwrap());
    w.secret("new primary slot key", slot_key(&st, b"primary2"));
    w.during("list, read, update, limit", || {
        a.profiles().unwrap();
        drop(a.read_decoy(ida).unwrap());
        a.update_decoy(ida, profile("decoy-a-2")).unwrap();
        a.set_max_attempts(9).unwrap();
    });
    w.during("remove", || a.remove(idb).unwrap());
    w.during("drop the admin handle", || drop(a));
    w.during("primary session", || {
        let mut s = v.unlock(b"primary2").unwrap();
        s.save(profile("real-2")).unwrap();
        assert!(s.save_if_unchanged(profile("real")).unwrap());
        s.set_settings(text("settings")).unwrap();
        drop((s.blob_key(), s.blob_name("db"), s.profile()));
    });
    w.during("every other unlock", || {
        drop(v.unlock(b"decoy-a2").unwrap());
        assert!(v.unlock(b"nothing").is_err());
        assert!(v.open_admin(b"decoy-a2").is_err());
        drop(v.open_admin(b"primary2").unwrap());
        drop(v.unlock(b"panic").unwrap());
    });
    // Dropping the last handle is how an app wipes the keys derived from the device secret when the wallet locks.
    w.during("drop the vault", || drop(v));
    v2(&mut w);
    assert!(w.problems.is_empty(), "left in freed heap blocks:\n{}", w.problems.join("\n"));

    #[cfg(feature = "bip85")]
    {
        let phrase = bip85::derive_bip39_from_seed(&[9; 64], 24, 0).unwrap();
        let bytes = phrase.as_bytes();
        for (n, at) in [0, 32, 64, bytes.len() - 32].into_iter().enumerate() {
            w.secret(&format!("phrase part {n}"), bytes[at..at + 32].try_into().unwrap());
        }
        w.during("bip85", || drop(bip85::derive_bip39_from_seed(&[9; 64], 24, 0).unwrap()));
        assert!(w.problems.is_empty(), "left in freed heap blocks:\n{}", w.problems.join("\n"));
    }
}

/// The migration and the PIN changes of v2, on a vault of its own.
fn v2(w: &mut Watcher) {
    let st = Arc::new(MemoryStorage::new());
    let options = VaultOptions {
        device_secret: Some(D),
        min_unlock_duration: Duration::ZERO,
        allow_without_device_secret: false,
    };
    let v = Vault::new(st.clone(), options);
    let mut a = v.create(CreateOptions { kdf: KDF, max_attempts: 0 }, b"primary", profile("real")).unwrap();
    let id = a.add_decoy(b"decoy", profile("decoy-a")).unwrap();
    a.add_panic(b"panic", id, &[]).unwrap();
    w.secret("v2 primary storage key", *a.session().storage_key());
    w.secret("v2 decoy storage key", *v.unlock(b"decoy").unwrap().storage_key());
    for pin in ["primary", "decoy", "panic"] {
        w.secret(&format!("v2 {pin} PIN key"), slot_key(&st, pin.as_bytes()));
    }
    w.during("migrate to v2", || a.session_mut().upgrade_to_v2().unwrap());
    for pin in ["primary", "decoy", "panic"] {
        w.secret(&format!("v2 {pin} data key"), data_key(&st, pin.as_bytes()));
    }
    w.during("v2: change a decoy PIN", || a.change_pin(PinTarget::Profile(id), b"decoy2").unwrap());
    w.secret("v2 new decoy data key", data_key(&st, b"decoy2"));
    w.during("v2: change the primary PIN", || a.change_pin(PinTarget::Primary, b"primary2").unwrap());
    w.secret("v2 new primary data key", data_key(&st, b"primary2"));
    w.during("v2: sessions change their PINs", || {
        for (old, new) in [("primary2", "primary3"), ("decoy2", "decoy3")] {
            let mut session = v.unlock(old.as_bytes()).unwrap();
            assert!(matches!(session.change_pin(b"panic"), Err(Error::PinInUse)));
            session.change_pin(new.as_bytes()).unwrap();
            session.save(profile("decoy-a-2")).unwrap();
        }
    });
    w.during("v2: a panic session changes its PIN", || {
        let mut session = v.unlock(b"panic").unwrap();
        session.change_pin(b"panic2").unwrap();
    });
    w.during("v2: drop the handles", || drop((a, v)));
}
