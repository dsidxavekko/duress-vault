//! The `failed_attempts` counter at its saturation point (`docs/SPEC.md` §5 steps 2 and 7): a decoy or panic unlock
//! returns only its own attempt, so when that attempt could not be counted the counter must not go down.
//!
//! The header sits under the outer layer, which without a device secret is keyed by public constants (§3), so the
//! test reads and rewrites the counter directly.

use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use duress_core::*;
use hkdf::Hkdf;
use sha2::Sha256;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"1379";
const PANIC: &[u8] = b"0000";
const VERSION: u8 = 1;
/// `failed_attempts` in the header: after m_cost, t_cost, p_cost and max_attempts (u32 LE each).
const COUNTER: std::ops::Range<usize> = 16..20;

fn outer_cipher() -> XChaCha20Poly1305 {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"duress/v1/outer"), &[0u8; 32]).expand(b"outer-key", &mut key).unwrap();
    XChaCha20Poly1305::new(&key.into())
}

fn inner(st: &MemoryStorage) -> (Vec<u8>, Vec<u8>) {
    let file = st.snapshot().unwrap();
    assert_eq!(file[0], VERSION);
    let (nonce, ct) = file[1..].split_at(24);
    let inner = outer_cipher().decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &[VERSION] }).unwrap();
    (nonce.to_vec(), inner)
}

fn counter(st: &MemoryStorage) -> u32 {
    u32::from_le_bytes(inner(st).1[COUNTER].try_into().unwrap())
}

fn set_counter(st: &MemoryStorage, value: u32) {
    let (nonce, mut inner) = inner(st);
    inner[COUNTER].copy_from_slice(&value.to_le_bytes());
    let ct = outer_cipher().encrypt(XNonce::from_slice(&nonce), Payload { msg: &inner, aad: &[VERSION] }).unwrap();
    let mut out = vec![VERSION];
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    assert_eq!(out.len(), FILE_LEN);
    st.replace(Some(out));
    assert_eq!(counter(st), value);
}

/// Primary, one decoy and a panic PIN that opens the decoy; no attempt limit.
fn setup() -> (Vault, Arc<MemoryStorage>) {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(
        st.clone(),
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let opts = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
    let mut admin = v.create(opts, PRIMARY, Profile::new(b"real".to_vec(), Vec::new())).unwrap();
    let d = admin.add_decoy(DECOY, Profile::new(b"decoy".to_vec(), Vec::new())).unwrap();
    admin.add_panic(PANIC, d, &[]).unwrap();
    (v, st)
}

#[test]
fn decoy_and_panic_return_only_their_own_attempt() {
    let (v, st) = setup();
    set_counter(&st, 5);
    v.unlock(DECOY).unwrap();
    assert_eq!(counter(&st), 5);
    v.unlock(PANIC).unwrap();
    assert_eq!(counter(&st), 5);
}

#[test]
fn saturated_counter_never_goes_down() {
    let (v, st) = setup();
    set_counter(&st, u32::MAX);
    assert!(matches!(v.unlock(b"9999"), Err(Error::InvalidPin)));
    assert_eq!(counter(&st), u32::MAX, "a failed attempt saturates instead of wrapping");
    v.unlock(DECOY).unwrap();
    assert_eq!(counter(&st), u32::MAX, "a decoy must not return an attempt that was never counted");
    v.unlock(PANIC).unwrap();
    assert_eq!(counter(&st), u32::MAX, "nor a panic PIN");
}

#[test]
fn primary_resets_a_saturated_counter() {
    let (v, st) = setup();
    set_counter(&st, u32::MAX);
    v.unlock(PRIMARY).unwrap();
    assert_eq!(counter(&st), 0);
}

/// Setting the limit starts a new count: failures from before the call must not bring the wipe closer than the limit
/// the owner has just chosen.
#[test]
fn setting_the_limit_resets_the_counter() {
    let (v, st) = setup();
    let mut admin = v.open_admin(PRIMARY).unwrap();
    for _ in 0..5 {
        assert!(matches!(v.unlock(b"9999"), Err(Error::InvalidPin)));
    }
    assert_eq!(counter(&st), 5);
    admin.set_max_attempts(3).unwrap();
    assert_eq!(counter(&st), 0);
    for _ in 0..2 {
        assert!(matches!(v.unlock(b"9999"), Err(Error::InvalidPin)));
    }
    v.unlock(PRIMARY).expect("two failures of three must not wipe the vault");
}
