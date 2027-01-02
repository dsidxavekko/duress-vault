//! A crafted vault file, v1 or v2, followed by a sequence of unlocks and management calls.
//!
//! Without a device secret the outer key is public, so anyone who can plant a file controls everything below it:
//! the header and, for PINs they choose, the slot contents — directories pointing at the wrong slots, panic slots
//! that wipe or open odd targets, profiles of odd sizes, v2 envelopes that hold another slot's key. The library must never panic on such a file, must keep
//! the file at its fixed size, and must keep its own invariants.
//!
//! Randomness comes from a seed in the input (`insecure-test-rng`), so every run is reproducible and the slot a new
//! profile lands in is something the fuzzer can learn. Profile references in operations pick from the ids seen so
//! far in the run (returned by `add_*` or listed by `profiles`), falling back to raw slot numbers.
#![no_main]
use std::sync::Arc;
use std::time::Duration;

use arbitrary::Arbitrary;
use duress_core::{
    fuzzing, testing, Error, KdfParams, MemoryStorage, PinTarget, Profile, ProfileId, Vault, VaultOptions, FILE_LEN,
    MAX_SESSION_ROTATIONS, SLOT_COUNT, V2_FILE_LEN,
};
use libfuzzer_sys::fuzz_target;

const PINS: [&[u8]; 6] = [b"100001", b"200002", b"300003", b"400004", b"500005", b"600006"];
const KDF: KdfParams = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
const DEVICE_SECRET: [u8; 32] = [0x5a; 32];

#[derive(Arbitrary, Debug)]
struct Input {
    seed: [u8; 32],
    device_secret: bool,
    max_attempts: u8,
    failed_attempts: u32,
    salt: [u8; 32],
    slots: [Slot; SLOT_COUNT],
    v2: Option<V2>,
    ops: Vec<Op>,
}

/// What makes the crafted file a v2 file. Its slots are sealed as in v1, so the slot key of a PIN serves as a data key
/// here, and the key references below name data keys.
#[derive(Arbitrary, Debug)]
struct V2 {
    session_rotations: u32,
    envelopes: [Envelope; SLOT_COUNT],
}

#[derive(Arbitrary, Debug)]
enum Envelope {
    Random,
    /// Holds the key the slot is sealed under, as the library writes it.
    Own {
        pin: u8,
    },
    /// Holds any key: a slot that looks damaged, or two PINs for one key.
    Other {
        pin: u8,
        key: u8,
    },
}

#[derive(Arbitrary, Debug)]
enum Slot {
    Random,
    Sealed { pin: u8, body: Body },
}

/// Slot plaintexts, written byte by byte (SPEC §3) so values the encoder would refuse can be produced too.
/// Key references below 6 resolve to the slot key of `PINS[i]`, anything else to a constant key.
#[derive(Arbitrary, Debug)]
enum Body {
    Primary { secret: Vec<u8>, settings: Vec<u8>, dir: Vec<(u8, u8, u8)> },
    Decoy { secret: Vec<u8>, settings: Vec<u8> },
    Panic { decoy_index: u8, decoy_key: u8, wipe: Vec<u8> },
    Raw { kind: u8, body_len: Option<u32>, body: Vec<u8> },
}

#[derive(Arbitrary, Debug)]
enum Op {
    Unlock(u8),
    OpenAdmin(u8),
    Save(Vec<u8>),
    AddDecoy(u8),
    AddPanic {
        pin: u8,
        opens: u8,
        wipe: Vec<u8>,
    },
    Remove(u8),
    ChangePrimaryPin(u8),
    ChangePin {
        id: u8,
        pin: u8,
    },
    UpdateDecoy(u8),
    ReadDecoy(u8),
    Profiles,
    SetMaxAttempts(u8),
    /// Migrate to format v2 from the admin's session.
    Upgrade,
    /// The session changes its own PIN (v2 only).
    SessionChangePin(u8),
}

fn pin(i: u8) -> &'static [u8] {
    PINS[i as usize % PINS.len()]
}

/// Values below 0x80 pick one of the ids seen so far; the rest are raw slot numbers, including invalid ones.
fn id(known: &[ProfileId], r: u8) -> ProfileId {
    if r < 0x80 && !known.is_empty() {
        known[r as usize % known.len()]
    } else {
        ProfileId::from_raw(r % 8)
    }
}

fn encode_profile(out: &mut Vec<u8>, secret: &[u8], settings: &[u8]) {
    out.extend_from_slice(&[0x11; 32]);
    out.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    out.extend_from_slice(secret);
    out.extend_from_slice(&(settings.len() as u32).to_le_bytes());
    out.extend_from_slice(settings);
}

fn plaintext(body: &Body, keys: &[[u8; 32]; 6]) -> Vec<u8> {
    let key = |r: u8| keys.get(r as usize).copied().unwrap_or([r; 32]);
    let mut b = Vec::new();
    let (kind, body_len) = match body {
        Body::Primary { secret, settings, dir } => {
            encode_profile(&mut b, secret, settings);
            b.push(dir.len() as u8);
            for &(index, kind, k) in dir {
                b.push(index);
                b.push(kind);
                b.extend_from_slice(&key(k));
            }
            (1, None)
        }
        Body::Decoy { secret, settings } => {
            encode_profile(&mut b, secret, settings);
            (2, None)
        }
        Body::Panic { decoy_index, decoy_key, wipe } => {
            b.push(*decoy_index);
            b.extend_from_slice(&key(*decoy_key));
            b.push(wipe.len() as u8);
            b.extend_from_slice(wipe);
            (3, None)
        }
        Body::Raw { kind, body_len, body } => {
            b.extend_from_slice(body);
            (*kind, *body_len)
        }
    };
    let mut pt = vec![0u8; fuzzing::SLOT_PLAINTEXT_LEN];
    b.truncate(pt.len() - 5);
    pt[0] = kind;
    pt[1..5].copy_from_slice(&body_len.unwrap_or(b.len() as u32).to_le_bytes());
    pt[5..5 + b.len()].copy_from_slice(&b);
    pt
}

/// Whether `pin` opens the primary profile of `file`, tried on copies. `unlock` tells a PIN that opens something from one
/// that does not, and `open_admin` answers `InvalidPin` exactly when that is no primary (`Corrupt` is a primary whose
/// directory does not match the file, which resets the stored count all the same).
fn opens_primary(device_secret: Option<[u8; 32]>, file: &[u8], pin: &[u8]) -> bool {
    let copy = || {
        let storage = Arc::new(MemoryStorage::new());
        storage.replace(Some(file.to_vec()));
        vault(storage, device_secret)
    };
    copy().unlock(pin).is_ok() && !matches!(copy().open_admin(pin), Err(Error::InvalidPin))
}

fn vault(storage: Arc<MemoryStorage>, device_secret: Option<[u8; 32]>) -> Vault {
    Vault::new(
        storage,
        VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    )
}

fuzz_target!(|input: Input| testing::with_seed(input.seed, || run(&input)));

fn run(input: &Input) {
    let device_secret = input.device_secret.then_some(DEVICE_SECRET);
    let keys: [[u8; 32]; 6] = std::array::from_fn(|i| fuzzing::slot_key(device_secret, KDF, &input.salt, PINS[i]));
    let key = |i: u8| keys[i as usize % keys.len()];
    let slots = std::array::from_fn(|i| match &input.slots[i] {
        Slot::Random => None,
        Slot::Sealed { pin, body } => Some((key(*pin), plaintext(body, &keys))),
    });
    let v2 = input.v2.as_ref().map(|v2| fuzzing::V2Trailer {
        session_rotations: v2.session_rotations,
        envelopes: std::array::from_fn(|i| match (&v2.envelopes[i], &input.slots[i]) {
            (Envelope::Own { pin }, Slot::Sealed { pin: own, .. }) => Some((key(*pin), key(*own))),
            (Envelope::Other { pin, key: data }, _) => Some((key(*pin), key(*data))),
            _ => None,
        }),
    });
    let file = fuzzing::seal_file(
        device_secret,
        KDF,
        u32::from(input.max_attempts % 8),
        input.failed_attempts,
        input.salt,
        &slots,
        v2.as_ref(),
    );

    let storage = Arc::new(MemoryStorage::new());
    storage.replace(Some(file));
    let vault = vault(storage.clone(), device_secret);

    let mut session = None;
    let mut admin = None;
    let mut known: Vec<ProfileId> = Vec::new();
    let mut len = if v2.is_some() { V2_FILE_LEN } else { FILE_LEN };
    // PIN changes that decoy and panic sessions have used up (SPEC, "Session PIN change"): what the crafted file says, then
    // one more for each, and 0 again only when the primary PIN is entered.
    let mut shared = input.v2.as_ref().map_or(0, |v2| v2.session_rotations);
    // For a session of the primary profile, the changes made through it; `None` for any other session.
    let mut own: Option<u32> = None;
    for op in input.ops.iter().take(24) {
        match op {
            Op::Unlock(p) => {
                let before = storage.snapshot().unwrap();
                if let Ok(s) = vault.unlock(pin(*p)) {
                    session = Some(s);
                    own = opens_primary(device_secret, &before, pin(*p)).then_some(0);
                    if own.is_some() {
                        shared = 0;
                    }
                }
            }
            Op::OpenAdmin(p) => {
                let before = storage.snapshot().unwrap();
                let r = vault.open_admin(pin(*p));
                if !matches!(r, Err(Error::InvalidPin)) && opens_primary(device_secret, &before, pin(*p)) {
                    shared = 0;
                }
                if let Ok(a) = r {
                    admin = Some(a);
                }
            }
            Op::Save(settings) => {
                if let Some(s) = session.as_mut() {
                    let _ = s.set_settings(settings.clone());
                }
            }
            Op::AddDecoy(p) => {
                if let Some(a) = admin.as_mut() {
                    if let Ok(i) = a.add_decoy(pin(*p), Profile::new(b"decoy".to_vec(), b"{}".to_vec())) {
                        known.push(i);
                    }
                }
            }
            Op::AddPanic { pin: p, opens, wipe } => {
                if let Some(a) = admin.as_mut() {
                    let wipe: Vec<ProfileId> = wipe.iter().map(|w| id(&known, *w)).collect();
                    if let Ok(i) = a.add_panic(pin(*p), id(&known, *opens), &wipe) {
                        known.push(i);
                    }
                }
            }
            Op::Remove(r) => {
                if let Some(a) = admin.as_mut() {
                    let _ = a.remove(id(&known, *r));
                }
            }
            Op::ChangePrimaryPin(p) => {
                if let Some(a) = admin.as_mut() {
                    let _ = a.change_pin(PinTarget::Primary, pin(*p));
                }
            }
            Op::ChangePin { id: r, pin: p } => {
                if let Some(a) = admin.as_mut() {
                    let _ = a.change_pin(PinTarget::Profile(id(&known, *r)), pin(*p));
                }
            }
            Op::UpdateDecoy(r) => {
                if let Some(a) = admin.as_mut() {
                    let _ = a.update_decoy(id(&known, *r), Profile::new(b"new".to_vec(), b"{}".to_vec()));
                }
            }
            Op::ReadDecoy(r) => {
                if let Some(a) = admin.as_ref() {
                    let _ = a.read_decoy(id(&known, *r));
                }
            }
            Op::Profiles => {
                if let Some(Ok(list)) = admin.as_ref().map(|a| a.profiles()) {
                    for p in list {
                        assert!((p.id.to_raw() as usize) < SLOT_COUNT);
                        if !known.contains(&p.id) {
                            known.push(p.id);
                        }
                        if let Some(o) = p.opens {
                            assert!((o.to_raw() as usize) < SLOT_COUNT);
                        }
                    }
                }
            }
            Op::SetMaxAttempts(n) => {
                if let Some(a) = admin.as_mut() {
                    let _ = a.set_max_attempts(u32::from(*n % 8));
                }
            }
            Op::Upgrade => {
                if let Some(a) = admin.as_mut() {
                    if a.session_mut().upgrade_to_v2().is_ok() {
                        len = V2_FILE_LEN;
                    }
                }
            }
            Op::SessionChangePin(p) => {
                if let Some(s) = session.as_mut() {
                    if matches!(s.change_pin(pin(*p)), Ok(()) | Err(Error::PinInUse)) {
                        let used = own.as_mut().unwrap_or(&mut shared);
                        assert!(*used < MAX_SESSION_ROTATIONS, "more session PIN changes than the limit");
                        *used += 1;
                    }
                }
            }
        }
        let bytes = storage.snapshot().expect("the vault file never disappears");
        // A migrated vault never goes back to v1.
        assert_eq!(bytes.len(), len);
    }
}
