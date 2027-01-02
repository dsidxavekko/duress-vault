//! Model-based property test: random sequences of admin operations and unlocks are checked against a
//! tiny reference model. The invariants that matter most (G4 / panic safety):
//!
//! - the real profile disappears only after a panic PIN, never because of any other operation;
//! - a panic PIN always wipes exactly its targets and opens its decoy;
//! - every PIN opens exactly the profile the model says, or is rejected.
//!
//! The same model also drives the experimental format v2 (migration at the start or at a random point, PIN
//! rotation from every kind of session, admin PIN changes).
//!
//! A second model covers the attempt counter with auto-wipe armed, on v1 and v2: real, decoy, panic and wrong PINs
//! through `unlock` and `open_admin`, and PIN changes from sessions. It compares the counter stored in the file after
//! every step. These tests look for counterexamples; they prove nothing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use duress_core::*;
use hkdf::Hkdf;
use proptest::prelude::*;
use sha2::Sha256;

const PINS: [&str; 6] = ["p0", "p1", "p2", "p3", "p4", "p5"];

#[derive(Clone, Debug)]
enum Op {
    AddDecoy {
        pin: usize,
        secret: u8,
    },
    AddPanic {
        pin: usize,
        opens: usize,
        wipe: Vec<usize>,
    },
    Remove {
        pick: usize,
    },
    ChangePin {
        pick: Option<usize>,
        pin: usize,
    },
    UpdateDecoy {
        pick: usize,
        secret: u8,
    },
    Unlock {
        pin: usize,
    },
    SaveFromSession {
        pin: usize,
        secret: u8,
    },
    /// v2 only (needs `op_v2`): migrate from the primary session.
    Upgrade,
    /// A session of any kind replaces the PIN that opened it; `Session::change_pin` on v2, refused on v1.
    Rotate {
        pin: usize,
        new: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..PINS.len(), any::<u8>()).prop_map(|(pin, secret)| Op::AddDecoy { pin, secret }),
        2 => (0..PINS.len(), 0..4usize, proptest::collection::vec(0..4usize, 0..3))
            .prop_map(|(pin, opens, wipe)| Op::AddPanic { pin, opens, wipe }),
        1 => (0..4usize).prop_map(|pick| Op::Remove { pick }),
        1 => (proptest::option::of(0..4usize), 0..PINS.len()).prop_map(|(pick, pin)| Op::ChangePin { pick, pin }),
        1 => (0..4usize, any::<u8>()).prop_map(|(pick, secret)| Op::UpdateDecoy { pick, secret }),
        4 => (0..PINS.len() + 2).prop_map(|pin| Op::Unlock { pin }),
        1 => (0..PINS.len() + 2, any::<u8>()).prop_map(|(pin, secret)| Op::SaveFromSession { pin, secret }),
    ]
}

/// The v1 strategy plus migration and session PIN rotation.
fn op_v2() -> impl Strategy<Value = Op> {
    prop_oneof![
        12 => op(),
        1 => Just(Op::Upgrade),
        3 => (0..PINS.len() + 2, 0..PINS.len() + 2).prop_map(|(pin, new)| Op::Rotate { pin, new }),
    ]
}

#[derive(Clone, Debug, PartialEq)]
enum Entry {
    Decoy { pin: String, secret: Vec<u8> },
    Panic { pin: String, opens: ProfileId, wipe: Vec<ProfileId> },
}

#[derive(Debug)]
struct Model {
    primary_pin: String,
    primary_alive: bool,
    primary_secret: Vec<u8>,
    profiles: BTreeMap<ProfileId, Entry>,
    /// Session PIN changes stored since the last unlock of the primary profile; its own sessions store none.
    rotations: u32,
}

enum Expect {
    Opens(Vec<u8>),
    Invalid,
    /// Panic whose decoy was already wiped by another panic: wipes, then fails closed.
    Corrupt,
}

impl Model {
    fn pin_of(e: &Entry) -> &str {
        match e {
            Entry::Decoy { pin, .. } | Entry::Panic { pin, .. } => pin,
        }
    }

    fn pin_in_use(&self, pin: &str) -> bool {
        (self.primary_alive && self.primary_pin == pin) || self.profiles.values().any(|e| Self::pin_of(e) == pin)
    }

    fn pick(&self, i: usize) -> Option<ProfileId> {
        let ids: Vec<_> = self.profiles.keys().copied().collect();
        (!ids.is_empty()).then(|| ids[i % ids.len()])
    }

    fn decoys(&self) -> Vec<ProfileId> {
        self.profiles.iter().filter(|(_, e)| matches!(e, Entry::Decoy { .. })).map(|(id, _)| *id).collect()
    }

    /// Applies an unlock to the model and returns what the vault must answer.
    fn unlock(&mut self, pin: &str) -> Expect {
        if self.primary_alive && pin == self.primary_pin {
            self.rotations = 0;
            return Expect::Opens(self.primary_secret.clone());
        }
        let Some((id, e)) = self.profiles.iter().find(|(_, e)| Self::pin_of(e) == pin).map(|(i, e)| (*i, e.clone()))
        else {
            return Expect::Invalid;
        };
        match e {
            Entry::Decoy { secret, .. } => Expect::Opens(secret),
            Entry::Panic { opens, wipe, .. } => {
                self.primary_alive = false;
                for w in wipe.iter().filter(|w| **w != id && **w != opens) {
                    self.profiles.remove(w);
                }
                match self.profiles.get(&opens) {
                    Some(Entry::Decoy { secret, .. }) => Expect::Opens(secret.clone()),
                    _ => Expect::Corrupt,
                }
            }
        }
    }
}

fn pin(i: usize) -> String {
    PINS.get(i).map(|s| s.to_string()).unwrap_or_else(|| format!("unused{i}"))
}

fn run(ops: Vec<Op>) -> std::result::Result<(), TestCaseError> {
    run_with(ops, false)
}

/// With `v2_at_start` the empty vault is migrated right after creation; otherwise it stays v1 until an `Upgrade` op.
fn run_with(ops: Vec<Op>, v2_at_start: bool) -> std::result::Result<(), TestCaseError> {
    let v = Vault::new(
        MemoryStorage::new(),
        VaultOptions {
            device_secret: Some([5; 32]),
            min_unlock_duration: Duration::ZERO,
            allow_without_device_secret: false,
        },
    );
    let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
    let mut admin = v.create(fast, b"primary", Profile::new(b"REAL".to_vec(), vec![])).unwrap();
    let mut upgraded = false;
    if v2_at_start {
        admin.session_mut().upgrade_to_v2().unwrap();
        upgraded = true;
    }
    let mut m = Model {
        primary_pin: "primary".into(),
        primary_alive: true,
        primary_secret: b"REAL".to_vec(),
        profiles: BTreeMap::new(),
        rotations: 0,
    };

    for op in ops {
        match op {
            Op::Unlock { pin: p } => {
                let p = pin(p);
                let got = v.unlock(p.as_bytes());
                match m.unlock(&p) {
                    Expect::Opens(s) => prop_assert_eq!(got.map(|x| x.secret().to_vec()).ok(), Some(s), "unlock {}", p),
                    Expect::Invalid => prop_assert!(matches!(got, Err(Error::InvalidPin)), "unlock {} should fail", p),
                    Expect::Corrupt => {
                        prop_assert!(matches!(got, Err(Error::Corrupt)), "unlock {} should be corrupt", p)
                    }
                }
            }
            Op::SaveFromSession { pin: p, secret } => {
                let p = pin(p);
                // Only non-destructive unlocks here (real profile or a decoy); panics are covered by `Unlock`.
                let opens_real = m.primary_alive && p == m.primary_pin;
                let opens_decoy = m.profiles.values().any(|e| matches!(e, Entry::Decoy { pin, .. } if *pin == p));
                if !opens_real && !opens_decoy {
                    continue;
                }
                let mut s = v.unlock(p.as_bytes()).unwrap();
                s.save(Profile::new(vec![secret], vec![])).unwrap();
                if m.primary_alive && p == m.primary_pin {
                    m.rotations = 0;
                    m.primary_secret = vec![secret];
                } else if let Some(Entry::Decoy { secret: old, .. }) =
                    m.profiles.values_mut().find(|e| Model::pin_of(e) == p)
                {
                    *old = vec![secret];
                }
            }
            Op::Rotate { pin: p, new } => {
                let (p, new) = (pin(p), pin(new));
                let opens_real = m.primary_alive && p == m.primary_pin;
                let got = v.unlock(p.as_bytes());
                let mut s = match m.unlock(&p) {
                    Expect::Opens(_) => got.unwrap(),
                    Expect::Invalid => {
                        prop_assert!(matches!(got, Err(Error::InvalidPin)));
                        continue;
                    }
                    Expect::Corrupt => {
                        prop_assert!(matches!(got, Err(Error::Corrupt)));
                        continue;
                    }
                };
                let got = s.change_pin(new.as_bytes());
                if !upgraded {
                    prop_assert!(matches!(got, Err(Error::InvalidArgument(_))), "v1 has no PIN envelopes");
                    continue;
                }
                if m.rotations >= MAX_SESSION_ROTATIONS {
                    prop_assert!(matches!(got, Err(Error::PinChangeLimit)));
                    continue;
                }
                if !opens_real {
                    m.rotations += 1;
                }
                if m.pin_in_use(&new) {
                    prop_assert!(matches!(got, Err(Error::PinInUse)));
                    continue;
                }
                got.unwrap();
                drop(s);
                if opens_real {
                    m.primary_pin = new.clone();
                    // The session rewrote the primary envelope: the old admin handle is stale, so reopen it.
                    admin = v.open_admin(new.as_bytes()).unwrap();
                    m.rotations = 0;
                } else if let Some(Entry::Decoy { pin, .. } | Entry::Panic { pin, .. }) =
                    m.profiles.values_mut().find(|e| Model::pin_of(e) == p)
                {
                    *pin = new;
                }
            }
            _ if !m.primary_alive => {
                // After a panic the admin handle points at a wiped slot: every admin call must fail closed.
                let got = admin.profiles();
                if upgraded {
                    // v2 notices the wiped envelope first (binding mismatch); v1 finds an undecryptable slot.
                    prop_assert!(matches!(got, Err(Error::InvalidPin | Error::Corrupt)));
                } else {
                    prop_assert!(matches!(got, Err(Error::Corrupt)));
                }
            }
            Op::AddDecoy { pin: p, secret } => {
                let p = pin(p);
                let got = admin.add_decoy(p.as_bytes(), Profile::new(vec![secret], vec![]));
                if m.pin_in_use(&p) {
                    prop_assert!(matches!(got, Err(Error::PinInUse)));
                } else if m.profiles.len() == SLOT_COUNT - 1 {
                    prop_assert!(matches!(got, Err(Error::NoFreeSlot)));
                } else {
                    let id = got.unwrap();
                    prop_assert!(!m.profiles.contains_key(&id));
                    m.profiles.insert(id, Entry::Decoy { pin: p, secret: vec![secret] });
                }
            }
            Op::AddPanic { pin: p, opens, wipe } => {
                let decoys = m.decoys();
                if decoys.is_empty() {
                    continue;
                }
                let p = pin(p);
                let opens = decoys[opens % decoys.len()];
                let mut wipe: Vec<ProfileId> =
                    wipe.into_iter().filter_map(|i| m.pick(i)).filter(|w| *w != opens).collect();
                wipe.dedup();
                let got = admin.add_panic(p.as_bytes(), opens, &wipe);
                if m.pin_in_use(&p) {
                    prop_assert!(matches!(got, Err(Error::PinInUse)));
                } else if m.profiles.len() == SLOT_COUNT - 1 {
                    prop_assert!(matches!(got, Err(Error::NoFreeSlot)));
                } else {
                    let id = got.unwrap();
                    m.profiles.insert(id, Entry::Panic { pin: p, opens, wipe });
                }
            }
            Op::Remove { pick } => {
                let Some(id) = m.pick(pick) else { continue };
                let got = admin.remove(id);
                let referenced = m.profiles.values().any(|e| matches!(e, Entry::Panic { opens, .. } if *opens == id));
                if referenced {
                    prop_assert!(matches!(got, Err(Error::InUse)));
                } else {
                    got.unwrap();
                    m.profiles.remove(&id);
                    for e in m.profiles.values_mut() {
                        if let Entry::Panic { wipe, .. } = e {
                            wipe.retain(|w| *w != id);
                        }
                    }
                }
            }
            Op::ChangePin { pick, pin: p } => {
                let p = pin(p);
                let target = match pick {
                    None => Some(PinTarget::Primary),
                    Some(i) => m.pick(i).map(PinTarget::Profile),
                };
                let Some(target) = target else { continue };
                let got = admin.change_pin(target, p.as_bytes());
                if m.pin_in_use(&p) {
                    prop_assert!(matches!(got, Err(Error::PinInUse)));
                    continue;
                }
                got.unwrap();
                match target {
                    PinTarget::Primary => m.primary_pin = p,
                    PinTarget::Profile(id) => match m.profiles.get_mut(&id).unwrap() {
                        Entry::Decoy { pin, .. } | Entry::Panic { pin, .. } => *pin = p,
                    },
                }
            }
            Op::Upgrade => {
                admin.session_mut().upgrade_to_v2().unwrap();
                upgraded = true;
            }
            Op::UpdateDecoy { pick, secret } => {
                let Some(id) = m.pick(pick) else { continue };
                let got = admin.update_decoy(id, Profile::new(vec![secret], vec![]));
                match m.profiles.get_mut(&id).unwrap() {
                    Entry::Decoy { secret: s, .. } => {
                        got.unwrap();
                        *s = vec![secret];
                    }
                    Entry::Panic { .. } => prop_assert!(matches!(got, Err(Error::InvalidArgument(_)))),
                }
            }
        }

        // Directory as seen by the real owner always matches the model.
        if m.primary_alive {
            let mut listed: Vec<_> = admin.profiles().unwrap().into_iter().map(|i| i.id).collect();
            listed.sort_by_key(|id| id.to_raw());
            let mut expected: Vec<_> = m.profiles.keys().copied().collect();
            expected.sort_by_key(|id| id.to_raw());
            prop_assert_eq!(listed, expected);
        }
    }

    // Final sweep: every PIN behaves exactly as the model predicts (non-destructive ones first).
    let mut pins: Vec<String> = (0..PINS.len() + 2).map(pin).chain(["primary".to_string()]).collect();
    pins.sort_by_key(|p| m.profiles.values().any(|e| matches!(e, Entry::Panic { pin, .. } if pin == p)));
    for p in pins {
        let got = v.unlock(p.as_bytes());
        match m.unlock(&p) {
            Expect::Opens(s) => prop_assert_eq!(got.map(|x| x.secret().to_vec()).ok(), Some(s), "final {}", p),
            Expect::Invalid => prop_assert!(matches!(got, Err(Error::InvalidPin)), "final {} should fail", p),
            Expect::Corrupt => prop_assert!(matches!(got, Err(Error::Corrupt)), "final {} should be corrupt", p),
        }
    }
    Ok(())
}

/// The three PINs of the auto-wipe model and what each of them opens at the moment.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Opens {
    Real,
    Decoy,
    Panic,
    Nothing,
}

/// Reference model of the attempt counter, the auto-wipe and the panic PIN.
#[derive(Debug)]
struct Attempts {
    primary: String,
    decoy: String,
    panic: String,
    /// The real profile exists: no panic and no auto-wipe so far.
    real_alive: bool,
    /// Auto-wipe has destroyed every slot.
    wiped: bool,
    failed: u32,
    rotations: u32,
    max_attempts: u32,
}

impl Attempts {
    fn opens(&self, pin: &str) -> Opens {
        match pin {
            _ if self.wiped => Opens::Nothing,
            p if self.real_alive && p == self.primary => Opens::Real,
            p if p == self.decoy => Opens::Decoy,
            p if p == self.panic => Opens::Panic,
            _ => Opens::Nothing,
        }
    }

    /// One attempt, through `unlock` or `open_admin`: both do the same to the file.
    fn attempt(&mut self, pin: &str) -> Opens {
        let opens = self.opens(pin);
        match opens {
            Opens::Real => (self.failed, self.rotations) = (0, 0),
            Opens::Decoy => {}
            Opens::Panic => self.real_alive = false,
            Opens::Nothing => {
                self.failed += 1;
                if self.max_attempts > 0 && self.failed >= self.max_attempts {
                    (self.wiped, self.real_alive) = (true, false);
                }
            }
        }
        opens
    }
}

const COUNTED_SECRET: [u8; 32] = [6; 32];

/// `failed_attempts` and, on v2, `session_rotations` (0 on v1) as stored in the file, read as `docs/SPEC.md` describes
/// them and not through the library.
fn stored_counts(st: &MemoryStorage) -> (u32, u32) {
    let file = st.snapshot().unwrap();
    let mut key = Key::default();
    Hkdf::<Sha256>::new(Some(b"duress/v1/outer"), &COUNTED_SECRET).expand(b"outer-key", &mut key).unwrap();
    let inner = XChaCha20Poly1305::new(&key)
        .decrypt(XNonce::from_slice(&file[1..25]), Payload { msg: &file[25..], aad: &file[..1] })
        .unwrap();
    let rotations = if file[0] == 2 { &inner[inner.len() - 4..] } else { &[0; 4] };
    (u32::from_le_bytes(inner[16..20].try_into().unwrap()), u32::from_le_bytes(rotations.try_into().unwrap()))
}

/// A vault with a decoy, a panic PIN and auto-wipe armed. After every step both stored counters must equal the model's:
/// a wrong PIN counts, only the real PIN resets the count, a decoy or panic PIN leaves it alone, and reaching the limit
/// wipes everything. After a panic the real PIN is a wrong PIN and the decoy keeps opening. Session PIN changes (v2)
/// from a decoy or panic session share one count that only the real PIN resets, those from the real profile are not
/// stored, and none counts as a wrong PIN. So whoever holds a decoy PIN gets at
/// most `max_attempts` wrong PINs and, on v2, `MAX_SESSION_ROTATIONS` answers about PINs in use, in any order.
fn run_auto_wipe(steps: Vec<(u8, u8)>, max_attempts: u32, v2: bool) -> std::result::Result<(), TestCaseError> {
    let st = Arc::new(MemoryStorage::new());
    let v = Vault::new(
        st.clone(),
        VaultOptions {
            device_secret: Some(COUNTED_SECRET),
            min_unlock_duration: Duration::ZERO,
            allow_without_device_secret: false,
        },
    );
    let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 }, max_attempts };
    let mut admin = v.create(fast, b"primary", Profile::new(b"REAL".to_vec(), vec![])).unwrap();
    let decoy = admin.add_decoy(b"decoy", Profile::new(b"DECOY".to_vec(), vec![])).unwrap();
    admin.add_panic(b"panic", decoy, &[]).unwrap();
    if v2 {
        admin.session_mut().upgrade_to_v2().unwrap();
    }
    drop(admin);

    let mut m = Attempts {
        primary: "primary".into(),
        decoy: "decoy".into(),
        panic: "panic".into(),
        real_alive: true,
        wiped: false,
        failed: 0,
        rotations: 0,
        max_attempts,
    };
    for (n, (kind, arg)) in steps.into_iter().enumerate() {
        // Which PIN is typed: 0 real, 1 decoy, 2 panic, otherwise a wrong one. The panic PIN is rarer, since little
        // changes after it.
        let typed = |which: u8, m: &Attempts| match which {
            0 | 1 => m.primary.clone(),
            2 | 3 => m.decoy.clone(),
            4 => m.panic.clone(),
            _ => format!("wrong{n}-{which}"),
        };
        let pin = typed(kind % 8, &m);
        match kind / 8 {
            0 | 1 => {
                let got = v.unlock(pin.as_bytes()).map(|s| s.secret().to_vec());
                match m.attempt(&pin) {
                    Opens::Real => prop_assert_eq!(got.ok(), Some(b"REAL".to_vec())),
                    Opens::Decoy | Opens::Panic => prop_assert_eq!(got.ok(), Some(b"DECOY".to_vec())),
                    Opens::Nothing => prop_assert!(matches!(got, Err(Error::InvalidPin))),
                }
            }
            2 => {
                let got = v.open_admin(pin.as_bytes());
                if m.attempt(&pin) == Opens::Real {
                    prop_assert!(got.is_ok());
                } else {
                    prop_assert!(matches!(got.err(), Some(Error::InvalidPin)));
                }
            }
            _ => {
                let got = v.unlock(pin.as_bytes());
                let opens = m.attempt(&pin);
                if opens == Opens::Nothing {
                    prop_assert!(matches!(got.err(), Some(Error::InvalidPin)));
                } else {
                    // The new PIN may be one that is in use, which is how a session holder would test a guess.
                    let new = typed(arg % 8, &m);
                    let got = got.unwrap().change_pin(new.as_bytes());
                    if !v2 {
                        prop_assert!(matches!(got, Err(Error::InvalidArgument(_))));
                    } else if m.rotations >= MAX_SESSION_ROTATIONS {
                        prop_assert!(matches!(got, Err(Error::PinChangeLimit)));
                    } else {
                        if opens != Opens::Real {
                            m.rotations += 1;
                        }
                        if m.opens(&new) != Opens::Nothing {
                            prop_assert!(matches!(got, Err(Error::PinInUse)));
                        } else {
                            got.unwrap();
                            match opens {
                                Opens::Real => m.primary = new,
                                Opens::Decoy => m.decoy = new,
                                _ => m.panic = new,
                            }
                        }
                    }
                }
            }
        }
        prop_assert_eq!(stored_counts(&st), (m.failed, m.rotations), "step {}: {:?}", n, m);
    }
    // Final sweep, the panic PIN last: whatever happened, the decoy opens unless auto-wipe destroyed it.
    for pin in [m.decoy.clone(), m.primary.clone(), m.panic.clone(), m.decoy.clone(), m.primary.clone()] {
        let got = v.unlock(pin.as_bytes()).map(|s| s.secret().to_vec());
        match m.attempt(&pin) {
            Opens::Real => prop_assert_eq!(got.ok(), Some(b"REAL".to_vec())),
            Opens::Decoy | Opens::Panic => prop_assert_eq!(got.ok(), Some(b"DECOY".to_vec())),
            Opens::Nothing => prop_assert!(matches!(got, Err(Error::InvalidPin))),
        }
        prop_assert_eq!(stored_counts(&st), (m.failed, m.rotations), "final: {:?}", m);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vault_matches_model(ops in proptest::collection::vec(op(), 1..40)) {
        run(ops)?;
    }

    /// Migrated while empty: every later operation runs on v2.
    #[test]
    fn v2_vault_matches_model(ops in proptest::collection::vec(op_v2(), 1..40)) {
        run_with(ops, true)?;
    }

    /// Migrated at a random point of a populated vault, rotations before it are refused.
    #[test]
    fn migration_midway_matches_model(ops in proptest::collection::vec(op_v2(), 1..40)) {
        run_with(ops, false)?;
    }

    #[test]
    fn auto_wipe_and_panic_match_model(
        steps in proptest::collection::vec((0u8..32, any::<u8>()), 1..32),
        max_attempts in 0u32..8,
        v2 in any::<bool>(),
    ) {
        run_auto_wipe(steps, max_attempts, v2)?;
    }
}
