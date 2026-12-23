//! Model-based property test: random sequences of admin operations and unlocks are checked against a
//! tiny reference model. The invariants that matter most (G4 / panic safety):
//!
//! - the real profile disappears only after a panic PIN, never because of any other operation;
//! - a panic PIN always wipes exactly its targets and opens its decoy;
//! - every PIN opens exactly the profile the model says, or is rejected.
//!
//! The same model also drives the experimental format v2 (migration at the start or at a random point, PIN
//! rotation from the primary and decoy sessions, admin PIN changes) and a v2 vault with auto-wipe armed. A panic
//! session is modelled only as "opens the decoy and wipes the rest": its own PIN changes are not exercised.

use std::collections::BTreeMap;
use std::time::Duration;

use duress_core::*;
use proptest::prelude::*;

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
    /// Session PIN changes since the last unlock of the primary profile.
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
                m.rotations += 1;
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

/// A v2 vault with auto-wipe armed. Model: a wrong PIN counts, the real PIN resets the count, a decoy PIN leaves it
/// alone, and reaching the limit wipes everything (real, decoys and every envelope) so no PIN works any more. Session
/// PIN changes share one count that only the real PIN resets; they never count as wrong PINs.
fn run_auto_wipe(steps: Vec<(u8, u8)>, max_attempts: u32) -> std::result::Result<(), TestCaseError> {
    let v = Vault::new(
        MemoryStorage::new(),
        VaultOptions {
            device_secret: Some([6; 32]),
            min_unlock_duration: Duration::ZERO,
            allow_without_device_secret: false,
        },
    );
    let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 }, max_attempts };
    let mut admin = v.create(fast, b"primary", Profile::new(b"REAL".to_vec(), vec![])).unwrap();
    admin.add_decoy(b"decoy", Profile::new(b"DECOY".to_vec(), vec![])).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    drop(admin);

    let (mut primary, mut decoy) = ("primary".to_string(), "decoy".to_string());
    let (mut failed, mut wiped, mut rotations) = (0u32, false, 0u32);
    let mut counter = 0u32;
    for (kind, arg) in steps {
        // kind: 0 real PIN, 1 decoy PIN, 2 wrong PIN, 3 real session rotates its PIN, 4 decoy session rotates.
        let fresh = |counter: &mut u32| {
            *counter += 1;
            format!("n{}-{arg}", *counter)
        };
        match kind % 5 {
            0 | 1 => {
                let (pin, secret, real) =
                    if kind % 5 == 0 { (&primary, &b"REAL"[..], true) } else { (&decoy, &b"DECOY"[..], false) };
                let got = v.unlock(pin.as_bytes());
                if wiped {
                    prop_assert!(matches!(got, Err(Error::InvalidPin)));
                } else {
                    prop_assert_eq!(got.unwrap().secret().to_vec(), secret.to_vec());
                    if real {
                        failed = 0;
                        rotations = 0;
                    }
                }
            }
            2 => {
                let got = v.unlock(fresh(&mut counter).as_bytes());
                prop_assert!(matches!(got, Err(Error::InvalidPin)));
                if !wiped {
                    failed += 1;
                    wiped = max_attempts > 0 && failed >= max_attempts;
                }
            }
            _ => {
                let real = kind % 5 == 3;
                let old = if real { primary.clone() } else { decoy.clone() };
                let new = fresh(&mut counter);
                match v.unlock(old.as_bytes()) {
                    Err(e) => {
                        prop_assert!(wiped && matches!(e, Error::InvalidPin), "unexpected {e:?}");
                    }
                    Ok(mut s) => {
                        prop_assert!(!wiped);
                        if real {
                            failed = 0;
                            rotations = 0;
                        }
                        if rotations >= MAX_SESSION_ROTATIONS {
                            prop_assert!(matches!(s.change_pin(new.as_bytes()), Err(Error::PinChangeLimit)));
                        } else {
                            s.change_pin(new.as_bytes()).unwrap();
                            rotations += 1;
                            if real {
                                primary = new;
                            } else {
                                decoy = new;
                            }
                        }
                    }
                }
            }
        }
    }
    // Final sweep, whatever happened: a wiped vault accepts nothing, otherwise both current PINs still work.
    for (pin, secret) in [(decoy.clone(), &b"DECOY"[..]), (primary.clone(), b"REAL")] {
        let got = v.unlock(pin.as_bytes());
        if wiped {
            prop_assert!(matches!(got, Err(Error::InvalidPin)));
        } else {
            prop_assert_eq!(got.unwrap().secret().to_vec(), secret.to_vec());
        }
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
    fn v2_auto_wipe_matches_model(
        steps in proptest::collection::vec((0u8..5, any::<u8>()), 1..24),
        max_attempts in 0u32..5,
    ) {
        run_auto_wipe(steps, max_attempts)?;
    }
}
