//! Model-based property test: random sequences of admin operations and unlocks are checked against a
//! tiny reference model. The invariants that matter most (G4 / panic safety):
//!
//! - the real profile disappears only after a panic PIN, never because of any other operation;
//! - a panic PIN always wipes exactly its targets and opens its decoy;
//! - every PIN opens exactly the profile the model says, or is rejected.

use std::collections::BTreeMap;
use std::time::Duration;

use duress_core::*;
use proptest::prelude::*;

const PINS: [&str; 6] = ["p0", "p1", "p2", "p3", "p4", "p5"];

#[derive(Clone, Debug)]
enum Op {
    AddDecoy { pin: usize, secret: u8 },
    AddPanic { pin: usize, opens: usize, wipe: Vec<usize> },
    Remove { pick: usize },
    ChangePin { pick: Option<usize>, pin: usize },
    UpdateDecoy { pick: usize, secret: u8 },
    Unlock { pin: usize },
    SaveFromSession { pin: usize, secret: u8 },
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
    let mut m = Model {
        primary_pin: "primary".into(),
        primary_alive: true,
        primary_secret: b"REAL".to_vec(),
        profiles: BTreeMap::new(),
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
                    m.primary_secret = vec![secret];
                } else if let Some(Entry::Decoy { secret: old, .. }) =
                    m.profiles.values_mut().find(|e| Model::pin_of(e) == p)
                {
                    *old = vec![secret];
                }
            }
            _ if !m.primary_alive => {
                // After a panic the admin handle points at a wiped slot: every admin call must fail closed.
                prop_assert!(matches!(admin.profiles(), Err(Error::Corrupt)));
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vault_matches_model(ops in proptest::collection::vec(op(), 1..40)) {
        run(ops)?;
    }
}
