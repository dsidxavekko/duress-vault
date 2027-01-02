//! Test-vector scenarios, shared by `examples/gen_vectors.rs` (generation) and `tests/vectors.rs`
//! (byte-for-byte regeneration check). Requires the `insecure-test-rng` feature.

use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use duress_core::*;
use serde_json::{json, Value};

pub enum Op {
    Create {
        pin: &'static str,
        secret: &'static [u8],
        settings: &'static [u8],
    },
    AddDecoy {
        pin: &'static str,
        secret: &'static [u8],
        settings: &'static [u8],
    },
    /// `opens` / `also_wipe` are indexes of earlier `AddDecoy` steps in `setup`.
    AddPanic {
        pin: &'static str,
        opens: usize,
        also_wipe: &'static [usize],
    },
    /// Replaces the plaintext of the slot `pin` opens with `plaintext_prefix` and zero padding (a malformed slot).
    TamperSlot {
        pin: &'static str,
        plaintext_prefix: &'static [u8],
    },
    /// Flips one ciphertext byte in the payload of the v2 slot whose envelope `pin` opens, so that the envelope still
    /// opens and the payload does not authenticate.
    DamagePayload {
        pin: &'static str,
    },
    /// Migrates to format v2 from the primary session (`Session::upgrade_to_v2`).
    UpgradeV2,
    /// Unlocks with `pin` and rotates that profile's own PIN to `new_pin` (`Session::change_pin`). Ends the
    /// admin view, so later steps cannot use it.
    ChangePin {
        pin: &'static str,
        new_pin: &'static str,
    },
    /// Admin PIN change; `step` is an earlier setup step (0 is the primary).
    AdminChangePin {
        step: usize,
        new_pin: &'static str,
    },
}

pub struct Scenario {
    pub name: &'static str,
    pub description: &'static str,
    pub seed: [u8; 32],
    pub device_secret: Option<[u8; 32]>,
    pub kdf: KdfParams,
    pub max_attempts: u32,
    pub setup: Vec<Op>,
    /// PINs tried in order after setup; each result is recorded.
    pub unlocks: Vec<&'static str>,
}

const KDF: KdfParams = KdfParams { m_cost_kib: 256, t_cost: 2, p_cost: 1 };

pub fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            name: "01-primary-only",
            description: "Only the real profile; no device secret.",
            seed: [1; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 0,
            setup: vec![Op::Create { pin: "482915", secret: b"real secret", settings: b"{\"fiat\":\"UAH\"}" }],
            unlocks: vec!["482915", "000000", "482915"],
        },
        Scenario {
            name: "02-decoy-and-panic",
            description: "Real profile, one decoy and a panic PIN opening it; device secret set. The panic PIN is \
                          tried last, after which the real PIN no longer works.",
            seed: [2; 32],
            device_secret: Some([0xd5; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real secret", settings: b"real settings" },
                Op::AddDecoy { pin: "1379", secret: b"decoy secret", settings: b"decoy settings" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
            ],
            unlocks: vec!["482915", "1379", "9999", "0000", "482915", "1379", "0000"],
        },
        Scenario {
            name: "03-full-vault",
            description: "All four slots used: real profile, two decoys, and a panic PIN that opens the first decoy \
                          and also wipes the second.",
            seed: [3; 32],
            device_secret: Some([0x3c; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "11111111", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "2222", secret: b"decoy one", settings: b"1" },
                Op::AddDecoy { pin: "3333", secret: b"decoy two", settings: b"2" },
                Op::AddPanic { pin: "4444", opens: 1, also_wipe: &[2] },
            ],
            unlocks: vec!["3333", "2222", "4444", "3333", "11111111", "2222"],
        },
        Scenario {
            name: "04-auto-wipe",
            description: "max_attempts = 3: two failures, a decoy unlock (returns only its own attempt), then a \
                          third failure wipes every slot.",
            seed: [4; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 3,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
            ],
            unlocks: vec!["1", "2", "1379", "3", "482915", "1379"],
        },
        Scenario {
            name: "05-malformed-panic",
            description: "The panic slot decrypts but its plaintext is malformed (kind 3, body_len = 0xFFFFFFFF). \
                          Entering the panic PIN returns corrupt and still wipes every other slot (fail safe), so \
                          the real and decoy PINs no longer work.",
            seed: [5; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::TamperSlot { pin: "0000", plaintext_prefix: &[3, 0xff, 0xff, 0xff, 0xff] },
            ],
            unlocks: vec!["1379", "0000", "482915", "1379", "0000"],
        },
        Scenario {
            name: "06-dirty-padding",
            description: "The decoy slot holds a well-formed body followed by one non-zero padding byte (SPEC §3.1). \
                          The decoy PIN returns corrupt and changes nothing; the real PIN still opens.",
            seed: [6; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::TamperSlot { pin: "1379", plaintext_prefix: DIRTY_DECOY },
            ],
            unlocks: vec!["1379", "482915", "1379"],
        },
    ]
}

/// Scenarios for `test-vectors/v2`: vaults migrated to the experimental format v2, built with the v1 writer and
/// then upgraded. Unlock results are recorded exactly as for v1.
pub fn scenarios_v2() -> Vec<Scenario> {
    vec![
        Scenario {
            name: "01-migrated",
            description: "A v1 vault with a real profile, one decoy and a panic PIN, migrated to v2; device secret \
                          set. Every PIN is tried; the panic PIN comes after the real PIN and wipes it.",
            seed: [7; 32],
            device_secret: Some([0x7a; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real secret", settings: b"real settings" },
                Op::AddDecoy { pin: "1379", secret: b"decoy secret", settings: b"decoy settings" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::UpgradeV2,
            ],
            unlocks: vec!["482915", "1379", "9999", "0000", "482915", "1379", "0000"],
        },
        Scenario {
            name: "02-migrated-full",
            description: "All four slots used (real profile, two decoys, a panic PIN that opens the first decoy \
                          and wipes the second), migrated to v2; no device secret.",
            seed: [8; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "11111111", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "2222", secret: b"decoy one", settings: b"1" },
                Op::AddDecoy { pin: "3333", secret: b"decoy two", settings: b"2" },
                Op::AddPanic { pin: "4444", opens: 1, also_wipe: &[2] },
                Op::UpgradeV2,
            ],
            unlocks: vec!["3333", "2222", "4444", "3333", "11111111", "2222"],
        },
        Scenario {
            name: "03-rotated-pins",
            description: "Migrated to v2, then the real profile and the decoy each rotate their own PIN from \
                          their own session. The old PINs stop working; the panic PIN still opens the decoy \
                          because it holds the decoy's data key, not its PIN. Only the decoy's change is in the \
                          stored count.",
            seed: [9; 32],
            device_secret: Some([0x9b; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real secret", settings: b"real settings" },
                Op::AddDecoy { pin: "1379", secret: b"decoy secret", settings: b"decoy settings" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::UpgradeV2,
                Op::ChangePin { pin: "482915", new_pin: "739150" },
                Op::ChangePin { pin: "1379", new_pin: "2468" },
            ],
            unlocks: vec!["482915", "1379", "739150", "2468", "0000", "739150", "2468"],
        },
        Scenario {
            name: "04-admin-rotated-pins",
            description: "Migrated to v2, then the admin view changes the primary PIN and a decoy PIN, each with a \
                          new data key. The panic PIN keeps opening the decoy.",
            seed: [10; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real secret", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy secret", settings: b"" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::UpgradeV2,
                Op::AdminChangePin { step: 0, new_pin: "6060" },
                Op::AdminChangePin { step: 1, new_pin: "7171" },
            ],
            unlocks: vec!["482915", "1379", "6060", "7171", "0000", "6060"],
        },
        Scenario {
            name: "05-auto-wipe",
            description: "A migrated vault with max_attempts = 3: two failures, a decoy unlock (returns only its \
                          own attempt), then a third failure wipes every slot and every envelope.",
            seed: [11; 32],
            device_secret: None,
            kdf: KDF,
            max_attempts: 3,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::UpgradeV2,
            ],
            unlocks: vec!["1", "2", "1379", "3", "482915", "1379"],
        },
        Scenario {
            name: "06-rotation-limit",
            description: "Migrated to v2, then the decoy changes its own PIN five times, the limit between two \
                          unlocks of the real profile. A wrong PIN and a decoy unlock leave the count; the real PIN \
                          resets it.",
            seed: [12; 32],
            device_secret: Some([0x1c; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::UpgradeV2,
                Op::ChangePin { pin: "1379", new_pin: "2001" },
                Op::ChangePin { pin: "2001", new_pin: "2002" },
                Op::ChangePin { pin: "2002", new_pin: "2003" },
                Op::ChangePin { pin: "2003", new_pin: "2004" },
                Op::ChangePin { pin: "2004", new_pin: "2005" },
            ],
            unlocks: vec!["9999", "1379", "2005", "482915", "2005"],
        },
        Scenario {
            name: "07-damaged-panic-slot",
            description: "The panic PIN's envelope opens but its slot payload does not authenticate; max_attempts = 2. \
                          The panic PIN returns corrupt, is counted and never wipes, past the limit too; the other PINs \
                          still open. The first wrong PIN past the limit then wipes every slot and every envelope.",
            seed: [13; 32],
            device_secret: Some([0x1d; 32]),
            kdf: KDF,
            max_attempts: 2,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::UpgradeV2,
                Op::DamagePayload { pin: "0000" },
            ],
            unlocks: vec![
                "0000", "0000", "0000", "1379", "482915", "0000", "0000", "0000", "9999", "0000", "1379", "482915",
            ],
        },
        Scenario {
            name: "08-panic-session-pin",
            description: "Migrated to v2, then a session opened with the panic PIN changes its PIN. The PIN that was \
                          typed is replaced; the decoy's own PIN stays, and the real profile stays wiped.",
            seed: [14; 32],
            device_secret: Some([0x1e; 32]),
            kdf: KDF,
            max_attempts: 0,
            setup: vec![
                Op::Create { pin: "482915", secret: b"real", settings: b"" },
                Op::AddDecoy { pin: "1379", secret: b"decoy", settings: b"" },
                Op::AddPanic { pin: "0000", opens: 1, also_wipe: &[] },
                Op::UpgradeV2,
                Op::ChangePin { pin: "0000", new_pin: "8642" },
            ],
            unlocks: vec!["0000", "8642", "1379", "482915", "8642"],
        },
    ]
}

fn outer(device_secret: Option<[u8; 32]>) -> XChaCha20Poly1305 {
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"duress/v1/outer"), &device_secret.unwrap_or_default())
        .expand(b"outer-key", &mut key)
        .unwrap();
    XChaCha20Poly1305::new((&key).into())
}

/// The inner file under the outer seal.
fn open_outer(file: &[u8], device_secret: Option<[u8; 32]>) -> Vec<u8> {
    outer(device_secret)
        .decrypt(XNonce::from_slice(&file[1..25]), Payload { msg: &file[25..], aad: &file[..1] })
        .unwrap()
}

/// The rotation count of a v2 file: the last four bytes of the inner file (SPEC, format v2).
fn session_rotations(file: &[u8], device_secret: Option<[u8; 32]>) -> u32 {
    let inner = open_outer(file, device_secret);
    u32::from_le_bytes(inner[inner.len() - 4..].try_into().unwrap())
}

/// See [`Op::DamagePayload`]. Finds the slot by trying each one on a copy: the PIN must get `Corrupt` and nothing but
/// the attempt counter may change (a panic PIN whose decoy is damaged also gets `Corrupt`, but it wipes).
fn damage_payload(file: &[u8], s: &Scenario, pin: &str) -> Vec<u8> {
    const HEADER: usize = 52;
    const SLOT: usize = 24 + 4096 + 16;
    let inner = open_outer(file, s.device_secret);
    (0..4)
        .find_map(|slot| {
            let mut inner = inner.clone();
            inner[HEADER + slot * SLOT + 100] ^= 1;
            let nonce = [0xda; 24];
            let sealed = outer(s.device_secret)
                .encrypt(XNonce::from_slice(&nonce), Payload { msg: &inner, aad: &file[..1] })
                .unwrap();
            let damaged = [&file[..1], &nonce, &sealed].concat();
            let st = Arc::new(MemoryStorage::new());
            st.replace(Some(damaged.clone()));
            let options = VaultOptions {
                device_secret: s.device_secret,
                min_unlock_duration: Duration::ZERO,
                allow_without_device_secret: true,
            };
            let corrupt = matches!(Vault::new(st.clone(), options).unlock(pin.as_bytes()), Err(Error::Corrupt));
            let after = open_outer(&st.snapshot().unwrap(), s.device_secret);
            (corrupt && after[20..] == inner[20..]).then_some(damaged)
        })
        .expect("the PIN opens an envelope")
}

/// A valid `Decoy` plaintext (storage key 0x11…, secret "decoy", no settings) followed by one padding byte 0x01.
const DIRTY_DECOY: &[u8] = &[
    2, 45, 0, 0, 0, // kind Decoy, body_len 45
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, //
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, //
    5, 0, 0, 0, b'd', b'e', b'c', b'o', b'y', // secret
    0, 0, 0, 0, // settings
    1, // the first padding byte
];

/// Runs the scenario with a seeded RNG and returns the test-vector JSON.
pub fn run(s: &Scenario) -> Value {
    testing::with_seed(s.seed, || {
        let st = Arc::new(MemoryStorage::new());
        let v = Vault::new(
            st.clone(),
            VaultOptions {
                device_secret: s.device_secret,
                min_unlock_duration: Duration::ZERO,
                allow_without_device_secret: true,
            },
        );
        let mut admin = None;
        let mut ids: Vec<Option<ProfileId>> = Vec::new();
        let mut setup = Vec::new();
        for op in &s.setup {
            match op {
                Op::Create { pin, secret, settings } => {
                    let opts = CreateOptions { kdf: s.kdf, max_attempts: s.max_attempts };
                    admin =
                        Some(v.create(opts, pin.as_bytes(), Profile::new(secret.to_vec(), settings.to_vec())).unwrap());
                    ids.push(None);
                    setup.push(json!({"op": "create", "pin": pin, "secret": hex::encode(secret), "settings": hex::encode(settings)}));
                }
                Op::AddDecoy { pin, secret, settings } => {
                    let a = admin.as_mut().unwrap();
                    ids.push(Some(
                        a.add_decoy(pin.as_bytes(), Profile::new(secret.to_vec(), settings.to_vec())).unwrap(),
                    ));
                    setup.push(json!({"op": "add_decoy", "pin": pin, "secret": hex::encode(secret), "settings": hex::encode(settings)}));
                }
                Op::AddPanic { pin, opens, also_wipe } => {
                    let a = admin.as_mut().unwrap();
                    let wipe: Vec<ProfileId> = also_wipe.iter().map(|i| ids[*i].unwrap()).collect();
                    ids.push(Some(a.add_panic(pin.as_bytes(), ids[*opens].unwrap(), &wipe).unwrap()));
                    setup.push(
                        json!({"op": "add_panic", "pin": pin, "opens_step": opens, "also_wipe_steps": also_wipe}),
                    );
                }
                Op::TamperSlot { pin, plaintext_prefix } => {
                    admin = None;
                    let file = st.snapshot().unwrap();
                    st.replace(Some(testing::tamper_slot(&file, s.device_secret, pin.as_bytes(), plaintext_prefix)));
                    setup.push(
                        json!({"op": "tamper_slot", "pin": pin, "plaintext_prefix": hex::encode(plaintext_prefix)}),
                    );
                }
                Op::DamagePayload { pin } => {
                    admin = None;
                    st.replace(Some(damage_payload(&st.snapshot().unwrap(), s, pin)));
                    setup.push(json!({"op": "damage_payload", "pin": pin}));
                }
                Op::UpgradeV2 => {
                    admin.as_mut().unwrap().session_mut().upgrade_to_v2().unwrap();
                    setup.push(json!({"op": "upgrade_to_v2"}));
                }
                Op::ChangePin { pin, new_pin } => {
                    admin = None;
                    v.unlock(pin.as_bytes()).unwrap().change_pin(new_pin.as_bytes()).unwrap();
                    setup.push(json!({"op": "change_pin", "pin": pin, "new_pin": new_pin}));
                }
                Op::AdminChangePin { step, new_pin } => {
                    let target = match ids[*step] {
                        None => PinTarget::Primary,
                        Some(id) => PinTarget::Profile(id),
                    };
                    admin.as_mut().unwrap().change_pin(target, new_pin.as_bytes()).unwrap();
                    setup.push(json!({"op": "admin_change_pin", "step": step, "new_pin": new_pin}));
                }
            }
        }
        drop(admin);
        let file = st.snapshot().unwrap();
        let mut counts = Vec::new();
        let unlocks: Vec<Value> = s
            .unlocks
            .iter()
            .map(|pin| {
                let result = unlock_json(&v, pin);
                if file[0] == 2 {
                    counts.push(session_rotations(&st.snapshot().unwrap(), s.device_secret));
                }
                result
            })
            .collect();
        let mut out = json!({
            "name": s.name,
            "description": s.description,
            "format_version": file[0],
            "rng_seed": hex::encode(s.seed),
            "device_secret": s.device_secret.map(hex::encode),
            "kdf": {"m_cost_kib": s.kdf.m_cost_kib, "t_cost": s.kdf.t_cost, "p_cost": s.kdf.p_cost},
            "max_attempts": s.max_attempts,
            "setup": setup,
            "file": hex::encode(&file),
            "unlocks": unlocks,
        });
        if file[0] == 2 {
            // The count stored in `file`, and the count stored after each entry of `unlocks`.
            out["session_rotations"] = json!(session_rotations(&file, s.device_secret));
            out["session_rotations_after_unlocks"] = json!(counts);
            // Known answer for the envelope-miss dummy payload key (SPEC, experimental v2): HKDF-SHA-256 from
            // the candidate slot key, no salt, fixed info, 32 bytes.
            let slot_key = [s.seed[0]; 32];
            let mut dummy = [0u8; 32];
            hkdf::Hkdf::<sha2::Sha256>::new(None, &slot_key).expand(b"duress/v2/missed-envelope", &mut dummy).unwrap();
            out["missed_envelope"] = json!({
                "info": "duress/v2/missed-envelope",
                "slot_key": hex::encode(slot_key),
                "dummy_key": hex::encode(dummy),
            });
        }
        out
    })
}

pub fn unlock_json(v: &Vault, pin: &str) -> Value {
    match v.unlock(pin.as_bytes()) {
        Ok(s) => {
            json!({"pin": pin, "result": "ok", "secret": hex::encode(s.secret()), "settings": hex::encode(s.settings())})
        }
        Err(Error::InvalidPin) => json!({"pin": pin, "result": "invalid_pin"}),
        Err(Error::Corrupt) => json!({"pin": pin, "result": "corrupt"}),
        Err(e) => panic!("unexpected error for {pin}: {e}"),
    }
}
