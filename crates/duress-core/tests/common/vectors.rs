//! Test-vector scenarios, shared by `examples/gen_vectors.rs` (generation) and `tests/vectors.rs`
//! (byte-for-byte regeneration check). Requires the `insecure-test-rng` feature.

use std::sync::Arc;
use std::time::Duration;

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
            }
        }
        drop(admin);
        let file = st.snapshot().unwrap();
        let unlocks: Vec<Value> = s.unlocks.iter().map(|pin| unlock_json(&v, pin)).collect();
        json!({
            "name": s.name,
            "description": s.description,
            "format_version": 1,
            "rng_seed": hex::encode(s.seed),
            "device_secret": s.device_secret.map(hex::encode),
            "kdf": {"m_cost_kib": s.kdf.m_cost_kib, "t_cost": s.kdf.t_cost, "p_cost": s.kdf.p_cost},
            "max_attempts": s.max_attempts,
            "setup": setup,
            "file": hex::encode(file),
            "unlocks": unlocks,
        })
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
