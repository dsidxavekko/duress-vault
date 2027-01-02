//! # duress-core
//!
//! Plausible-deniability vault for wallet secrets, independent of the blockchain:
//!
//! - **primary PIN** opens the real profile;
//! - **duress PIN** opens a decoy — a full profile of its own;
//! - **panic PIN** silently overwrites the real profile with random bytes and opens a decoy.
//!
//! The vault file has a fixed size and fixed number of equally sized slots; empty slots are random
//! bytes. Each attempt costs exactly one Argon2id followed by a check of every slot. Nothing outside
//! the encrypted slots says which profiles exist. See `docs/SPEC.md` for the format.
//!
//! ```
//! use duress_core::{check_pins, CreateOptions, FileStorage, Profile, Vault, VaultOptions};
//! # let dir = tempfile::tempdir().unwrap();
//! # let path = dir.path().join("c7"); // in an app: a neutral name in a directory excluded from backups
//! # fn secret_from_keystore() -> [u8; 32] { [7; 32] } // in an app: from the platform's hardware-backed key store
//!
//! // Decoys and panic PINs need the device secret: without it a copied file can be guessed offline.
//! let options = || VaultOptions { device_secret: Some(secret_from_keystore()), ..Default::default() };
//! let vault = Vault::new(FileStorage::new(&path), options());
//! // The vault itself refuses only equal PINs. In an app, show what is wrong and ask for another PIN.
//! assert!(!check_pins(&[b"482915", b"135791"], &[b"246802"]).iter().any(|p| p.rule.is_blocking()));
//! let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(b"real seed".to_vec(), b"{}".to_vec()))?;
//! let decoy = admin.add_decoy(b"135791", Profile::new(b"decoy seed".to_vec(), b"{}".to_vec()))?;
//! // Only after a warning and a check of some words of the recovery phrase: this PIN destroys the real profile.
//! admin.add_panic(b"246802", decoy, &[])?;
//!
//! // Later, possibly in another process: the same file and the same device secret.
//! let vault = Vault::new(FileStorage::new(&path), options());
//! let session = vault.unlock(b"135791")?; // decoy; the app cannot tell, and neither can the attacker
//! assert_eq!(session.secret(), b"decoy seed");
//! # Ok::<(), duress_core::Error>(())
//! ```

// The core is safe Rust only. Hand-written `unsafe` code is limited to duress-ffi: the zeroing allocator and the entry
// point of the Dart isolate router.
#![forbid(unsafe_code)]

#[cfg(feature = "bip85")]
pub mod bip85;
pub mod conformance;
mod crypto;
mod error;
mod format;
mod pin_policy;
mod storage;
mod vault;

/// Deterministic randomness for reproducible test vectors. Insecure by design.
#[cfg(feature = "insecure-test-rng")]
pub mod testing {
    use rand_core::SeedableRng;

    /// Runs `f` with every random byte on this thread drawn from ChaCha20 seeded with `seed`.
    pub fn with_seed<R>(seed: [u8; 32], f: impl FnOnce() -> R) -> R {
        crate::crypto::TEST_RNG.with(|r| *r.borrow_mut() = Some(rand_chacha::ChaCha20Rng::from_seed(seed)));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::crypto::TEST_RNG.with(|r| *r.borrow_mut() = None);
            }
        }
        let _reset = Reset;
        f()
    }

    /// Re-encrypts the slot that `pin` opens with `prefix` followed by zero padding as its plaintext, for test
    /// vectors of malformed slots (`docs/SPEC.md` §3.1, §5 step 6).
    pub fn tamper_slot(file: &[u8], device_secret: Option<[u8; 32]>, pin: &[u8], prefix: &[u8]) -> Vec<u8> {
        crate::vault::tamper_slot_for(file, device_secret, pin, prefix)
    }
}

/// Hooks for the fuzz targets in `fuzz/`: they reach the format below the outer seal, which random bytes never
/// get through. Not a public API; may change at any time.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use crate::format::{SlotContent, VaultFile};
    pub use crate::format::{INNER_LEN, SLOT_PLAINTEXT_LEN, V2_INNER_LEN};
    use crate::KdfParams;

    /// Parses an inner file (header + slots). A parsed file must serialise back to the same bytes.
    pub fn parse_inner(inner: &[u8]) {
        if let Ok(f) = VaultFile::parse(inner) {
            assert_eq!(f.to_bytes(), inner, "inner file does not round-trip");
        }
    }

    /// Decodes a slot plaintext. A decoded slot must re-encode, and decoding that must give the same encoding.
    pub fn decode_slot(pt: &[u8]) {
        if let Ok(c) = SlotContent::decode(pt) {
            assert_eq!(pt.len(), SLOT_PLAINTEXT_LEN, "a slot of a wrong length was decoded");
            let once = c.encode().expect("a decoded slot must re-encode");
            let again = SlotContent::decode(&once).expect("a re-encoded slot must decode").encode().unwrap();
            assert_eq!(*once, *again, "slot encoding is not stable");
        }
    }

    /// Slot key that `pin` derives for a vault with this salt, KDF and device secret (SPEC §4).
    pub fn slot_key(device_secret: Option<[u8; 32]>, kdf: KdfParams, salt: &[u8; 32], pin: &[u8]) -> [u8; 32] {
        crate::vault::slot_key_for(device_secret, kdf, salt, pin)
    }

    /// Builds a complete sealed vault file: each slot is either random bytes or `plaintext` (exactly
    /// `SLOT_PLAINTEXT_LEN` bytes) encrypted under `key`. With `v2` it is a v2 file, and the keys of the slots are data
    /// keys.
    pub fn seal_file(
        device_secret: Option<[u8; 32]>,
        kdf: KdfParams,
        max_attempts: u32,
        failed_attempts: u32,
        salt: [u8; 32],
        slots: &[Option<([u8; 32], Vec<u8>)>; crate::SLOT_COUNT],
        v2: Option<&V2Trailer>,
    ) -> Vec<u8> {
        crate::vault::seal_file_for(device_secret, kdf, max_attempts, failed_attempts, salt, slots, v2)
    }

    /// What a v2 file has besides its slots. An envelope is random bytes or `(PIN key, data key)`: nothing makes it match
    /// the slot next to it.
    pub struct V2Trailer {
        pub session_rotations: u32,
        pub envelopes: [Option<([u8; 32], [u8; 32])>; crate::SLOT_COUNT],
    }
}

pub use error::{Error, Result};
pub use format::{KdfParams, FILE_LEN, MAX_PROFILE_DATA_LEN, MAX_SESSION_ROTATIONS, SLOT_COUNT, V2_FILE_LEN};
pub use pin_policy::{check_pins, PinProblem, PinRule, MIN_PANIC_PIN_DISTANCE, MIN_PIN_LEN};
pub use storage::{FileStorage, InProcessLock, LockFile, MemoryStorage, Storage, StorageLock};
pub use vault::{
    Admin, CreateOptions, PinTarget, Profile, ProfileId, ProfileInfo, ProfileKind, Session, Vault, VaultOptions,
};
