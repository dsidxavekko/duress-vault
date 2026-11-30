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
//! ```no_run
//! use duress_core::{CreateOptions, FileStorage, Profile, Vault, VaultOptions};
//!
//! let vault = Vault::new(FileStorage::new("/data/app/files/c7"), VaultOptions::default());
//! let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(b"real seed".to_vec(), b"{}".to_vec()))?;
//! let decoy = admin.add_decoy(b"135791", Profile::new(b"decoy seed".to_vec(), b"{}".to_vec()))?;
//! admin.add_panic(b"246802", decoy, &[])?;
//!
//! let session = vault.unlock(b"135791")?; // decoy; the app cannot tell, and neither can the attacker
//! # Ok::<(), duress_core::Error>(())
//! ```

#[cfg(feature = "bip85")]
pub mod bip85;
mod crypto;
mod error;
mod format;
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
}

pub use error::{Error, Result};
pub use format::{KdfParams, FILE_LEN, MAX_PROFILE_DATA_LEN, SLOT_COUNT};
pub use storage::{FileStorage, MemoryStorage, Storage};
pub use vault::{
    Admin, CreateOptions, PinTarget, Profile, ProfileId, ProfileInfo, ProfileKind, Session, Vault, VaultOptions,
};
