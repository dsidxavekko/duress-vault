//! UniFFI bindings for `duress-core`.
//!
//! With the default `wipe-alloc` feature every heap block on the Rust side is zeroed before it is freed
//! ([`wipe_alloc`]), which covers the copies UniFFI
//! makes of PINs, `secret`, `settings` and keys. The byte arrays the foreign side receives are its own copies and
//! are **not** zeroed by the library: wipe them in the app when done (`docs/INTEGRATION.md`).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use duress_core as core;
use duress_core::{PinTarget, ProfileId};

uniffi::setup_scaffolding!();

pub mod wipe_alloc;

// Behind the default `wipe-alloc` feature: a binary can have only one global allocator (see Cargo.toml).
#[cfg(feature = "wipe-alloc")]
#[global_allocator]
static ALLOC: wipe_alloc::WipeOnFree<std::alloc::System> = wipe_alloc::WipeOnFree(std::alloc::System);

// ---------------------------------------------------------------- errors

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DuressError {
    #[error("invalid PIN")]
    InvalidPin,
    #[error("vault is not initialized")]
    NotInitialized,
    #[error("vault already exists")]
    AlreadyInitialized,
    #[error("vault data is corrupt or was sealed with another device secret")]
    Corrupt,
    #[error("profile data exceeds {max} bytes")]
    ProfileTooLarge { max: u64 },
    #[error("PIN is already used by another profile")]
    PinInUse,
    #[error("no free slot left in the vault")]
    NoFreeSlot,
    #[error("unknown profile")]
    UnknownProfile,
    #[error("profile is opened by a panic PIN")]
    InUse,
    #[error("invalid argument: {msg}")]
    InvalidArgument { msg: String },
    #[error("key derivation failed")]
    Kdf,
    #[error("storage error: {msg}")]
    Io { msg: String },
}

impl From<core::Error> for DuressError {
    fn from(e: core::Error) -> Self {
        use core::Error as E;
        match e {
            E::InvalidPin => Self::InvalidPin,
            E::NotInitialized => Self::NotInitialized,
            E::AlreadyInitialized => Self::AlreadyInitialized,
            E::Corrupt => Self::Corrupt,
            E::ProfileTooLarge { max } => Self::ProfileTooLarge { max: max as u64 },
            E::PinInUse => Self::PinInUse,
            E::NoFreeSlot => Self::NoFreeSlot,
            E::UnknownProfile => Self::UnknownProfile,
            E::InUse => Self::InUse,
            E::InvalidArgument(m) => Self::InvalidArgument { msg: m.to_string() },
            E::Kdf => Self::Kdf,
            E::Io(e) => Self::Io { msg: e.to_string() },
        }
    }
}

type Result<T> = std::result::Result<T, DuressError>;

// ---------------------------------------------------------------- storage provided by the app

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum StorageError {
    #[error("{msg}")]
    Failed { msg: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for StorageError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { msg: e.reason }
    }
}

/// Storage implemented on the platform side (e.g. Android file API, iOS file protection classes).
/// `store` must replace the bytes atomically. Within this process the library serialises every vault on such
/// storage (all `Vault.withStorage` vaults share one lock, so several `Vault` objects, threads or isolates on the
/// same storage cannot lose an update). It takes no cross-process lock: if more than one process can open the vault,
/// serialise writers yourself, or use `Vault.withFile(path, config)`, which does. `load` and `store` must not call
/// back into a vault.
#[uniffi::export(with_foreign)]
pub trait VaultStorage: Send + Sync {
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, StorageError>;
    fn store(&self, bytes: Vec<u8>) -> std::result::Result<(), StorageError>;
}

struct ForeignStorage(Arc<dyn VaultStorage>);

/// One lock for every foreign storage in the process: two `withStorage` vaults on the same foreign object cannot be
/// recognised as such, so all of them are serialised together. Apps rarely have more than one vault.
static FOREIGN_LOCK: std::sync::LazyLock<core::InProcessLock> = std::sync::LazyLock::new(core::InProcessLock::new);

impl core::Storage for ForeignStorage {
    fn lock(&self) -> std::io::Result<core::StorageLock> {
        Ok(FOREIGN_LOCK.acquire())
    }

    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.0.load().map_err(std::io::Error::other)
    }

    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.store(bytes.to_vec()).map_err(std::io::Error::other)
    }
}

// ---------------------------------------------------------------- records

#[derive(uniffi::Record)]
pub struct Profile {
    pub secret: Vec<u8>,
    pub settings: Vec<u8>,
}

impl From<Profile> for core::Profile {
    fn from(p: Profile) -> Self {
        core::Profile::new(p.secret, p.settings)
    }
}

impl From<core::Profile> for Profile {
    fn from(p: core::Profile) -> Self {
        Self { secret: p.secret.to_vec(), settings: p.settings.to_vec() }
    }
}

#[derive(uniffi::Record)]
pub struct VaultConfig {
    /// 32 bytes from hardware-backed storage; `None` allows offline brute force of a copied file.
    #[uniffi(default = None)]
    pub device_secret: Option<Vec<u8>>,
    #[uniffi(default = 750)]
    pub min_unlock_ms: u64,
    /// Lets `addDecoy`/`addPanic` work without a device secret. Off by default: without one a decoy and a panic PIN
    /// are not deniable (a copied file can be guessed offline and compared). For tests, demos and platforms with no
    /// hardware-backed storage only.
    #[uniffi(default = false)]
    pub allow_without_device_secret: bool,
}

#[derive(uniffi::Record)]
pub struct KdfConfig {
    #[uniffi(default = 65536)]
    pub m_cost_kib: u32,
    #[uniffi(default = 3)]
    pub t_cost: u32,
    #[uniffi(default = 1)]
    pub p_cost: u32,
}

#[derive(uniffi::Record)]
pub struct CreateConfig {
    pub kdf: KdfConfig,
    /// `0` disables auto-wipe.
    #[uniffi(default = 0)]
    pub max_attempts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProfileKind {
    Decoy,
    Panic,
}

#[derive(uniffi::Record)]
pub struct ProfileInfo {
    pub id: u32,
    pub kind: ProfileKind,
    pub opens: Option<u32>,
}

fn options(config: VaultConfig) -> Result<core::VaultOptions> {
    let device_secret = match config.device_secret {
        None => None,
        Some(v) => Some(
            <[u8; 32]>::try_from(v.as_slice())
                .map_err(|_| DuressError::InvalidArgument { msg: "device_secret must be 32 bytes".into() })?,
        ),
    };
    Ok(core::VaultOptions {
        device_secret,
        min_unlock_duration: Duration::from_millis(config.min_unlock_ms),
        allow_without_device_secret: config.allow_without_device_secret,
    })
}

fn id(raw: u32) -> Result<ProfileId> {
    u8::try_from(raw).map(ProfileId::from_raw).map_err(|_| DuressError::UnknownProfile)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- vault

#[derive(uniffi::Object)]
pub struct Vault {
    inner: core::Vault,
}

#[uniffi::export]
impl Vault {
    /// Vault stored in a single file. Choose a neutral file name.
    #[uniffi::constructor]
    pub fn with_file(path: String, config: VaultConfig) -> Result<Arc<Self>> {
        Ok(Arc::new(Self { inner: core::Vault::new(core::FileStorage::new(path), options(config)?) }))
    }

    /// Vault stored by the app's own storage implementation.
    #[uniffi::constructor]
    pub fn with_storage(storage: Arc<dyn VaultStorage>, config: VaultConfig) -> Result<Arc<Self>> {
        Ok(Arc::new(Self { inner: core::Vault::new(ForeignStorage(storage), options(config)?) }))
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.inner.is_initialized()?)
    }

    pub fn create(&self, config: CreateConfig, primary_pin: Vec<u8>, profile: Profile) -> Result<Arc<Admin>> {
        let opts = core::CreateOptions {
            kdf: core::KdfParams {
                m_cost_kib: config.kdf.m_cost_kib,
                t_cost: config.kdf.t_cost,
                p_cost: config.kdf.p_cost,
            },
            max_attempts: config.max_attempts,
        };
        let admin = self.inner.create(opts, &primary_pin, profile.into())?;
        Ok(Arc::new(Admin { inner: Mutex::new(admin) }))
    }

    /// Opens whichever profile the PIN belongs to; the session does not reveal which kind.
    pub fn unlock(&self, pin: Vec<u8>) -> Result<Arc<Session>> {
        Ok(Arc::new(Session { inner: Mutex::new(self.inner.unlock(&pin)?) }))
    }

    /// Profile management; only the primary PIN succeeds.
    pub fn open_admin(&self, pin: Vec<u8>) -> Result<Arc<Admin>> {
        Ok(Arc::new(Admin { inner: Mutex::new(self.inner.open_admin(&pin)?) }))
    }
}

// ---------------------------------------------------------------- session

#[derive(uniffi::Object)]
pub struct Session {
    inner: Mutex<core::Session>,
}

#[uniffi::export]
impl Session {
    pub fn profile(&self) -> Profile {
        lock(&self.inner).profile().into()
    }

    pub fn storage_key(&self) -> Vec<u8> {
        lock(&self.inner).storage_key().to_vec()
    }

    pub fn blob_key(&self) -> Vec<u8> {
        lock(&self.inner).blob_key().to_vec()
    }

    pub fn blob_name(&self, logical: String) -> String {
        lock(&self.inner).blob_name(&logical)
    }

    pub fn save(&self, profile: Profile) -> Result<()> {
        Ok(lock(&self.inner).save(profile.into())?)
    }

    pub fn set_settings(&self, settings: Vec<u8>) -> Result<()> {
        Ok(lock(&self.inner).set_settings(settings)?)
    }
}

// ---------------------------------------------------------------- admin

#[derive(uniffi::Object)]
pub struct Admin {
    inner: Mutex<core::Admin>,
}

#[uniffi::export]
impl Admin {
    /// The primary profile.
    pub fn profile(&self) -> Profile {
        lock(&self.inner).session().profile().into()
    }

    pub fn save(&self, profile: Profile) -> Result<()> {
        Ok(lock(&self.inner).session_mut().save(profile.into())?)
    }

    pub fn blob_key(&self) -> Vec<u8> {
        lock(&self.inner).session().blob_key().to_vec()
    }

    pub fn blob_name(&self, logical: String) -> String {
        lock(&self.inner).session().blob_name(&logical)
    }

    pub fn profiles(&self) -> Result<Vec<ProfileInfo>> {
        Ok(lock(&self.inner)
            .profiles()?
            .into_iter()
            .map(|i| ProfileInfo {
                id: i.id.to_raw().into(),
                kind: match i.kind {
                    core::ProfileKind::Decoy => ProfileKind::Decoy,
                    core::ProfileKind::Panic => ProfileKind::Panic,
                },
                opens: i.opens.map(|o| o.to_raw().into()),
            })
            .collect())
    }

    pub fn add_decoy(&self, pin: Vec<u8>, profile: Profile) -> Result<u32> {
        Ok(lock(&self.inner).add_decoy(&pin, profile.into())?.to_raw().into())
    }

    pub fn add_panic(&self, pin: Vec<u8>, opens: u32, also_wipe: Vec<u32>) -> Result<u32> {
        let wipe = also_wipe.into_iter().map(id).collect::<Result<Vec<_>>>()?;
        Ok(lock(&self.inner).add_panic(&pin, id(opens)?, &wipe)?.to_raw().into())
    }

    pub fn read_decoy(&self, profile_id: u32) -> Result<Profile> {
        Ok(lock(&self.inner).read_decoy(id(profile_id)?)?.into())
    }

    pub fn update_decoy(&self, profile_id: u32, profile: Profile) -> Result<()> {
        Ok(lock(&self.inner).update_decoy(id(profile_id)?, profile.into())?)
    }

    pub fn remove(&self, profile_id: u32) -> Result<()> {
        Ok(lock(&self.inner).remove(id(profile_id)?)?)
    }

    pub fn change_primary_pin(&self, new_pin: Vec<u8>) -> Result<()> {
        Ok(lock(&self.inner).change_pin(PinTarget::Primary, &new_pin)?)
    }

    pub fn change_profile_pin(&self, profile_id: u32, new_pin: Vec<u8>) -> Result<()> {
        Ok(lock(&self.inner).change_pin(PinTarget::Profile(id(profile_id)?), &new_pin)?)
    }

    pub fn set_max_attempts(&self, max_attempts: u32) -> Result<()> {
        Ok(lock(&self.inner).set_max_attempts(max_attempts)?)
    }
}

// ---------------------------------------------------------------- BIP-85

/// BIP-85 BIP-39 mnemonic (12/18/24 words) derived from a BIP-39 seed (64 bytes).
#[uniffi::export]
pub fn bip85_mnemonic_from_seed(seed: Vec<u8>, words: u32, index: u32) -> Result<String> {
    Ok(core::bip85::derive_bip39_from_seed(&seed, words, index)?.to_string())
}

/// Coldcard-compatible decoy index (`n` = 1..=3).
#[uniffi::export]
pub fn coldcard_decoy_index(words: u32, n: u32) -> Result<u32> {
    Ok(core::bip85::coldcard_decoy_index(words, n)?)
}

/// Total vault file size in bytes (identical for every vault of this format version).
#[uniffi::export]
pub fn vault_file_len() -> u64 {
    core::FILE_LEN as u64
}

/// Maximum `secret` + `settings` length of one profile.
#[uniffi::export]
pub fn max_profile_data_len() -> u64 {
    core::MAX_PROFILE_DATA_LEN as u64
}
