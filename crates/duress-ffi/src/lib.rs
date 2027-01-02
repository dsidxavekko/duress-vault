//! UniFFI bindings for `duress-core`.
//!
//! With the default `wipe-alloc` feature every heap block on the Rust side is zeroed before it is freed
//! ([`wipe_alloc`]), which covers the copies UniFFI
//! makes of PINs, `secret`, `settings` and keys. The byte arrays the foreign side receives are its own copies and
//! are **not** zeroed by the library: wipe them in the app when done (`docs/INTEGRATION.md`).
//!
//! `Session.wipe()` and `Admin.wipe()` wipe the Rust side of an open profile at once, instead of whenever the
//! foreign runtime finalises the object. `Vault.wipe()` does the same for the keys derived from the device secret.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use duress_core as core;
use duress_core::{PinTarget, ProfileId};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

mod dart_isolates;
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
    #[error("PIN is already in use")]
    PinInUse,
    #[error("too many PIN changes")]
    PinChangeLimit,
    #[error("no free slot left in the vault")]
    NoFreeSlot,
    #[error("unknown profile")]
    UnknownProfile,
    #[error("profile is opened by a panic PIN")]
    InUse,
    /// A newer version of the app wrote the vault. Nothing is damaged: ask the user to update, never offer a reset.
    #[error("vault was written by a newer version; update the app")]
    UnsupportedVersion,
    #[error("invalid argument: {msg}")]
    InvalidArgument { msg: String },
    #[error("key derivation failed")]
    Kdf,
    #[error("storage error: {msg}")]
    Io { msg: String },
    #[error("the handle was wiped")]
    Wiped,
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
            E::PinChangeLimit => Self::PinChangeLimit,
            E::NoFreeSlot => Self::NoFreeSlot,
            E::UnknownProfile => Self::UnknownProfile,
            E::InUse => Self::InUse,
            E::UnsupportedVersion => Self::UnsupportedVersion,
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
/// `store` must replace the bytes atomically, and `load` must return them as soon as `store` has returned: the
/// library reads every write back and fails with `Io` if the storage did not keep it. Within this process the
/// library serialises every vault on such storage (all `Vault.withStorage` vaults share one lock, so several `Vault`
/// objects or threads on the same storage cannot lose an update). It takes no cross-process lock: if more than one
/// process can open the vault, use `Vault.withStorageAndLockFile` in all of them. `load`, `store` and `delete` must not
/// call back into a vault.
///
/// `delete` removes the bytes, so that `load` returns nothing; storage that holds nothing is not an error. The library
/// calls it from `Vault.delete` only, under the same lock as every other operation, and then checks with `load`. Never
/// remove the bytes any other way: an unlock that is still running would write the erased vault back.
///
/// Dart: such a vault, its sessions and its admin handles belong to the isolate that created them and cannot be sent
/// to another one. An isolate that needs the vault builds its own `Vault.withStorage` on the same location; several
/// isolates may do so at the same time.
#[uniffi::export(with_foreign)]
pub trait VaultStorage: Send + Sync {
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, StorageError>;
    fn store(&self, bytes: Vec<u8>) -> std::result::Result<(), StorageError>;
    fn delete(&self) -> std::result::Result<(), StorageError>;
}

/// The app's storage.
struct ForeignStorage {
    app: Arc<dyn VaultStorage>,
    /// The lock file shared with other processes, if the app named one.
    lock_file: Option<core::LockFile>,
    /// Read every write back. Off only for [`check_storage`], which compares the bytes itself and says what differs.
    read_back: bool,
}

impl ForeignStorage {
    fn new(app: Arc<dyn VaultStorage>, lock_file: Option<core::LockFile>) -> Self {
        Self { app, lock_file, read_back: true }
    }
}

/// One lock for every foreign storage in the process: two `withStorage` vaults on the same foreign object cannot be
/// recognised as such, so all of them are serialised together. Apps rarely have more than one vault.
static FOREIGN_LOCK: std::sync::LazyLock<core::InProcessLock> = std::sync::LazyLock::new(core::InProcessLock::new);

impl core::Storage for ForeignStorage {
    /// The lock of this process first, then the file lock: a vault named with a lock file and one named without it can
    /// share a storage, and only the first lock keeps those two apart.
    fn lock(&self) -> std::io::Result<core::StorageLock> {
        let here = FOREIGN_LOCK.acquire();
        match &self.lock_file {
            Some(file) => Ok(here.and(file.acquire()?)),
            None => Ok(here),
        }
    }

    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.app.load().map_err(std::io::Error::other)
    }

    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.app.store(bytes.to_vec()).map_err(std::io::Error::other)?;
        // A callback that ends in something the generated code does not catch (a Java `Error`, a Python
        // `BaseException`) reports nothing, and nothing reported looks like success. The read comes after every
        // write, whatever the PIN was, so the number of storage calls still says nothing about the outcome.
        if self.read_back && self.load()?.as_deref() != Some(bytes) {
            return Err(std::io::Error::other("the storage did not keep what was stored"));
        }
        Ok(())
    }

    /// Read back for the same reason as in `store`: an erased wallet must not be reported while it is still there.
    fn delete(&self) -> std::io::Result<()> {
        self.app.delete().map_err(std::io::Error::other)?;
        if self.read_back && self.load()?.is_some() {
            return Err(std::io::Error::other("the storage did not delete the vault"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- records

/// Its text form (`toString()`, `print`, `str()`) shows sizes only, never the contents.
#[derive(uniffi::Record)]
#[uniffi::export(Display)]
pub struct Profile {
    pub secret: Vec<u8>,
    pub settings: Vec<u8>,
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Profile(secret: {} bytes, settings: {} bytes)", self.secret.len(), self.settings.len())
    }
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

/// Its text form (`toString()`, `print`, `str()`) never shows the device secret.
#[derive(uniffi::Record)]
#[uniffi::export(Display)]
pub struct VaultConfig {
    /// 32 bytes from hardware-backed storage; `None` allows offline brute force of a copied file. With 32 zero
    /// bytes, which usually mean that fetching the secret failed, `create` is refused, and so are
    /// `addDecoy` and `addPanic` unless `allow_without_device_secret` is set.
    #[uniffi(default = None)]
    pub device_secret: Option<Vec<u8>>,
    /// Every `unlock` and `openAdmin` takes at least this long, at most 30,000 (higher values are cut). Keep it above
    /// the slowest unlock on your users' devices: `0` turns the padding off and lets timing tell the PINs apart.
    #[uniffi(default = 750)]
    pub min_unlock_ms: u64,
    /// Lets `addDecoy`/`addPanic` work without a device secret. Off by default: without one a decoy and a panic PIN
    /// are not deniable (a copied file can be guessed offline and compared). For tests, demos and platforms with no
    /// hardware-backed storage only.
    #[uniffi(default = false)]
    pub allow_without_device_secret: bool,
}

impl fmt::Display for VaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultConfig(device_secret: ")?;
        match &self.device_secret {
            Some(d) => write!(f, "{} bytes", d.len())?,
            None => f.write_str("none")?,
        }
        write!(
            f,
            ", min_unlock_ms: {}, allow_without_device_secret: {})",
            self.min_unlock_ms, self.allow_without_device_secret
        )
    }
}

/// Argon2id cost, stored in the vault and fixed at `create`. Weak values inside the bounds are accepted: keep the
/// defaults unless you measured the slowest phone you support.
#[derive(uniffi::Record)]
pub struct KdfConfig {
    /// Memory in KiB, from 8 times `p_cost` to 262,144.
    #[uniffi(default = 65536)]
    pub m_cost_kib: u32,
    /// Passes, 1 to 8.
    #[uniffi(default = 3)]
    pub t_cost: u32,
    /// Lanes, 1 to 4.
    #[uniffi(default = 1)]
    pub p_cost: u32,
}

#[derive(uniffi::Record)]
pub struct CreateConfig {
    pub kdf: KdfConfig,
    /// Wipes every slot after this many wrong PINs since the last unlock with the real PIN; `0` disables auto-wipe,
    /// `1` wipes on the first. Set it only after a confirmed backup, and read `Admin.setMaxAttempts` before offering it
    /// with decoys.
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
    // Wipes the incoming copy on every path, the length error included.
    let device_secret = match config.device_secret.map(Zeroizing::new) {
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
    /// `None` after `wipe()`. A call takes its own reference and does not hold the lock while it runs.
    inner: RwLock<Option<Arc<core::Vault>>>,
}

impl Vault {
    fn build(storage: impl core::Storage + 'static, config: VaultConfig) -> Result<Arc<Self>> {
        let options = options(config)?;
        let inner = RwLock::new(Some(Arc::new(core::Vault::new(storage, options))));
        Ok(Arc::new(Self { inner }))
    }

    fn open(&self) -> Result<Arc<core::Vault>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone().ok_or(DuressError::Wiped)
    }

    fn admin(&self, admin: core::Admin) -> Arc<Admin> {
        Arc::new(Admin { inner: Mutex::new(Some(admin)) })
    }
}

#[uniffi::export]
impl Vault {
    /// Vault stored in a single file. Choose a neutral file name.
    #[uniffi::constructor]
    pub fn with_file(path: String, config: VaultConfig) -> Result<Arc<Self>> {
        Self::build(core::FileStorage::new(path), config)
    }

    /// Vault stored by the app's own storage implementation.
    #[uniffi::constructor]
    pub fn with_storage(storage: Arc<dyn VaultStorage>, config: VaultConfig) -> Result<Arc<Self>> {
        Self::build(ForeignStorage::new(storage, None), config)
    }

    /// Vault stored by the app's own storage, which more than one process can reach (an app and its extension, a
    /// widget or a second process). Every read–change–write holds a lock on `lock_path`, a file every process
    /// must name the same way; it holds no data. Pick a neutral name next to the app's other files.
    #[uniffi::constructor]
    pub fn with_storage_and_lock_file(
        storage: Arc<dyn VaultStorage>,
        lock_path: String,
        config: VaultConfig,
    ) -> Result<Arc<Self>> {
        Self::build(ForeignStorage::new(storage, Some(core::LockFile::new(lock_path))), config)
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.open()?.is_initialized()?)
    }

    pub fn create(&self, config: CreateConfig, primary_pin: Vec<u8>, profile: Profile) -> Result<Arc<Admin>> {
        // Take over the secrets first, here and in every method below, so that they are wiped on every path.
        let primary_pin = Zeroizing::new(primary_pin);
        let profile = core::Profile::from(profile);
        let opts = core::CreateOptions {
            kdf: core::KdfParams {
                m_cost_kib: config.kdf.m_cost_kib,
                t_cost: config.kdf.t_cost,
                p_cost: config.kdf.p_cost,
            },
            max_attempts: config.max_attempts,
        };
        let admin = self.open()?.create(opts, &primary_pin, profile)?;
        Ok(self.admin(admin))
    }

    /// Opens whichever profile the PIN belongs to; the session does not reveal which kind.
    /// A panic PIN wipes the real profile (and any others it lists) here and opens its decoy. Takes at least
    /// `min_unlock_ms`.
    pub fn unlock(&self, pin: Vec<u8>) -> Result<Arc<Session>> {
        let pin = Zeroizing::new(pin);
        Ok(Arc::new(Session { inner: Mutex::new(Some(self.open()?.unlock(&pin)?)) }))
    }

    /// Profile management; only the primary PIN succeeds.
    /// Any other PIN behaves as in `unlock`: a panic PIN wipes here too, and the call then fails with `InvalidPin`.
    /// Takes at least `min_unlock_ms`.
    pub fn open_admin(&self, pin: Vec<u8>) -> Result<Arc<Admin>> {
        let pin = Zeroizing::new(pin);
        let admin = self.open()?.open_admin(&pin)?;
        Ok(self.admin(admin))
    }

    /// Deletes the vault, whatever state it is in, and keeps the lock file; `create` then works again. Needs no
    /// PIN: ask for one, and for a confirmed backup, in the app. A vault that does not exist is not an error. It waits
    /// for a running operation, which would otherwise write the vault back, so do not remove the file yourself. With
    /// the app's own storage it calls `VaultStorage.delete`, and fails with `Io` if the bytes are still there afterwards.
    pub fn delete(&self) -> Result<()> {
        Ok(self.open()?.delete()?)
    }

    /// Drops this vault's hold on the keys derived from the device secret; every later call fails with `Wiped`.
    /// Wiping twice is harmless and the stored vault is not touched. Sessions and admin handles opened from this
    /// vault need the same keys and keep working: the keys leave memory when those are wiped too. Call it when the
    /// app locks, and build a new `Vault` for the next unlock. It does not wait: a call that is still running on
    /// another thread finishes first and then lets go of the keys.
    pub fn wipe(&self) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

// ---------------------------------------------------------------- session

/// `Some` until [`wipe`]; dropping the core value wipes its key and profile.
type Handle<T> = Mutex<Option<T>>;

/// Drops the value where it lies. `take()` would move it out first and wipe only the moved copy: an optimised build
/// then leaves the keys readable in the handle until the foreign side frees it.
fn wipe<T>(h: &Handle<T>) {
    *lock(h) = None;
}

fn open<T, R>(h: &Handle<T>, f: impl FnOnce(&mut T) -> Result<R>) -> Result<R> {
    match lock(h).as_mut() {
        Some(inner) => f(inner),
        None => Err(DuressError::Wiped),
    }
}

#[derive(uniffi::Object)]
pub struct Session {
    inner: Handle<core::Session>,
}

#[uniffi::export]
impl Session {
    /// Experimental. Migrates the whole vault to format v2 in one atomic write; there is no way back to v1. Only a primary
    /// session can do it: a v1 decoy gets `InvalidPin`. A vault that is v2 already is left as it is. Do not offer an upgrade of
    /// an existing vault in an app: it would work only in a wallet without decoys (docs/API.md, "Experimental v2").
    pub fn upgrade_to_v2(&self) -> Result<()> {
        open(&self.inner, |s| Ok(s.upgrade_to_v2()?))
    }

    /// Changes the PIN that opens this session's profile (v2 only). At most `max_session_rotations()` calls are accepted;
    /// later ones fail with `PinChangeLimit`. Decoy and panic sessions share one stored count, which only a primary
    /// unlock resets; a primary session has a count of its own, so that its changes do not show in a decoy. A PIN already in use, this session's own included, fails with `PinInUse` and still counts.
    /// The call never counts toward auto-wipe.
    pub fn change_pin(&self, new_pin: Vec<u8>) -> Result<()> {
        let new_pin = Zeroizing::new(new_pin);
        open(&self.inner, |s| Ok(s.change_pin(&new_pin)?))
    }

    /// A copy that the app owns: wipe it when done.
    pub fn profile(&self) -> Result<Profile> {
        open(&self.inner, |s| Ok(s.profile().into()))
    }

    /// The random key that `blobName` and `blobKey` are derived from: prefer those two. Wipe the returned copy.
    pub fn storage_key(&self) -> Result<Vec<u8>> {
        open(&self.inner, |s| Ok(s.storage_key().to_vec()))
    }

    pub fn blob_key(&self) -> Result<Vec<u8>> {
        open(&self.inner, |s| Ok(s.blob_key().to_vec()))
    }

    pub fn blob_name(&self, logical: String) -> Result<String> {
        open(&self.inner, |s| Ok(s.blob_name(&logical)))
    }

    pub fn save(&self, profile: Profile) -> Result<()> {
        let profile = core::Profile::from(profile);
        open(&self.inner, |s| Ok(s.save(profile)?))
    }

    /// Saves only if no other session or handle has saved this profile since this session last read or wrote it.
    /// `false`: nothing was written and `profile()` now returns the stored profile; merge and call again.
    pub fn save_if_unchanged(&self, profile: Profile) -> Result<bool> {
        let profile = core::Profile::from(profile);
        open(&self.inner, |s| Ok(s.save_if_unchanged(profile)?))
    }

    pub fn set_settings(&self, settings: Vec<u8>) -> Result<()> {
        let mut settings = Zeroizing::new(settings);
        open(&self.inner, |s| Ok(s.set_settings(std::mem::take(&mut *settings))?))
    }

    /// Wipes this session's key and profile on the Rust side now; every later call fails with `Wiped`. Wiping
    /// twice is harmless. Copies the app already received (`profile()`, keys) are the app's to wipe.
    ///
    /// If another thread is inside a call on this handle, `wipe()` waits for it: up to about `min_unlock_ms` (750 ms
    /// by default) or one key derivation, whichever is longer. Do not call it on the UI thread while such a call runs.
    pub fn wipe(&self) {
        wipe(&self.inner);
    }
}

// ---------------------------------------------------------------- admin

#[derive(uniffi::Object)]
pub struct Admin {
    inner: Handle<core::Admin>,
}

#[uniffi::export]
impl Admin {
    /// Experimental. Migrates the whole vault to format v2 in one atomic write; there is no way back to v1. In an app, call it
    /// only on the handle that `create` returned, before anything else is offered (docs/API.md, "Experimental v2").
    pub fn upgrade_to_v2(&self) -> Result<()> {
        open(&self.inner, |a| Ok(a.session_mut().upgrade_to_v2()?))
    }

    /// The primary profile: a copy that the app owns, so wipe it when done.
    pub fn profile(&self) -> Result<Profile> {
        open(&self.inner, |a| Ok(a.session().profile().into()))
    }

    pub fn save(&self, profile: Profile) -> Result<()> {
        let profile = core::Profile::from(profile);
        open(&self.inner, |a| Ok(a.session_mut().save(profile)?))
    }

    /// As `Session.save_if_unchanged`, for the primary profile.
    pub fn save_if_unchanged(&self, profile: Profile) -> Result<bool> {
        let profile = core::Profile::from(profile);
        open(&self.inner, |a| Ok(a.session_mut().save_if_unchanged(profile)?))
    }

    pub fn blob_key(&self) -> Result<Vec<u8>> {
        open(&self.inner, |a| Ok(a.session().blob_key().to_vec()))
    }

    pub fn blob_name(&self, logical: String) -> Result<String> {
        open(&self.inner, |a| Ok(a.session().blob_name(&logical)))
    }

    pub fn profiles(&self) -> Result<Vec<ProfileInfo>> {
        open(&self.inner, |a| {
            Ok(a.profiles()?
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
        })
    }

    /// Similar PINs are not refused: keep it well away from any panic PIN, or a typing error wipes the real profile.
    pub fn add_decoy(&self, pin: Vec<u8>, profile: Profile) -> Result<u32> {
        let pin = Zeroizing::new(pin);
        let profile = core::Profile::from(profile);
        open(&self.inner, |a| Ok(a.add_decoy(&pin, profile)?.to_raw().into()))
    }

    /// A panic PIN destroys the real profile (and `also_wipe`) and opens the decoy `opens`. The library does not know
    /// whether a backup exists: check some words of the recovery phrase first. Similar PINs are not refused: refuse one
    /// that is a typing error away from the real or a decoy PIN.
    pub fn add_panic(&self, pin: Vec<u8>, opens: u32, also_wipe: Vec<u32>) -> Result<u32> {
        let pin = Zeroizing::new(pin);
        let wipe = also_wipe.into_iter().map(id).collect::<Result<Vec<_>>>()?;
        let opens = id(opens)?;
        open(&self.inner, |a| Ok(a.add_panic(&pin, opens, &wipe)?.to_raw().into()))
    }

    pub fn read_decoy(&self, profile_id: u32) -> Result<Profile> {
        let pid = id(profile_id)?;
        open(&self.inner, |a| Ok(a.read_decoy(pid)?.into()))
    }

    pub fn update_decoy(&self, profile_id: u32, profile: Profile) -> Result<()> {
        let profile = core::Profile::from(profile);
        let pid = id(profile_id)?;
        open(&self.inner, |a| Ok(a.update_decoy(pid, profile)?))
    }

    /// `Session.blob_name` of a decoy, without its PIN: compute the names of its files before `remove`.
    pub fn blob_name_of(&self, profile_id: u32, logical: String) -> Result<String> {
        let pid = id(profile_id)?;
        open(&self.inner, |a| Ok(a.blob_name(pid, &logical)?))
    }

    /// Wipes the slot of a decoy or panic PIN; `InUse` while a panic PIN still opens that decoy. The files of a removed
    /// decoy stay: compute their names with `blobNameOf` first, and delete only those.
    pub fn remove(&self, profile_id: u32) -> Result<()> {
        let pid = id(profile_id)?;
        open(&self.inner, |a| Ok(a.remove(pid)?))
    }

    /// `PinInUse` if the PIN already opens a profile. Similar PINs are not refused, and the app cannot compare the new
    /// one with a panic PIN: show the rule again that the two must not be a typing error apart.
    pub fn change_primary_pin(&self, new_pin: Vec<u8>) -> Result<()> {
        let new_pin = Zeroizing::new(new_pin);
        open(&self.inner, |a| Ok(a.change_pin(PinTarget::Primary, &new_pin)?))
    }

    pub fn change_profile_pin(&self, profile_id: u32, new_pin: Vec<u8>) -> Result<()> {
        let new_pin = Zeroizing::new(new_pin);
        let pid = id(profile_id)?;
        open(&self.inner, |a| Ok(a.change_pin(PinTarget::Profile(pid), &new_pin)?))
    }

    /// Starts a new count. `0` disables auto-wipe; `1` wipes the vault on the first wrong PIN, so offer at least 3, and
    /// only after a confirmed backup. It does not go well with decoys: only the real PIN resets the count, so typing
    /// errors add up while a decoy is in use, and alternating wrong PINs with a decoy PIN shows that it is one.
    pub fn set_max_attempts(&self, max_attempts: u32) -> Result<()> {
        open(&self.inner, |a| Ok(a.set_max_attempts(max_attempts)?))
    }

    /// Wipes the primary profile, its key and the vault directory on the Rust side now; every later call fails with
    /// `Wiped`. Wiping twice is harmless. Waits for a call that another thread is running on this handle, as
    /// `Session.wipe()` does.
    pub fn wipe(&self) {
        wipe(&self.inner);
    }
}

// ---------------------------------------------------------------- BIP-85

/// BIP-85 BIP-39 mnemonic (12/18/24 words) derived from a BIP-39 seed (64 bytes), as a `String`. Strings cannot be
/// wiped in any of the bound languages: prefer [`bip85_mnemonic_bytes_from_seed`] and wipe its result.
#[uniffi::export]
pub fn bip85_mnemonic_from_seed(seed: Vec<u8>, words: u32, index: u32) -> Result<String> {
    let seed = Zeroizing::new(seed);
    Ok(core::bip85::derive_bip39_from_seed(&seed, words, index)?.to_string())
}

/// The same mnemonic as [`bip85_mnemonic_from_seed`], as UTF-8 bytes (words separated by single spaces) the app can
/// wipe when done.
#[uniffi::export]
pub fn bip85_mnemonic_bytes_from_seed(seed: Vec<u8>, words: u32, index: u32) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    let phrase = core::bip85::derive_bip39_from_seed(&seed, words, index)?;
    Ok(phrase.as_bytes().to_vec())
}

/// Coldcard-compatible decoy index (`n` = 1..=3).
#[uniffi::export]
pub fn coldcard_decoy_index(words: u32, n: u32) -> Result<u32> {
    Ok(core::bip85::coldcard_decoy_index(words, n)?)
}

/// Whether this build zeroes Rust heap blocks before freeing them (the default `wipe-alloc` feature). An iOS app that
/// links another Rust static library builds without it (`docs/INTEGRATION.md` §2); check this in a debug build to see
/// which build you shipped.
#[uniffi::export]
pub fn heap_wiping_enabled() -> bool {
    cfg!(feature = "wipe-alloc")
}

/// Size after explicit upgrade.
#[uniffi::export]
pub fn vault_v2_file_len() -> u64 {
    core::V2_FILE_LEN as u64
}

/// How many `Session.change_pin` calls a v2 vault accepts: from all decoy and panic sessions together between two primary
/// unlocks, and from each primary session.
#[uniffi::export]
pub fn max_session_rotations() -> u32 {
    core::MAX_SESSION_ROTATIONS
}

/// Default v1 file size before explicit upgrade.
#[uniffi::export]
pub fn vault_file_len() -> u64 {
    core::FILE_LEN as u64
}

/// Maximum `secret` + `settings` length of one profile.
#[uniffi::export]
pub fn max_profile_data_len() -> u64 {
    core::MAX_PROFILE_DATA_LEN as u64
}

// ---------------------------------------------------------------- PIN rules

/// What is wrong with a PIN. `Predictable` is a warning the user may ignore; the app should refuse the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PinRule {
    /// Fewer than 6 characters.
    TooShort,
    /// The same as an earlier PIN in the call.
    Repeated,
    /// A panic PIN fewer than three typing errors away from a PIN that wipes nothing.
    PanicTooClose,
    /// A panic PIN that begins with a PIN that wipes nothing, or the other way round.
    PanicPrefix,
    /// One digit repeated, a run such as 345678, a short block repeated, or a calendar date.
    Predictable,
}

/// One finding of `check_pins`. `index` counts in `panic_pins` if `panic` is true, otherwise in `wallet_pins`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PinProblem {
    pub rule: PinRule,
    /// Whether the app should refuse the PIN rather than warn.
    pub blocking: bool,
    pub panic: bool,
    pub index: u32,
}

/// Checks PINs the user has just typed, before they are used. `wallet_pins` are those that wipe nothing (the real PIN and
/// every decoy PIN), `panic_pins` the panic PINs. An empty list means no problem. It reads no vault and stores nothing,
/// so it knows only the PINs in the call.
///
/// Compare PINs only on management screens, opened with the real PIN. For a PIN change from a session pass the new PIN
/// alone: an answer that depends on other profiles would show that they exist.
#[uniffi::export]
pub fn check_pins(wallet_pins: Vec<Vec<u8>>, panic_pins: Vec<Vec<u8>>) -> Vec<PinProblem> {
    let (wallet, panic) = (Zeroizing::new(wallet_pins), Zeroizing::new(panic_pins));
    core::check_pins(
        &wallet.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        &panic.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|p| PinProblem {
        rule: match p.rule {
            core::PinRule::TooShort => PinRule::TooShort,
            core::PinRule::Repeated => PinRule::Repeated,
            core::PinRule::PanicTooClose => PinRule::PanicTooClose,
            core::PinRule::PanicPrefix => PinRule::PanicPrefix,
            core::PinRule::Predictable => PinRule::Predictable,
        },
        blocking: p.rule.is_blocking(),
        panic: p.panic,
        index: p.index as u32,
    })
    .collect()
}

// ---------------------------------------------------------------- storage conformance

/// How one storage check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CheckOutcome {
    Passed,
    /// Acceptable in some setups only; the detail says which.
    Warning,
    Failed,
    /// Not run: the detail says why.
    Skipped,
}

/// One storage check. `name` is stable and can be matched on; `detail` is for people.
#[derive(Clone, Debug, uniffi::Record)]
pub struct StorageCheck {
    pub name: String,
    pub outcome: CheckOutcome,
    pub detail: String,
}

/// Checks the app's `VaultStorage` against what the vault needs: binary-safe and complete reads, replacement,
/// data reaching the location (through `reopen`, a second instance on the same location), whole files while a
/// store runs, the lock, and a real vault created through `storage` and unlocked through `reopen`. For a test or a
/// debug build only.
///
/// Run it on a new, empty location of the same kind the app uses, and delete it afterwards: it creates a test vault
/// with PINs that are public in the library's source, then overwrites it with test bytes, which stay. If
/// the storage already holds anything it writes nothing and returns one failed check. With `lock_path`, the checks
/// use the lock file as `Vault.withStorageAndLockFile` would. `threads` lets one check call `load` and `store` from
/// two other threads at once, to see that a load never returns a half-written file. The Dart bindings have no
/// `threads` parameter and always pass `false`: a Dart callback runs only on its isolate's own thread.
#[uniffi::export]
pub fn check_storage(
    storage: Arc<dyn VaultStorage>,
    reopen: Option<Arc<dyn VaultStorage>>,
    lock_path: Option<String>,
    threads: bool,
) -> Vec<StorageCheck> {
    let wrap = |s: Arc<dyn VaultStorage>| -> Arc<dyn core::Storage> {
        let lock_file = lock_path.as_ref().map(core::LockFile::new);
        Arc::new(ForeignStorage { read_back: false, ..ForeignStorage::new(s, lock_file) })
    };
    core::conformance::check_storage(wrap(storage), reopen.map(wrap), threads)
        .into_iter()
        .map(|c| StorageCheck {
            name: c.name.into(),
            outcome: match c.outcome {
                core::conformance::Outcome::Passed => CheckOutcome::Passed,
                core::conformance::Outcome::Warning => CheckOutcome::Warning,
                core::conformance::Outcome::Failed => CheckOutcome::Failed,
                core::conformance::Outcome::Skipped => CheckOutcome::Skipped,
            },
            detail: c.detail,
        })
        .collect()
}
