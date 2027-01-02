//! Unlock, sessions and profile management (see `docs/SPEC.md`, sections 5–7).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Key};
use crate::error::{Error, Result};
use crate::format::{
    check_profile_size, DirEntry, KdfParams, SlotContent, SlotKind, StoredProfile, VaultFile, FILE_LEN,
    MAX_SESSION_ROTATIONS, NEWER_VERSIONS, SLOT_COUNT, V2_FILE_LEN, VERSION,
};
use crate::storage::{Storage, StorageLock};

const SLOT_KEY_INFO: &[u8] = b"duress/v1/slot-key";
const OUTER_SALT: &[u8] = b"duress/v1/outer";
const OUTER_INFO: &[u8] = b"outer-key";
const KDF_SALT: &[u8] = b"duress/v1/kdf";
const KDF_INFO: &[u8] = b"kdf-secret";
const BLOB_NAME_LABEL: &[u8] = b"duress/v1/blob-name";
const BLOB_KEY_INFO: &[u8] = b"duress/v1/blob-key";

/// Data the user sees after unlocking. Same shape for the real profile and for decoys.
#[derive(Clone)]
pub struct Profile {
    /// Any wallet secret: BIP-39 entropy or phrase, Monero seed, Zcash keys…
    pub secret: Zeroizing<Vec<u8>>,
    /// Opaque app settings. Give decoys full settings of their own (R7).
    pub settings: Zeroizing<Vec<u8>>,
}

impl Profile {
    pub fn new(secret: impl Into<Vec<u8>>, settings: impl Into<Vec<u8>>) -> Self {
        Self { secret: Zeroizing::new(secret.into()), settings: Zeroizing::new(settings.into()) }
    }
}

/// Runtime options; not stored in the vault file.
///
/// They hold the device secret as a plain array: [`Vault::new`] wipes the one it is given, but nothing wipes a clone when it
/// is dropped. Build the options for each `Vault` instead of keeping a copy.
#[derive(Clone)]
pub struct VaultOptions {
    /// 32 bytes from hardware-backed storage (Android Keystore/StrongBox, iOS Secure Enclave).
    /// Without it a copied file can be brute-forced offline (R13).
    ///
    /// 32 zero bytes, as a failed key fetch or a buffer wiped too early leaves them, protect no more than `None`. They
    /// count as missing: [`Vault::create`] refuses them, and so do [`Admin::add_decoy`] and [`Admin::add_panic`] unless
    /// `allow_without_device_secret` is set. An existing vault still opens, so that nobody is locked out.
    pub device_secret: Option<[u8; 32]>,
    /// Every unlock attempt — success, decoy, panic or failure — takes at least this long (R11). Values above
    /// [`VaultOptions::MAX_MIN_UNLOCK_DURATION`] are cut to it. Keep it above the slowest unlock on users' devices:
    /// zero turns the padding off and lets timing tell the PINs apart.
    pub min_unlock_duration: Duration,
    /// Lets [`Admin::add_decoy`] and [`Admin::add_panic`] work without a device secret. Off by default: without one
    /// the outer key is public, so a copied file falls to offline PIN guessing, two copies of it show which outcome
    /// an unlock had, and anyone who can write it can forge slot kinds (SPEC §9) — the decoy and the panic PIN stop
    /// being deniable. Turn it on only for tests, demos, or a platform with no hardware-backed storage, and say so
    /// to the user.
    pub allow_without_device_secret: bool,
}

impl VaultOptions {
    /// Longest `min_unlock_duration` in effect. A value given in the wrong unit would otherwise block every unlock for
    /// minutes or for ever; no unlock needs a floor this long.
    pub const MAX_MIN_UNLOCK_DURATION: Duration = Duration::from_secs(30);
}

impl Default for VaultOptions {
    fn default() -> Self {
        Self {
            device_secret: None,
            min_unlock_duration: Duration::from_millis(750),
            allow_without_device_secret: false,
        }
    }
}

/// Parameters fixed when the vault is created. The default is the default KDF and auto-wipe disabled.
#[derive(Clone, Copy, Debug, Default)]
pub struct CreateOptions {
    pub kdf: KdfParams,
    /// Wrong PINs since the last unlock with the real PIN after which every slot is wiped; a decoy or panic PIN does not
    /// reset the count. `0` disables auto-wipe, `1` wipes on the first wrong PIN. Set it only after a confirmed backup,
    /// and see [`Admin::set_max_attempts`] before offering it with decoys.
    pub max_attempts: u32,
}

/// Opaque handle to a non-primary profile, valid for one [`Admin`] view of the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(u8);

impl ProfileId {
    /// Raw slot index, for passing across FFI. Admin calls validate it against the directory.
    pub fn to_raw(self) -> u8 {
        self.0
    }

    pub fn from_raw(raw: u8) -> Self {
        Self(raw)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileKind {
    Decoy,
    Panic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo {
    pub id: ProfileId,
    pub kind: ProfileKind,
    /// For a panic PIN: the decoy it opens. `None` for a decoy, and for a panic PIN whose slot cannot be read
    /// (it decrypts but is malformed; entering that PIN still wipes every other profile, `docs/SPEC.md` §5 step 6). A
    /// slot that does not decrypt is never listed: management then fails with [`Error::Corrupt`], and its PIN wipes nothing.
    pub opens: Option<ProfileId>,
}

/// Which PIN [`Admin::change_pin`] replaces.
#[derive(Clone, Copy, Debug)]
pub enum PinTarget {
    Primary,
    Profile(ProfileId),
}

struct Shared {
    storage: Box<dyn Storage>,
    outer_key: Key,
    kdf_secret: Option<Key>,
    /// The device secret was 32 zero bytes: as good as none ([`VaultOptions::device_secret`]).
    zero_secret: bool,
    min_unlock: Duration,
    /// Decoys and panic PINs may be added although `kdf_secret` is `None` ([`VaultOptions`]).
    allow_without_device_secret: bool,
    lock: Mutex<()>,
}

/// Both locks for one read–change–write: threads of this `Vault`, then the storage (other processes and other
/// `Vault` instances on the same file). Fields drop in order, so the storage lock is released first.
struct Guard<'a> {
    storage: StorageLock,
    _threads: MutexGuard<'a, ()>,
}

impl Shared {
    fn guard(&self) -> Result<Guard<'_>> {
        let threads = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Guard { storage: self.storage.lock()?, _threads: threads })
    }

    fn load(&self) -> Result<VaultFile> {
        let bytes = self.storage.load()?.ok_or(Error::NotInitialized)?;
        // A newer format can have any length, so the version comes first.
        if bytes.first().is_some_and(|v| NEWER_VERSIONS.contains(v)) {
            return Err(Error::UnsupportedVersion);
        }
        if !matches!((bytes.first().copied(), bytes.len()), (Some(VERSION), FILE_LEN) | (Some(2), V2_FILE_LEN)) {
            return Err(Error::Corrupt);
        }
        let inner = crypto::open(&self.outer_key, &bytes[..1], &bytes[1..]).ok_or(Error::Corrupt)?;
        VaultFile::parse(&inner)
    }

    /// Replaces the stored file. `held` is the caller's lock for this read–change–write; if its lock file was deleted
    /// meanwhile, another process may have written since `load`, so nothing is written.
    fn store(&self, held: &Guard<'_>, file: &VaultFile) -> Result<()> {
        let inner = Zeroizing::new(file.to_bytes());
        let version = if file.wraps.is_some() { 2 } else { VERSION };
        let mut out = Vec::with_capacity(if version == 2 { V2_FILE_LEN } else { FILE_LEN });
        out.push(version);
        out.extend_from_slice(&crypto::seal(&self.outer_key, &[version], &inner));
        debug_assert_eq!(out.len(), if version == 2 { V2_FILE_LEN } else { FILE_LEN });
        held.storage.check()?;
        self.storage.store(&out)?;
        Ok(())
    }

    /// Decoys and panic PINs are deniable only with a device secret ([`VaultOptions::allow_without_device_secret`]).
    fn ensure_device_secret(&self) -> Result<()> {
        if self.allow_without_device_secret {
            return Ok(());
        }
        self.refuse_zero_secret()?;
        if self.kdf_secret.is_none() {
            return Err(Error::InvalidArgument(
                "decoy and panic PINs need a device secret (or allow_without_device_secret)",
            ));
        }
        Ok(())
    }

    fn refuse_zero_secret(&self) -> Result<()> {
        if self.zero_secret {
            return Err(Error::InvalidArgument("the device secret is all zeros"));
        }
        Ok(())
    }

    fn slot_key(&self, pin: &[u8], file: &VaultFile) -> Result<Key> {
        self.slot_key_with(pin, &file.header.salt, &file.header.kdf)
    }

    /// The slot key for `pin` under the given salt and KDF parameters. Takes no lock: callers that must not hold the
    /// storage lock while Argon2id runs read the parameters under a short lock and call this outside it.
    fn slot_key_with(&self, pin: &[u8], salt: &[u8; 32], kdf: &KdfParams) -> Result<Key> {
        check_pin(pin)?;
        let k = crypto::argon2id(pin, salt, kdf, self.kdf_secret.as_ref().map(|s| &s[..]))?;
        Ok(crypto::hkdf32(k.as_ref(), None, SLOT_KEY_INFO))
    }

    /// One unlock attempt (SPEC §5, steps 1–7).
    fn attempt(&self, pin: &[u8]) -> Result<Opened> {
        // A bad argument is not an attempt: reject it before the file is touched, so it neither counts toward
        // `max_attempts` nor writes.
        check_pin(pin)?;
        self.attempt_locked(&self.guard()?, pin)
    }

    /// [`Shared::attempt`] under a lock the caller already holds, for a caller that goes on reading the same file.
    /// The caller has checked the PIN with [`check_pin`].
    fn attempt_locked(&self, g: &Guard<'_>, pin: &[u8]) -> Result<Opened> {
        let mut file = self.load()?;

        // Step 2: count the attempt durably before doing any PIN work. The counter saturates at 2^32 - 1; a decoy
        // or panic unlock below returns only this attempt by restoring `before`, so a saturated counter (where this
        // attempt added nothing) is never lowered.
        let before = file.header.failed_attempts;
        file.header.failed_attempts = before.saturating_add(1);
        self.store(g, &file)?;

        // Steps 3–6 change `file` in memory only. Step 7 then writes it exactly once whatever the outcome — a wrong
        // PIN, an auto-wipe, a malformed slot or a broken panic decoy included — so the number of writes never tells
        // an observer which outcome it was.
        let outcome = self.decide(pin, &mut file, before);
        self.store(g, &file)?;
        outcome
    }

    /// Steps 3–6 of [`Shared::attempt`]: everything between the counter write and the final write.
    fn decide(&self, pin: &[u8], file: &mut VaultFile, before: u32) -> Result<Opened> {
        // Steps 3–4: one KDF, then every slot in fixed order without early exit.
        let key = self.slot_key(pin, file)?;
        // Authenticate an unrelated payload on envelope misses without reusing the wrapping key.
        let dummy = crypto::hkdf32(key.as_ref(), None, b"duress/v2/missed-envelope");
        let mut matched = None;
        let mut damaged = false;
        for i in 0..SLOT_COUNT {
            let data = file.resolve(i, &key);
            // Do the payload authentication work even on a missed envelope.
            let pt = file.try_open(i, data.as_deref().unwrap_or(&dummy));
            damaged |= file.wraps.is_some() && data.is_some() && pt.is_none();
            if matched.is_none() {
                matched = data.zip(pt).map(|(k, p)| (i, k, p));
            }
        }

        if damaged {
            return Err(Error::Corrupt);
        }
        let Some((index, key, pt)) = matched else {
            let h = &file.header;
            if h.max_attempts > 0 && h.failed_attempts >= h.max_attempts {
                for i in 0..SLOT_COUNT {
                    file.randomize_slot(i);
                }
            }
            return Err(Error::InvalidPin);
        };

        // A panic slot that names itself as its decoy is malformed too: only here is the slot's own index known.
        let decoded = SlotContent::decode(&pt).and_then(|c| match c {
            SlotContent::Panic { decoy_index, .. } if decoy_index as usize == index => Err(Error::Corrupt),
            c => Ok(c),
        });
        let content = match decoded {
            Ok(c) => c,
            Err(e) => {
                // A panic slot that does not decode must still wipe (fail safe, never fail open): its wipe list
                // cannot be trusted, so every other slot goes. Other kinds fail closed and change nothing.
                if pt.first() == Some(&(SlotKind::Panic as u8)) {
                    for i in (0..SLOT_COUNT).filter(|&i| i != index) {
                        file.randomize_slot(i);
                    }
                }
                return Err(e);
            }
        };
        let opened = match content {
            SlotContent::Primary { profile, dir } => {
                file.header.failed_attempts = 0;
                // The only place the session PIN change count goes back to zero (SPEC §5).
                file.session_rotations = 0;
                file.write_plaintext(index, &key, &pt);
                Opened { binding: file.binding(index), index: index as u8, key, profile, dir: Some(dir), panic: None }
            }
            SlotContent::Decoy { profile } => {
                file.header.failed_attempts = before;
                file.write_plaintext(index, &key, &pt);
                Opened { binding: file.binding(index), index: index as u8, key, profile, dir: None, panic: None }
            }
            SlotContent::Panic { decoy_index, decoy_key, wipe } => {
                file.header.failed_attempts = before;
                let d = decoy_index as usize;
                for &w in &wipe {
                    let w = w as usize;
                    if w != index && w != d {
                        file.randomize_slot(w);
                    }
                }
                let decoy = file.try_open(d, &decoy_key);
                let profile = match decoy.as_ref().map(|pt| SlotContent::decode(pt)) {
                    Some(Ok(SlotContent::Decoy { profile })) => profile,
                    // Never leave the real profile behind because the decoy is broken: the wipe is kept by the
                    // final write.
                    _ => return Err(Error::Corrupt),
                };
                file.write_plaintext(d, &decoy_key, decoy.as_ref().unwrap());
                // The profile is the decoy's: the session carries the decoy slot's binding exactly as the file will
                // store it (the wipe above never touches the decoy's wrap), so on v2 `upgrade_to_v2` and saves behave
                // as they do for the decoy session (SPEC §5, R7). `None` on v1. The panic slot is remembered only
                // because the PIN that was typed is its PIN, and that is the one `change_pin` has to replace.
                let panic = Some(PanicEntry { binding: file.binding(index), index: index as u8, key });
                Opened { binding: file.binding(d), index: decoy_index, key: decoy_key, profile, dir: None, panic }
            }
        };
        Ok(opened)
    }
}

struct Opened {
    binding: Option<Vec<u8>>,
    index: u8,
    key: Key,
    profile: StoredProfile,
    /// `Some` only for the primary profile. Never exposed through [`Session`].
    dir: Option<Vec<DirEntry>>,
    panic: Option<PanicEntry>,
}

/// The panic slot whose PIN opened a decoy's session. Never exposed through [`Session`].
struct PanicEntry {
    binding: Option<Vec<u8>>,
    index: u8,
    key: Key,
}

/// Entry point. Cheap to clone; clones share the same storage and lock.
///
/// It holds two keys derived from the device secret. Together with the file they allow offline guessing, so locking the
/// wallet means dropping the `Vault` too: the keys are wiped when the last clone and the last [`Session`] and [`Admin`]
/// of it are gone.
#[derive(Clone)]
pub struct Vault {
    shared: Arc<Shared>,
}

impl Vault {
    /// The device secret in `options` is wiped once the keys are derived from it; the caller's own copies are the
    /// caller's to wipe.
    pub fn new(storage: impl Storage + 'static, mut options: VaultOptions) -> Self {
        let ikm = Zeroizing::new(options.device_secret.unwrap_or([0u8; 32]));
        let outer_key = crypto::hkdf32(ikm.as_ref(), Some(OUTER_SALT), OUTER_INFO);
        let kdf_secret = options.device_secret.as_ref().map(|d| crypto::hkdf32(d, Some(KDF_SALT), KDF_INFO));
        let zero_secret = options.device_secret.as_ref().is_some_and(|d| crypto::same_bytes(d, &[0u8; 32]));
        if let Some(d) = options.device_secret.as_mut() {
            d.zeroize();
        }
        Self {
            shared: Arc::new(Shared {
                storage: Box::new(storage),
                outer_key,
                kdf_secret,
                zero_secret,
                min_unlock: options.min_unlock_duration.min(VaultOptions::MAX_MIN_UNLOCK_DURATION),
                allow_without_device_secret: options.allow_without_device_secret,
                lock: Mutex::new(()),
            }),
        }
    }

    /// Whether a vault file exists. Says nothing about how many profiles it holds.
    ///
    /// Takes the same locks as every other operation, so a [`Storage`] never sees this read while another
    /// operation is replacing the bytes.
    pub fn is_initialized(&self) -> Result<bool> {
        let _g = self.shared.guard()?;
        Ok(self.shared.storage.load()?.is_some())
    }

    /// Deletes the vault, whatever it holds and in whatever state it is; afterwards [`Vault::create`] works again. A
    /// vault that does not exist is not an error. Needs no PIN: ask for one, and for a confirmed backup, in the app.
    ///
    /// Use this instead of removing files. It waits for a running call of another thread or process, which would
    /// otherwise write the deleted vault back, and it keeps the lock file, which must never be deleted
    /// ([`crate::LockFile`]). Open sessions and handles stay in memory until they are dropped; their calls then fail and
    /// write nothing. Older versions of the file may survive on the storage medium (SPEC §9).
    ///
    /// [`Error::Io`] with [`std::io::ErrorKind::Unsupported`] for a [`Storage`] that does not implement
    /// [`Storage::delete`].
    pub fn delete(&self) -> Result<()> {
        let g = self.shared.guard()?;
        g.storage.check()?;
        Ok(self.shared.storage.delete()?)
    }

    /// Creates a new vault holding only the real profile. Add decoys and panic PINs via the returned [`Admin`].
    pub fn create(&self, options: CreateOptions, primary_pin: &[u8], profile: Profile) -> Result<Admin> {
        options.kdf.validate()?;
        check_profile_size(profile.secret.len(), profile.settings.len())?;
        check_pin(primary_pin)?;
        self.shared.refuse_zero_secret()?;
        let g = self.shared.guard()?;
        if self.shared.storage.load()?.is_some() {
            return Err(Error::AlreadyInitialized);
        }
        let mut salt = [0u8; 32];
        crypto::random_bytes(&mut salt);
        let mut file = VaultFile {
            wraps: None,
            session_rotations: 0,
            header: crate::format::Header {
                kdf: options.kdf,
                max_attempts: options.max_attempts,
                failed_attempts: 0,
                salt,
            },
            slots: vec![vec![0u8; crate::format::SLOT_LEN]; SLOT_COUNT],
        };
        for i in 0..SLOT_COUNT {
            file.randomize_slot(i);
        }
        let key = self.shared.slot_key(primary_pin, &file)?;
        let index = crypto::random_index(SLOT_COUNT);
        let profile =
            StoredProfile { storage_key: crypto::random_key(), secret: profile.secret, settings: profile.settings };
        file.write_slot(index, &key, &SlotContent::Primary { profile: profile.clone(), dir: Vec::new() })?;
        self.shared.store(&g, &file)?;
        Ok(Admin {
            session: Session {
                binding: None,
                shared: self.shared.clone(),
                index: index as u8,
                key,
                profile,
                panic: None,
                own_rotations: 0,
            },
        })
    }

    /// Unlocks whichever profile `pin` belongs to. The returned session does not reveal which kind it is.
    ///
    /// A panic PIN wipes its targets, the real profile first among them, and returns the decoy session it points to.
    /// Takes at least [`VaultOptions::min_unlock_duration`].
    pub fn unlock(&self, pin: &[u8]) -> Result<Session> {
        self.padded(|| self.shared.attempt(pin)).map(|o| self.session(o))
    }

    /// Opens profile management. Succeeds only for the primary PIN; any other PIN behaves exactly like
    /// [`Vault::unlock`] (a panic PIN still wipes) and then returns [`Error::InvalidPin`].
    ///
    /// A slot that decodes as primary but whose directory does not match the file (SPEC §5) is refused
    /// with [`Error::Corrupt`]: management is never granted on a directory the file contradicts.
    pub fn open_admin(&self, pin: &[u8]) -> Result<Admin> {
        // As in `unlock`, a bad argument is not an attempt: no storage access, not even the second read below.
        check_pin(pin)?;
        let opened = self.padded(|| {
            // One lock for the attempt and the directory check, released before the padding sleep. With two, another
            // process could change the file in between and the right PIN would fail with `Corrupt`.
            let guard = self.shared.guard()?;
            let attempt = self.shared.attempt_locked(&guard, pin);
            // Re-read the file for every outcome, not only for the primary, so the number of reads says nothing
            // about which PIN was entered; only the primary's directory is then checked against it.
            let reread = self.shared.load();
            let o = attempt?;
            if let Some(dir) = &o.dir {
                check_dir(&reread?, o.index, dir)?;
            }
            Ok(o)
        })?;
        if opened.dir.is_none() {
            return Err(Error::InvalidPin);
        }
        Ok(Admin { session: self.session(opened) })
    }

    fn session(&self, o: Opened) -> Session {
        Session {
            binding: o.binding,
            shared: self.shared.clone(),
            index: o.index,
            key: o.key,
            profile: o.profile,
            panic: o.panic,
            own_rotations: 0,
        }
    }

    fn padded<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let start = Instant::now();
        let r = f();
        if let Some(rest) = self.shared.min_unlock.checked_sub(start.elapsed()) {
            std::thread::sleep(rest);
        }
        r
    }
}

/// An unlocked profile. Writes go only to this profile's own slot (R8).
pub struct Session {
    binding: Option<Vec<u8>>,
    shared: Arc<Shared>,
    index: u8,
    key: Key,
    profile: StoredProfile,
    /// `Some` only when a panic PIN opened this decoy session.
    panic: Option<PanicEntry>,
    /// PIN changes this handle tried while it held the primary profile ([`Session::change_pin`]). Never stored.
    own_rotations: u32,
}

impl Session {
    /// The handle is current only while the profile's slot and the slot of the PIN that was typed are unchanged.
    fn check_binding(&self, file: &VaultFile) -> Result<()> {
        let typed_changed = self.panic.as_ref().is_some_and(|p| p.binding != file.binding(p.index as usize));
        if typed_changed || self.binding != file.binding(self.index as usize) {
            return Err(Error::InvalidPin);
        }
        Ok(())
    }

    /// Atomically upgrade a v1 vault from its primary session. Requires all referenced slots to be intact.
    pub fn upgrade_to_v2(&mut self) -> Result<()> {
        let guard = self.shared.guard()?;
        let mut file = self.shared.load()?;
        self.check_binding(&file)?;
        if file.wraps.is_some() {
            return Ok(());
        }
        let own = self.index as usize;
        let SlotContent::Primary { profile, mut dir } = file.read_slot(own, &self.key)? else {
            return Err(Error::InvalidPin);
        };
        let migrated = profile.clone();
        check_dir(&file, self.index, &dir)?;
        // A primary-only vault may migrate without a device secret (as v1 works); one that holds decoys or panic
        // PINs may not, for the reasons `ensure_device_secret` gives.
        if !dir.is_empty() {
            self.shared.ensure_device_secret()?;
        }
        // Allocated once: growing would free a block with keys in it.
        let mut contents = Vec::with_capacity(dir.len());
        for entry in &dir {
            contents.push(file.read_slot(entry.index as usize, &entry.key)?);
        }
        for content in &contents {
            if let SlotContent::Panic { decoy_index, decoy_key, .. } = content {
                if !dir.iter().any(|e| e.kind == SlotKind::Decoy && e.index == *decoy_index && e.key == *decoy_key) {
                    return Err(Error::Corrupt);
                }
            }
        }
        file.init_wraps();
        // Every slot changes in the migration, the free ones included: a slot that stayed the same would show whoever
        // can open the outer layer of both copies how many profiles there are.
        for i in (0..SLOT_COUNT).filter(|i| *i != own && dir.iter().all(|e| e.index as usize != *i)) {
            file.randomize_slot(i);
        }
        for entry in &mut dir {
            entry.key = file.provision(entry.index as usize, entry.key.clone());
        }
        // By reference: a loop that takes the entries out leaves their keys in the freed block of the vector.
        for (entry, content) in dir.iter().zip(&mut contents) {
            if let SlotContent::Panic { decoy_index, decoy_key, .. } = content {
                *decoy_key = find(&dir, ProfileId(*decoy_index))?.key.clone();
            }
            file.write_slot(entry.index as usize, &entry.key, content)?;
        }
        let key = file.provision(own, self.key.clone());
        file.write_slot(own, &key, &SlotContent::Primary { profile, dir })?;
        self.shared.store(&guard, &file)?;
        self.key = key;
        self.binding = file.binding(own);
        // The migration read the stored profile, so the session now holds it, not the copy from unlock.
        self.profile = migrated;
        Ok(())
    }

    /// Changes the PIN that opened this session (v2 only), whichever kind it is: afterwards that PIN is refused and the
    /// new one does what it did. After a panic PIN this is the panic PIN; the decoy's own PIN stays as it is. A typed PIN
    /// that kept working would show that it was not an ordinary one (SPEC §5, R7).
    ///
    /// Earlier PINs are not remembered: a PIN replaced before may be set again, and that call counts like any other.
    /// Keeping a history would put more data derived from PINs in the file and give another answer that depends on them.
    ///
    /// A PIN that already opens a slot, this session's own included, is refused with [`Error::PinInUse`], so this
    /// call tells whether a PIN is in use. To bound that, [`MAX_SESSION_ROTATIONS`] calls are allowed; after that
    /// the call returns [`Error::PinChangeLimit`], the same for every kind of session, and writes nothing. Decoy and
    /// panic sessions share one count in the file, which only an unlock of the primary profile resets. A primary
    /// session counts in this handle and leaves the stored count alone: otherwise a decoy unlocked later would have
    /// fewer changes left than a vault without another profile gives. A call is counted before the PIN is compared, in
    /// the file durably, and is never given back. This call neither changes the failed-attempt counter nor wipes
    /// anything. It takes at least `min_unlock_duration`. An empty new PIN is rejected before any storage access.
    ///
    /// On the primary profile the data key is replaced too, so an older envelope cannot open data written from now
    /// on. A decoy or panic session keeps its data key and only seals the slot again, because the primary's directory
    /// and panic slots hold that key: the old PIN together with an old copy of the file still opens a newer file's
    /// decoy, until the PIN is changed through [`Admin::change_pin`].
    ///
    /// Limit of the deniability: an observer who knows this design, holds a decoy PIN and uses up the changes can see
    /// that locking and unlocking with that PIN does not restore them, which suggests it is not the primary PIN. Someone
    /// who can open the outer layer of the file reads the same from a stored count above zero.
    pub fn change_pin(&mut self, new_pin: &[u8]) -> Result<()> {
        check_pin(new_pin)?;
        let start = Instant::now();
        let r = self.rotate_pin(new_pin, true);
        if let Some(rest) = self.shared.min_unlock.checked_sub(start.elapsed()) {
            std::thread::sleep(rest);
        }
        r
    }

    /// Argon2id for the new PIN runs outside the storage lock, whether or not the limit is reached; the file is then
    /// reloaded and every check repeated under the lock, so a concurrent change is never overwritten. `counted` is
    /// `false` only for the admin path, which is neither counted nor limited.
    fn rotate_pin(&mut self, new_pin: &[u8], counted: bool) -> Result<()> {
        check_pin(new_pin)?;
        let (kdf, salt) = {
            let _guard = self.shared.guard()?;
            let file = self.shared.load()?;
            if file.wraps.is_none() {
                return Err(Error::InvalidArgument("upgrade required"));
            }
            self.check_binding(&file)?;
            (file.header.kdf, file.header.salt)
        };
        let pin = self.shared.slot_key_with(new_pin, &salt, &kdf)?;
        let guard = self.shared.guard()?;
        let mut file = self.shared.load()?;
        if file.wraps.is_none() {
            return Err(Error::InvalidArgument("upgrade required"));
        }
        self.check_binding(&file)?;
        // The key was derived from the parameters read above; a file that changed them meanwhile is not the one the
        // new PIN was derived for.
        if file.header.kdf != kdf || file.header.salt != salt {
            return Err(Error::Corrupt);
        }
        let i = self.index as usize;
        let content = file.read_slot(i, &self.key)?;
        // After a panic PIN the slot to seal again is that PIN's own. Read before anything is counted, like the above.
        let typed = self.panic.as_ref().map(|p| file.read_slot(p.index as usize, &p.key)).transpose()?;
        // Only the primary's own handle may skip the count: `Admin::session_mut` can hold any session, and a decoy's
        // would otherwise test PINs without a limit.
        if !counted && content.kind() != SlotKind::Primary {
            return Err(Error::Corrupt);
        }
        if counted {
            // The primary's changes stay out of the file, where a decoy unlocked later would miss them. Every unlock of
            // the primary resets the stored count anyway, so a count per handle allows no more guesses per unlock.
            let primary = content.kind() == SlotKind::Primary;
            if (if primary { self.own_rotations } else { file.session_rotations }) >= MAX_SESSION_ROTATIONS {
                return Err(Error::PinChangeLimit);
            }
            // Count the change before comparing, durably if it is in the file. The primary stores here too, so that
            // every kind of session writes as often and a refused write costs none of them a change.
            file.session_rotations += u32::from(!primary);
            self.shared.store(&guard, &file)?;
            self.own_rotations += u32::from(primary);
        }
        if file.any_opens(&pin) {
            if counted {
                // The same number of writes as a successful change.
                self.shared.store(&guard, &file)?;
            }
            return Err(Error::PinInUse);
        }
        let key = if content.kind() == SlotKind::Primary {
            // Nothing else holds the primary's data key: replace it, so that an old envelope opens nothing newer.
            let key = file.provision(i, pin);
            file.write_slot(i, &key, &content)?;
            key
        } else {
            // The data key stays, but the slot of the typed PIN is sealed again like the primary's above: otherwise two
            // copies of the file, with the outer layer open, show whether the primary made the change.
            let (slot, key, typed) = match (&self.panic, typed) {
                (Some(p), Some(typed)) => (p.index as usize, &p.key, typed),
                _ => (i, &self.key, content),
            };
            file.bind_pin(slot, &pin, key);
            file.write_slot(slot, key, &typed)?;
            self.key.clone()
        };
        self.shared.store(&guard, &file)?;
        self.key = key;
        self.binding = file.binding(i);
        if let Some(p) = &mut self.panic {
            p.binding = file.binding(p.index as usize);
        }
        Ok(())
    }

    pub fn secret(&self) -> &[u8] {
        &self.profile.secret
    }

    pub fn settings(&self) -> &[u8] {
        &self.profile.settings
    }

    /// A copy of the secret and settings, wiped when dropped. Copies taken from it are the caller's to wipe.
    pub fn profile(&self) -> Profile {
        Profile { secret: self.profile.secret.clone(), settings: self.profile.settings.clone() }
    }

    /// Random per-profile key. Destroyed together with the slot, which crypto-shreds anything
    /// encrypted under it.
    /// Prefer [`Session::blob_key`] and [`Session::blob_name`], which are derived from it.
    pub fn storage_key(&self) -> &[u8; 32] {
        &self.profile.storage_key
    }

    /// Key for encrypting SDK files (wallet databases etc.) of this profile (R10).
    pub fn blob_key(&self) -> Zeroizing<[u8; 32]> {
        crypto::hkdf32(self.profile.storage_key.as_ref(), None, BLOB_KEY_INFO)
    }

    /// Neutral, profile-specific file name for a logical name such as `"bdk.sqlite"` (R10).
    pub fn blob_name(&self, logical: &str) -> String {
        blob_name(&self.profile.storage_key, logical)
    }

    /// Replaces this profile's secret and settings.
    pub fn save(&mut self, profile: Profile) -> Result<()> {
        check_profile_size(profile.secret.len(), profile.settings.len())?;
        self.update_profile(|current, _| {
            current.secret = profile.secret;
            current.settings = profile.settings;
            true
        })
        .map(drop)
    }

    /// Replaces this profile's secret and settings only if the stored ones still equal [`Session::profile`], that
    /// is, if no other session or handle has saved this profile since this session last read or wrote it.
    ///
    /// Returns `Ok(true)` when saved. Returns `Ok(false)` and writes nothing when the stored profile has changed;
    /// the session then holds the stored profile, so read [`Session::profile`], merge and call this again.
    /// Contents are compared, not versions: a change that another handle saved and later undid is not a conflict.
    #[must_use = "`false` means nothing was saved"]
    pub fn save_if_unchanged(&mut self, profile: Profile) -> Result<bool> {
        check_profile_size(profile.secret.len(), profile.settings.len())?;
        self.update_profile(|current, seen| {
            if !crypto::same_bytes(&current.secret, &seen.secret)
                | !crypto::same_bytes(&current.settings, &seen.settings)
            {
                return false;
            }
            current.secret = profile.secret;
            current.settings = profile.settings;
            true
        })
    }

    /// Preserves the latest stored secret even if another handle changed it since unlock.
    pub fn set_settings(&mut self, settings: impl Into<Vec<u8>>) -> Result<()> {
        let settings = Zeroizing::new(settings.into());
        self.update_profile(|current, _| {
            current.settings = settings;
            true
        })
        .map(drop)
    }

    /// Reads the stored profile under the lock and passes it, with the profile this session last saw, to
    /// `update`. Writes only if `update` returns `true`; either way the session then holds the stored profile.
    fn update_profile(&mut self, update: impl FnOnce(&mut StoredProfile, &StoredProfile) -> bool) -> Result<bool> {
        let g = self.shared.guard()?;
        let mut file = self.shared.load()?;
        let i = self.index as usize;
        if self.binding.is_some() {
            self.check_binding(&file)?;
        }
        let mut content = file.read_slot(i, &self.key)?;
        let current = match &mut content {
            SlotContent::Primary { profile, .. } | SlotContent::Decoy { profile } => profile,
            SlotContent::Panic { .. } => return Err(Error::Corrupt),
        };
        // A removed slot may have been reused with the same PIN.
        if !crypto::same_bytes(current.storage_key.as_ref(), self.profile.storage_key.as_ref()) {
            return Err(Error::Corrupt);
        }
        if !update(current, &self.profile) {
            self.profile = current.clone();
            return Ok(false);
        }
        check_profile_size(current.secret.len(), current.settings.len())?;
        let new = current.clone();
        file.write_slot(i, &self.key, &content)?;
        self.shared.store(&g, &file)?;
        self.profile = new;
        Ok(true)
    }
}

/// Management of decoys and panic PINs. Only obtainable with the primary PIN.
pub struct Admin {
    session: Session,
}

impl Admin {
    /// The primary profile's session.
    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    pub fn into_session(self) -> Session {
        self.session
    }

    /// The decoys and panic PINs the directory records. A decoy is listed without opening its slot: a damaged one
    /// (only a damaged or crafted file has one) is listed like any other, [`Admin::read_decoy`] returns
    /// [`Error::Corrupt`] for it, and it can be removed. Every listed slot has passed the directory check.
    pub fn profiles(&self) -> Result<Vec<ProfileInfo>> {
        let _g = self.session.shared.guard()?;
        let file = self.session.shared.load()?;
        let (_, dir) = self.primary(&file)?;
        dir.iter()
            .map(|e| {
                let (kind, opens) = match e.kind {
                    SlotKind::Decoy => (ProfileKind::Decoy, None),
                    _ => match file.read_slot(e.index as usize, &e.key) {
                        Ok(SlotContent::Panic { decoy_index, .. }) => {
                            (ProfileKind::Panic, Some(ProfileId(decoy_index)))
                        }
                        // A damaged panic slot is still listed, so that it can be removed.
                        _ => (ProfileKind::Panic, None),
                    },
                };
                Ok(ProfileInfo { id: ProfileId(e.index), kind, opens })
            })
            .collect()
    }

    /// Adds a decoy profile opened by `pin`. Without a device secret this fails with [`Error::InvalidArgument`]
    /// unless [`VaultOptions::allow_without_device_secret`] is set.
    ///
    /// Similar PINs are not refused: keep it well away from any panic PIN, or a typing error wipes the real profile.
    pub fn add_decoy(&mut self, pin: &[u8], profile: Profile) -> Result<ProfileId> {
        self.session.shared.ensure_device_secret()?;
        check_profile_size(profile.secret.len(), profile.settings.len())?;
        let key = self.new_pin_key(pin)?;
        self.mutate(|file, dir, primary| {
            ensure_pin_free(file, &key)?;
            let index = free_slot(dir, primary)?;
            let profile =
                StoredProfile { storage_key: crypto::random_key(), secret: profile.secret, settings: profile.settings };
            let key = file.provision(index as usize, key);
            file.write_slot(index as usize, &key, &SlotContent::Decoy { profile })?;
            dir.push(DirEntry { index, kind: SlotKind::Decoy, key });
            Ok(ProfileId(index))
        })
    }

    /// Adds a panic PIN: wipes the real profile (plus `also_wipe`) and opens the decoy `opens`. Needs a device secret,
    /// as [`Admin::add_decoy`] does.
    ///
    /// Entering it destroys the real profile. The library does not know whether a backup exists: check some words of
    /// the recovery phrase first. Similar PINs are not refused: refuse one that is a typing error away from the real or
    /// a decoy PIN.
    pub fn add_panic(&mut self, pin: &[u8], opens: ProfileId, also_wipe: &[ProfileId]) -> Result<ProfileId> {
        self.session.shared.ensure_device_secret()?;
        let key = self.new_pin_key(pin)?;
        self.mutate(|file, dir, primary| {
            ensure_pin_free(file, &key)?;
            let decoy = find(dir, opens)?;
            if decoy.kind != SlotKind::Decoy {
                return Err(Error::InvalidArgument("a panic PIN must open a decoy"));
            }
            let decoy_key = decoy.key.clone();
            let mut wipe = vec![primary];
            for id in also_wipe {
                find(dir, *id)?;
                if *id == opens {
                    return Err(Error::InvalidArgument("a panic PIN cannot wipe the decoy it opens"));
                }
                if !wipe.contains(&id.0) {
                    wipe.push(id.0);
                }
            }
            let index = free_slot(dir, primary)?;
            let key = file.provision(index as usize, key);
            file.write_slot(index as usize, &key, &SlotContent::Panic { decoy_index: opens.0, decoy_key, wipe })?;
            dir.push(DirEntry { index, kind: SlotKind::Panic, key });
            Ok(ProfileId(index))
        })
    }

    pub fn read_decoy(&self, id: ProfileId) -> Result<Profile> {
        let _g = self.session.shared.guard()?;
        let file = self.session.shared.load()?;
        let (_, dir) = self.primary(&file)?;
        let e = find(&dir, id)?;
        match file.read_slot(e.index as usize, &e.key)? {
            SlotContent::Decoy { profile } => Ok(Profile { secret: profile.secret, settings: profile.settings }),
            _ => Err(Error::InvalidArgument("not a decoy")),
        }
    }

    /// [`Session::blob_name`] of a decoy, without its PIN. Before [`Admin::remove`], compute the names of the decoy's
    /// files and delete exactly those: a file that no name accounts for can belong to another profile, so never delete
    /// files because their owner is unknown.
    pub fn blob_name(&self, id: ProfileId, logical: &str) -> Result<String> {
        let _g = self.session.shared.guard()?;
        let file = self.session.shared.load()?;
        let (_, dir) = self.primary(&file)?;
        let e = find(&dir, id)?;
        match file.read_slot(e.index as usize, &e.key)? {
            SlotContent::Decoy { profile } => Ok(blob_name(&profile.storage_key, logical)),
            _ => Err(Error::InvalidArgument("not a decoy")),
        }
    }

    pub fn update_decoy(&mut self, id: ProfileId, profile: Profile) -> Result<()> {
        check_profile_size(profile.secret.len(), profile.settings.len())?;
        self.mutate(|file, dir, _| {
            let e = find(dir, id)?;
            let i = e.index as usize;
            let SlotContent::Decoy { profile: old } = file.read_slot(i, &e.key)? else {
                return Err(Error::InvalidArgument("not a decoy"));
            };
            let new =
                StoredProfile { storage_key: old.storage_key, secret: profile.secret, settings: profile.settings };
            file.write_slot(i, &e.key, &SlotContent::Decoy { profile: new })
        })
    }

    /// Removes a decoy or panic PIN. A decoy still opened by a panic PIN cannot be removed.
    ///
    /// The files of a removed decoy stay: compute their names with [`Admin::blob_name`] first, and delete only those.
    pub fn remove(&mut self, id: ProfileId) -> Result<()> {
        self.mutate(|file, dir, _| {
            let pos = dir.iter().position(|e| e.index == id.0).ok_or(Error::UnknownProfile)?;
            for e in dir.iter().filter(|e| e.kind == SlotKind::Panic && e.index != id.0) {
                let i = e.index as usize;
                // A malformed panic slot is skipped (one that does not decrypt was refused before): its wipe list is
                // unusable anyway (entering its PIN wipes every other slot, SPEC §5 step 6), so it must not block
                // managing the other profiles.
                let Ok(SlotContent::Panic { decoy_index, decoy_key, mut wipe }) = file.read_slot(i, &e.key) else {
                    continue;
                };
                if decoy_index == id.0 {
                    return Err(Error::InUse);
                }
                // A freed slot may be reused later; a stale wipe target would destroy the new profile.
                if wipe.contains(&id.0) {
                    wipe.retain(|w| *w != id.0);
                    file.write_slot(i, &e.key, &SlotContent::Panic { decoy_index, decoy_key, wipe })?;
                }
            }
            file.randomize_slot(id.0 as usize);
            // Not `Vec::remove`: it leaves a copy of the last entry's key behind the new length.
            dir[pos..].rotate_left(1);
            dir.truncate(dir.len() - 1);
            Ok(())
        })
    }

    /// Replaces a PIN; `PinInUse` if the new one already opens a slot. Not counted against the session limit
    /// ([`Session::change_pin`]). Similar PINs are not refused, and a new primary or decoy PIN cannot be compared with
    /// a panic PIN: show the owner again that the two must not be a typing error apart.
    ///
    /// On v2 the profile also gets a new data key, so that an old copy of the file and the old PIN do not open what is
    /// written to that profile's own slot from now on; sessions of that profile then fail with [`Error::InvalidPin`],
    /// except this one. While a damaged panic PIN is present, a decoy PIN change keeps the old data key instead,
    /// because that panic PIN may hold it. Other keys an old copy holds are not replaced: the decoys' keys (in the
    /// primary's directory and in panic slots) and the profile's `storage_key` ([`Session::blob_key`]).
    pub fn change_pin(&mut self, target: PinTarget, new_pin: &[u8]) -> Result<()> {
        if matches!(target, PinTarget::Primary) && self.session.binding.is_some() {
            // The real PIN already proved who is asking, so this path does not count an attempt or pad.
            return self.session.rotate_pin(new_pin, false);
        }
        let key = self.new_pin_key(new_pin)?;
        match target {
            PinTarget::Primary => {
                let shared = self.session.shared.clone();
                let g = shared.guard()?;
                let mut file = shared.load()?;
                // The directory is not checked here, unlike in every other management call: it is carried over as it
                // is, and the owner must be able to change the main PIN although another slot is damaged.
                //
                // The handle must still open its own slot before the new PIN is compared with the others: otherwise a
                // stale handle could tell PINs in use from unused ones.
                self.session.check_binding(&file)?;
                let i = self.session.index as usize;
                let content = file.read_slot(i, &self.session.key)?;
                if content.kind() != SlotKind::Primary {
                    return Err(Error::Corrupt);
                }
                ensure_pin_free(&file, &key)?;
                file.write_slot(i, &key, &content)?;
                shared.store(&g, &file)?;
                self.session.key = key;
                Ok(())
            }
            PinTarget::Profile(id) => self.mutate(|file, dir, _| {
                ensure_pin_free(file, &key)?;
                let pos = dir.iter().position(|e| e.index == id.0).ok_or(Error::UnknownProfile)?;
                let i = id.0 as usize;
                let content = file.read_slot(i, &dir[pos].key)?;
                // Panic PINs carry the decoy's key, so those that open this decoy are re-pointed.
                // Allocated once and read by reference, so that no freed block keeps their keys.
                let mut repoint = Vec::with_capacity(dir.len());
                if content.kind() == SlotKind::Decoy {
                    for e in dir.iter().filter(|e| e.kind == SlotKind::Panic) {
                        match file.read_slot(e.index as usize, &e.key) {
                            Ok(SlotContent::Panic { decoy_index, wipe, .. }) => {
                                if decoy_index == id.0 {
                                    repoint.push((e.index as usize, e.key.clone(), wipe));
                                }
                            }
                            // A damaged panic slot cannot be re-pointed, and whether it opens this decoy is unknown.
                            // v2 then keeps the data key and only rewraps it.
                            _ if file.wraps.is_some() => {
                                file.bind_pin(i, &key, &dir[pos].key);
                                return Ok(());
                            }
                            // v1's key is the PIN's: changing it could leave a panic PIN that wipes and then fails
                            // instead of opening the decoy. Refuse until it is removed; `mutate` writes nothing
                            // when this returns an error.
                            _ => return Err(Error::InUse),
                        }
                    }
                }
                // v2: a fresh random data key under the new PIN's envelope. v1: the PIN key itself.
                let data = file.provision(i, key);
                for (p, panic_key, wipe) in &repoint {
                    let c = SlotContent::Panic { decoy_index: id.0, decoy_key: data.clone(), wipe: wipe.clone() };
                    file.write_slot(*p, panic_key, &c)?;
                }
                file.write_slot(i, &data, &content)?;
                dir[pos].key = data;
                Ok(())
            }),
        }
    }

    /// Changes the auto-wipe threshold (`0` disables it). `1` wipes every slot on the first wrong PIN; offer at least
    /// 3, and only after the user has confirmed a seed backup (SPEC §10.2).
    ///
    /// The count starts again at zero: wrong PINs entered since [`Vault::open_admin`] must not bring the wipe closer than
    /// the new limit says.
    ///
    /// It does not go well with decoys: only the real PIN resets the count, so typing errors add up while a decoy is in
    /// use, and alternating wrong PINs with a decoy PIN shows that it is one.
    pub fn set_max_attempts(&mut self, max_attempts: u32) -> Result<()> {
        self.mutate(|file, _, _| {
            file.header.max_attempts = max_attempts;
            file.header.failed_attempts = 0;
            Ok(())
        })
    }

    /// The primary profile and its directory, checked against the file before any management call trusts it.
    fn primary(&self, file: &VaultFile) -> Result<(StoredProfile, Vec<DirEntry>)> {
        self.session.check_binding(file)?;
        match file.read_slot(self.session.index as usize, &self.session.key)? {
            SlotContent::Primary { profile, dir } => {
                check_dir(file, self.session.index, &dir)?;
                Ok((profile, dir))
            }
            _ => Err(Error::Corrupt),
        }
    }

    /// Argon2id for a new PIN, done outside the lock.
    fn new_pin_key(&self, pin: &[u8]) -> Result<Key> {
        check_pin(pin)?;
        let file = {
            let _g = self.session.shared.guard()?;
            self.session.shared.load()?
        };
        self.session.shared.slot_key(pin, &file)
    }

    /// Load → verify primary → apply `f` → re-encrypt primary with its directory → one atomic write.
    fn mutate<R>(&mut self, f: impl FnOnce(&mut VaultFile, &mut Vec<DirEntry>, u8) -> Result<R>) -> Result<R> {
        let shared = self.session.shared.clone();
        let g = shared.guard()?;
        let mut file = shared.load()?;
        let (profile, mut dir) = self.primary(&file)?;
        let primary = self.session.index;
        let r = f(&mut file, &mut dir, primary)?;
        file.write_slot(primary as usize, &self.session.key, &SlotContent::Primary { profile, dir })?;
        shared.store(&g, &file)?;
        Ok(r)
    }
}

fn check_pin(pin: &[u8]) -> Result<()> {
    if pin.is_empty() {
        return Err(Error::InvalidArgument("PIN must not be empty"));
    }
    Ok(())
}

fn blob_name(storage_key: &Key, logical: &str) -> String {
    let mac = crypto::hmac_sha256(storage_key.as_ref(), &[BLOB_NAME_LABEL, logical.as_bytes()]);
    mac[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks a primary slot's directory against the file (SPEC §5). Every entry must name a distinct slot other
/// than the primary's own, and that slot must decrypt under the entry's key with the entry's kind byte. The slot is
/// not required to decode fully, so a damaged panic slot can still be listed and removed.
///
/// In a vault created by the library this always holds: entries are added and removed in the same write as their
/// slots, and every wipe that destroys a listed slot destroys the primary too. A slot of another kind re-sealed as
/// `Primary` (possible without a device secret for anyone who knows its PIN and can replace the file, SPEC §9)
/// fails here unless its directory is empty or names only slots whose keys the forger already holds.
fn check_dir(file: &VaultFile, own: u8, dir: &[DirEntry]) -> Result<()> {
    for (n, e) in dir.iter().enumerate() {
        if e.index == own || dir[..n].iter().any(|o| o.index == e.index) {
            return Err(Error::Corrupt);
        }
        let as_declared = file.try_open(e.index as usize, &e.key).is_some_and(|pt| pt[0] == e.kind as u8);
        if !as_declared {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

fn find(dir: &[DirEntry], id: ProfileId) -> Result<&DirEntry> {
    dir.iter().find(|e| e.index == id.0).ok_or(Error::UnknownProfile)
}

fn free_slot(dir: &[DirEntry], primary: u8) -> Result<u8> {
    let free: Vec<u8> = (0..SLOT_COUNT as u8).filter(|i| *i != primary && dir.iter().all(|e| e.index != *i)).collect();
    if free.is_empty() {
        return Err(Error::NoFreeSlot);
    }
    Ok(free[crypto::random_index(free.len())])
}

fn ensure_pin_free(file: &VaultFile, key: &[u8; 32]) -> Result<()> {
    if file.any_opens(key) {
        Err(Error::PinInUse)
    } else {
        Ok(())
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn slot_key_for(device_secret: Option<[u8; 32]>, kdf: KdfParams, salt: &[u8; 32], pin: &[u8]) -> [u8; 32] {
    let vault = Vault::new(
        crate::MemoryStorage::new(),
        VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let file = VaultFile {
        wraps: None,
        session_rotations: 0,
        header: crate::format::Header { kdf, max_attempts: 0, failed_attempts: 0, salt: *salt },
        slots: Vec::new(),
    };
    *vault.shared.slot_key(pin, &file).expect("valid PIN and KDF parameters")
}

#[cfg(feature = "fuzzing")]
pub(crate) fn seal_file_for(
    device_secret: Option<[u8; 32]>,
    kdf: KdfParams,
    max_attempts: u32,
    failed_attempts: u32,
    salt: [u8; 32],
    slots: &[Option<([u8; 32], Vec<u8>)>; SLOT_COUNT],
    v2: Option<&crate::fuzzing::V2Trailer>,
) -> Vec<u8> {
    let storage = Arc::new(crate::MemoryStorage::new());
    let vault = Vault::new(
        storage.clone(),
        VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let mut file = VaultFile {
        wraps: None,
        session_rotations: 0,
        header: crate::format::Header { kdf, max_attempts, failed_attempts, salt },
        slots: vec![vec![0u8; crate::format::SLOT_LEN]; SLOT_COUNT],
    };
    // The format is part of what a slot authenticates, so it comes first.
    if let Some(v2) = v2 {
        file.init_wraps();
        file.session_rotations = v2.session_rotations;
    }
    for (i, slot) in slots.iter().enumerate() {
        match slot {
            Some((key, pt)) => file.write_plaintext(i, key, pt),
            None => file.randomize_slot(i),
        }
        if let Some((pin, data)) = v2.and_then(|v2| v2.envelopes[i]) {
            file.bind_pin(i, &Zeroizing::new(pin), &Zeroizing::new(data));
        }
    }
    let g = vault.shared.guard().expect("memory storage");
    vault.shared.store(&g, &file).expect("memory storage");
    storage.snapshot().expect("just stored")
}

#[cfg(feature = "insecure-test-rng")]
pub(crate) fn tamper_slot_for(file: &[u8], device_secret: Option<[u8; 32]>, pin: &[u8], prefix: &[u8]) -> Vec<u8> {
    assert!(prefix.len() <= crate::format::SLOT_PLAINTEXT_LEN);
    let storage = Arc::new(crate::MemoryStorage::new());
    storage.replace(Some(file.to_vec()));
    let vault = Vault::new(
        storage.clone(),
        VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true },
    );
    let mut f = vault.shared.load().expect("a valid vault file");
    let key = vault.shared.slot_key(pin, &f).expect("valid PIN and KDF parameters");
    // On v2 the PIN key opens the envelope; on v1 `resolve` returns the PIN key itself.
    let (index, key) = (0..SLOT_COUNT)
        .find_map(|i| f.resolve(i, &key).filter(|k| f.try_open(i, k).is_some()).map(|k| (i, k)))
        .expect("the PIN opens a slot");
    let mut pt = Zeroizing::new(vec![0u8; crate::format::SLOT_PLAINTEXT_LEN]);
    pt[..prefix.len()].copy_from_slice(prefix);
    f.write_plaintext(index, &key, &pt);
    let g = vault.shared.guard().expect("memory storage");
    vault.shared.store(&g, &f).expect("memory storage");
    storage.snapshot().expect("just stored")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStorage;

    /// A planted file (no device secret, so anyone can seal one) whose header asks for more Argon2id work than the
    /// bounds allow fails as `Corrupt` before any KDF work and without allocating its memory (SPEC §4).
    #[test]
    fn planted_heavy_kdf_header_is_corrupt_before_any_kdf_work() {
        let storage = Arc::new(MemoryStorage::new());
        let vault = Vault::new(
            storage.clone(),
            VaultOptions {
                device_secret: None,
                min_unlock_duration: Duration::ZERO,
                allow_without_device_secret: true,
            },
        );
        let heavy = [
            KdfParams { m_cost_kib: 1024 * 1024, t_cost: 64, p_cost: 16 }, // the bounds before the fix
            KdfParams { m_cost_kib: KdfParams::MAX_M_COST_KIB + 1, t_cost: 1, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: KdfParams::MAX_T_COST + 1, p_cost: 1 },
            KdfParams { m_cost_kib: 64 * 1024, t_cost: 1, p_cost: KdfParams::MAX_P_COST + 1 },
        ];
        for kdf in heavy {
            let mut file = VaultFile {
                wraps: None,
                session_rotations: 0,
                header: crate::format::Header { kdf, max_attempts: 0, failed_attempts: 0, salt: [7; 32] },
                slots: vec![vec![0u8; crate::format::SLOT_LEN]; SLOT_COUNT],
            };
            for i in 0..SLOT_COUNT {
                file.randomize_slot(i);
            }
            write(&vault, &file); // `store` does not validate: this is the attacker's file
            let planted = storage.snapshot();
            let start = Instant::now();
            assert!(matches!(vault.unlock(b"123456"), Err(Error::Corrupt)), "{kdf:?}");
            assert!(matches!(vault.open_admin(b"123456"), Err(Error::Corrupt)), "{kdf:?}");
            assert!(start.elapsed() < Duration::from_millis(200), "{kdf:?} ran Argon2id");
            assert_eq!(storage.snapshot(), planted, "a file that does not parse is not written");
        }
    }

    #[test]
    fn migration_changes_every_slot() {
        let options = || VaultOptions {
            device_secret: Some([7; 32]),
            min_unlock_duration: Duration::ZERO,
            allow_without_device_secret: false,
        };
        let vault = Vault::new(MemoryStorage::new(), options());
        let kdf = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let profile = |s: &str| Profile::new(s.as_bytes().to_vec(), vec![]);
        let mut admin = vault.create(CreateOptions { kdf, max_attempts: 0 }, b"123456", profile("real")).unwrap();
        admin.add_decoy(b"654321", profile("decoy")).unwrap();
        let before = vault.shared.load().unwrap().slots;
        admin.session_mut().upgrade_to_v2().unwrap();
        let after = vault.shared.load().unwrap().slots;
        for i in 0..SLOT_COUNT {
            assert_ne!(before[i], after[i], "slot {i}");
        }
    }

    /// A migration trusts the directory, so one that the file contradicts stops it before anything is written.
    #[test]
    fn migration_refuses_a_directory_the_file_contradicts() {
        let options =
            VaultOptions { device_secret: Some([7; 32]), min_unlock_duration: Duration::ZERO, ..Default::default() };
        let storage = Arc::new(MemoryStorage::new());
        let vault = Vault::new(storage.clone(), options);
        let kdf = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let profile = |s: &str| Profile::new(s.as_bytes().to_vec(), vec![]);
        let mut admin = vault.create(CreateOptions { kdf, max_attempts: 0 }, b"123456", profile("real")).unwrap();
        admin.add_decoy(b"654321", profile("decoy")).unwrap();
        // The slot itself is intact, but the directory calls it a panic PIN.
        let (own, key) = (admin.session.index as usize, admin.session.key.clone());
        let mut file = vault.shared.load().unwrap();
        let SlotContent::Primary { profile, mut dir } = file.read_slot(own, &key).unwrap() else { unreachable!() };
        dir[0].kind = SlotKind::Panic;
        file.write_slot(own, &key, &SlotContent::Primary { profile, dir }).unwrap();
        write(&vault, &file);
        let damaged = storage.snapshot();
        assert!(matches!(admin.session_mut().upgrade_to_v2(), Err(Error::Corrupt)));
        assert_eq!(storage.snapshot(), damaged);
    }

    #[test]
    fn create_refuses_kdf_above_the_bounds() {
        let vault = Vault::new(MemoryStorage::new(), VaultOptions::default());
        let kdf = KdfParams { m_cost_kib: KdfParams::MAX_M_COST_KIB + 1, t_cost: 1, p_cost: 1 };
        let profile = Profile::new(b"s".to_vec(), vec![]);
        let r = vault.create(CreateOptions { kdf, max_attempts: 0 }, b"123456", profile);
        assert!(matches!(r, Err(Error::InvalidArgument(_))));
        assert!(!vault.is_initialized().unwrap());
    }

    const PRIMARY: &[u8] = b"482915";
    const DECOY: &[u8] = b"137900";
    const PANIC: &[u8] = b"000000";

    fn write(vault: &Vault, file: &VaultFile) {
        let g = vault.shared.guard().unwrap();
        vault.shared.store(&g, file).unwrap();
    }

    fn options(device_secret: Option<[u8; 32]>) -> VaultOptions {
        VaultOptions { device_secret, min_unlock_duration: Duration::ZERO, allow_without_device_secret: false }
    }

    fn profile(s: &[u8]) -> Profile {
        Profile::new(s, vec![])
    }

    /// Primary, one decoy and a panic PIN that opens it, with the slots of the last two.
    fn populated() -> (Vault, Admin, usize, usize) {
        let vault = Vault::new(MemoryStorage::new(), options(Some([7; 32])));
        let kdf = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let mut admin = vault.create(CreateOptions { kdf, max_attempts: 0 }, PRIMARY, profile(b"real")).unwrap();
        let decoy = admin.add_decoy(DECOY, profile(b"decoy")).unwrap();
        let panic = admin.add_panic(PANIC, decoy, &[]).unwrap();
        (vault, admin, decoy.0 as usize, panic.0 as usize)
    }

    /// The main PIN can be changed although another slot is damaged; every other management call checks the directory
    /// and refuses. The directory is carried over, so nothing is repaired or lost on the way.
    #[test]
    fn the_primary_pin_can_change_while_another_slot_is_damaged() {
        let (vault, mut admin, decoy, _) = populated();
        let mut file = vault.shared.load().unwrap();
        file.randomize_slot(decoy);
        write(&vault, &file);

        assert!(matches!(admin.profiles(), Err(Error::Corrupt)));
        assert!(matches!(admin.set_max_attempts(3), Err(Error::Corrupt)));
        assert!(matches!(admin.add_decoy(b"555555", profile(b"x")), Err(Error::Corrupt)));
        assert!(matches!(admin.change_pin(PinTarget::Profile(ProfileId(decoy as u8)), b"555555"), Err(Error::Corrupt)));
        admin.change_pin(PinTarget::Primary, b"777777").unwrap();
        assert_eq!(vault.unlock(b"777777").unwrap().secret(), b"real");
        assert!(matches!(vault.unlock(PRIMARY), Err(Error::InvalidPin)));
        let (i, key) = (admin.session.index as usize, &admin.session.key);
        let SlotContent::Primary { dir, .. } = vault.shared.load().unwrap().read_slot(i, key).unwrap() else {
            panic!("not a primary slot");
        };
        assert_eq!(dir.len(), 2);
    }

    /// A vault made with an all-zero device secret, before that was refused, still opens and can be managed, but gets no
    /// further decoy or panic PIN unless the app opted out of the device secret.
    #[test]
    fn a_vault_with_an_all_zero_secret_stays_readable() {
        let storage = Arc::new(MemoryStorage::new());
        let mut old = Vault::new(storage.clone(), options(Some([0; 32])));
        Arc::get_mut(&mut old.shared).unwrap().zero_secret = false;
        let kdf = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        old.create(CreateOptions { kdf, max_attempts: 0 }, PRIMARY, profile(b"real")).unwrap();

        let mut admin = Vault::new(storage.clone(), options(Some([0; 32]))).open_admin(PRIMARY).unwrap();
        assert_eq!(admin.session().secret(), b"real");
        assert!(matches!(admin.add_decoy(DECOY, profile(b"decoy")), Err(Error::InvalidArgument(_))));
        assert!(matches!(admin.add_panic(PANIC, ProfileId(0), &[]), Err(Error::InvalidArgument(_))));
        let allowed = VaultOptions { allow_without_device_secret: true, ..options(Some([0; 32])) };
        let mut admin = Vault::new(storage, allowed).open_admin(PRIMARY).unwrap();
        admin.add_decoy(DECOY, profile(b"decoy")).unwrap();
    }

    #[test]
    fn the_minimum_unlock_time_has_an_upper_limit() {
        let effective = |min_unlock_duration| {
            Vault::new(MemoryStorage::new(), VaultOptions { min_unlock_duration, ..Default::default() })
                .shared
                .min_unlock
        };
        for kept in [Duration::ZERO, Duration::from_millis(750), Duration::from_secs(10), Duration::from_secs(30)] {
            assert_eq!(effective(kept), kept);
        }
        assert_eq!(effective(Duration::from_secs(750)), Duration::from_secs(30)); // 750 ms passed as seconds
        assert_eq!(effective(Duration::MAX), Duration::from_secs(30));
    }

    /// Every attempt runs Argon2id once and tries every slot, whichever one matches (SPEC §5 steps 3 and 4). A panic
    /// PIN opens one more: the decoy it leads to.
    #[test]
    fn every_outcome_does_the_same_cryptographic_work() {
        const OUTER: usize = 1;
        for _ in 0..8 {
            let (vault, _, _, _) = populated(); // the slots are random, so repeat
            for (pin, extra) in [(PRIMARY, 0), (DECOY, 0), (b"999999", 0), (PANIC, 1)] {
                crypto::work::take();
                let _ = vault.unlock(pin);
                assert_eq!(crypto::work::take(), (1, OUTER + SLOT_COUNT + extra), "{pin:?}");
            }
        }
        let (vault, _, decoy, _) = populated();
        let file = vault.shared.load().unwrap();
        for key in [vault.shared.slot_key(DECOY, &file).unwrap(), crypto::random_key()] {
            crypto::work::take();
            assert_eq!(file.any_opens(&key), file.try_open(decoy, &key).is_some());
            assert_eq!(crypto::work::take().1, SLOT_COUNT + 1, "the comparison with the PINs in use stops early");
        }
    }

    /// If a crafted file has two slots for one PIN, the lowest index wins (SPEC §5 step 4).
    #[test]
    fn the_lowest_matching_slot_wins() {
        let (vault, _, _, _) = populated();
        let mut file = vault.shared.load().unwrap();
        let key = vault.shared.slot_key(b"555555", &file).unwrap();
        for i in 0..SLOT_COUNT {
            let profile = StoredProfile {
                storage_key: crypto::random_key(),
                secret: Zeroizing::new(vec![i as u8]),
                settings: Zeroizing::new(vec![]),
            };
            file.write_slot(i, &key, &SlotContent::Decoy { profile }).unwrap();
        }
        write(&vault, &file);
        assert_eq!(vault.unlock(b"555555").unwrap().secret(), &[0]);
    }

    /// SPEC §5 step 6: a slot that does not decode keeps the attempt counted; a panic PIN whose decoy is gone gives it
    /// back, like any panic, and still wipes.
    #[test]
    fn damaged_slots_and_the_attempt_counter() {
        let (vault, _, decoy, _) = populated();
        let mut file = vault.shared.load().unwrap();
        file.header.failed_attempts = 5;
        let key = vault.shared.slot_key(DECOY, &file).unwrap();
        let mut pt = Zeroizing::new(vec![0u8; crate::format::SLOT_PLAINTEXT_LEN]);
        pt[0] = SlotKind::Decoy as u8; // a decoy without a body
        file.write_plaintext(decoy, &key, &pt);
        write(&vault, &file);

        assert!(matches!(vault.unlock(DECOY), Err(Error::Corrupt)));
        assert_eq!(vault.shared.load().unwrap().header.failed_attempts, 6);
        assert!(matches!(vault.unlock(PANIC), Err(Error::Corrupt)));
        assert_eq!(vault.shared.load().unwrap().header.failed_attempts, 6);
        assert!(matches!(vault.unlock(PRIMARY), Err(Error::InvalidPin)), "the panic did not wipe");
    }

    /// A panic re-encrypts the decoy it opens, as an ordinary unlock of that decoy does (SPEC §5 step 6). A wipe
    /// list that names the panic slot itself or its decoy does not destroy them.
    #[test]
    fn a_panic_reseals_its_decoy_and_spares_it_and_itself() {
        let (vault, admin, decoy, panic) = populated();
        let primary = admin.session.index;
        let mut file = vault.shared.load().unwrap();
        let key = vault.shared.slot_key(PANIC, &file).unwrap();
        let SlotContent::Panic { decoy_index, decoy_key, .. } = file.read_slot(panic, &key).unwrap() else {
            panic!("not a panic slot");
        };
        let wipe = vec![primary, panic as u8, decoy as u8];
        file.write_slot(panic, &key, &SlotContent::Panic { decoy_index, decoy_key, wipe }).unwrap();
        write(&vault, &file);

        for _ in 0..2 {
            assert_eq!(vault.unlock(PANIC).unwrap().secret(), b"decoy");
            let after = vault.shared.load().unwrap();
            assert_ne!(after.slots[decoy], file.slots[decoy], "the decoy kept its old ciphertext");
            file = after;
        }
        assert_eq!(vault.unlock(DECOY).unwrap().secret(), b"decoy");
        assert!(matches!(vault.unlock(PRIMARY), Err(Error::InvalidPin)));
    }

    /// Storage whose bytes another program replaces between two loads of one call.
    #[derive(Default)]
    struct Replaced {
        now: MemoryStorage,
        /// Loads still to serve before `next` takes over.
        next: Mutex<Option<(usize, Vec<u8>)>>,
    }

    impl Storage for Replaced {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            let mut next = self.next.lock().unwrap();
            match next.take() {
                Some((0, bytes)) => self.now.replace(Some(bytes)),
                Some((n, bytes)) => *next = Some((n - 1, bytes)),
                None => {}
            }
            self.now.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.now.store(bytes)
        }
    }

    /// Argon2id for a new PIN runs without the storage lock. If the file is meanwhile replaced by its v1 copy, or by one
    /// with other KDF parameters or another salt, the key does not fit it: nothing is written and the old PIN stays.
    #[test]
    fn a_file_replaced_during_a_pin_change_is_not_written() {
        let storage = Arc::new(Replaced::default());
        let vault = Vault::new(storage.clone(), options(Some([7; 32])));
        let kdf = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let mut admin = vault.create(CreateOptions { kdf, max_attempts: 0 }, PRIMARY, profile(b"real")).unwrap();
        let v1 = storage.now.snapshot().unwrap();
        admin.session_mut().upgrade_to_v2().unwrap();
        let v2 = storage.now.snapshot().unwrap();
        let (own, key) = (admin.session.index as usize, admin.session.key.clone());
        let changed = |change: fn(&mut VaultFile)| {
            // Sealed again under the changed header, so that only the comparison of the parameters can refuse it.
            let mut file = vault.shared.load().unwrap();
            let content = file.read_slot(own, &key).unwrap();
            change(&mut file);
            file.write_slot(own, &key, &content).unwrap();
            write(&vault, &file);
            let bytes = storage.now.snapshot().unwrap();
            storage.now.replace(Some(v2.clone()));
            bytes
        };
        let other_kdf = changed(|f| f.header.kdf.t_cost = 2);
        let other_salt = changed(|f| f.header.salt[0] ^= 1);

        for (replacement, old_version) in [(v1, true), (other_kdf, false), (other_salt, false)] {
            storage.now.replace(Some(v2.clone()));
            *storage.next.lock().unwrap() = Some((1, replacement.clone()));
            let e = admin.session_mut().change_pin(b"777777").unwrap_err();
            assert!(
                if old_version { matches!(e, Error::InvalidArgument(_)) } else { matches!(e, Error::Corrupt) },
                "{e}"
            );
            assert_eq!(storage.now.snapshot().unwrap(), replacement, "written after the replacement");
        }
        storage.now.replace(Some(v2));
        assert_eq!(vault.unlock(PRIMARY).unwrap().secret(), b"real");
    }

    /// A migration gives every slot a new key. A panic PIN that holds another key than the directory's for its decoy
    /// could not be carried over: it would wipe and then open nothing.
    #[test]
    fn migration_refuses_a_panic_pin_with_a_wrong_decoy_key() {
        let (vault, mut admin, _, panic) = populated();
        let mut file = vault.shared.load().unwrap();
        let key = vault.shared.slot_key(PANIC, &file).unwrap();
        let SlotContent::Panic { decoy_index, wipe, .. } = file.read_slot(panic, &key).unwrap() else { unreachable!() };
        let forged = SlotContent::Panic { decoy_index, decoy_key: crypto::random_key(), wipe };
        file.write_slot(panic, &key, &forged).unwrap();
        write(&vault, &file);
        assert!(matches!(admin.session_mut().upgrade_to_v2(), Err(Error::Corrupt)));
        assert!(vault.shared.load().unwrap().wraps.is_none());
        assert_eq!(vault.unlock(PRIMARY).unwrap().secret(), b"real");
    }

    /// A slot re-sealed as another kind under the same key, on v1 and v2: open handles neither manage nor save, and the
    /// file stays as it was.
    #[test]
    fn handles_refuse_a_slot_that_changed_its_kind() {
        for v2 in [false, true] {
            let (vault, mut admin, _, _) = populated();
            if v2 {
                admin.session_mut().upgrade_to_v2().unwrap();
            }
            let mut decoy = vault.unlock(DECOY).unwrap();
            let mut file = vault.shared.load().unwrap();
            let forged = SlotContent::Panic { decoy_index: 0, decoy_key: crypto::random_key(), wipe: vec![] };
            file.write_slot(decoy.index as usize, &decoy.key, &forged).unwrap();
            let (own, key) = (admin.session.index as usize, admin.session.key.clone());
            let SlotContent::Primary { profile: real, .. } = file.read_slot(own, &key).unwrap() else { unreachable!() };
            file.write_slot(own, &key, &SlotContent::Decoy { profile: real }).unwrap();
            write(&vault, &file);
            let slots = vault.shared.load().unwrap().slots;

            assert!(matches!(decoy.save(profile(b"new")), Err(Error::Corrupt)), "v2: {v2}");
            assert!(matches!(admin.profiles(), Err(Error::Corrupt)), "v2: {v2}");
            assert!(matches!(admin.set_max_attempts(3), Err(Error::Corrupt)), "v2: {v2}");
            assert!(matches!(admin.change_pin(PinTarget::Primary, b"777777"), Err(Error::Corrupt)), "v2: {v2}");
            assert!(vault.shared.load().unwrap().slots == slots, "v2: {v2}: something was written");
        }
    }

    /// A panic slot that no longer authenticates cannot be told from any other, so its PIN wipes nothing (docs/API.md,
    /// "Errors"): on v1 it is a wrong PIN, on v2 its envelope shows the damage.
    #[test]
    fn a_panic_slot_that_does_not_authenticate_wipes_nothing() {
        for v2 in [false, true] {
            let (vault, mut admin, _, panic) = populated();
            if v2 {
                admin.session_mut().upgrade_to_v2().unwrap();
            }
            let mut file = vault.shared.load().unwrap();
            file.slots[panic][100] ^= 1;
            write(&vault, &file);
            let e = vault.unlock(PANIC).err().unwrap();
            assert!(if v2 { matches!(e, Error::Corrupt) } else { matches!(e, Error::InvalidPin) }, "v2: {v2}: {e}");
            assert_eq!(vault.unlock(PRIMARY).unwrap().secret(), b"real", "v2: {v2}");
            assert_eq!(vault.unlock(DECOY).unwrap().secret(), b"decoy", "v2: {v2}");
        }
    }

    /// One slot of a crafted v2 file. Data keys and PINs are numbers from 0 to 3, so that envelopes, directories and
    /// panic slots often point at each other, rightly or wrongly.
    #[derive(Clone, Debug)]
    struct CraftedSlot {
        /// 0: random bytes, 1 to 3: a slot of that kind, 4: `raw` as the plaintext.
        kind: u8,
        raw: Vec<u8>,
        /// The PIN and the data key in the envelope; the slot itself is sealed under the key with its own number.
        envelope: Option<(u8, u8)>,
        dir: Vec<(u8, bool, u8)>,
        decoy: (u8, u8),
        wipe: Vec<u8>,
        damaged: bool,
    }

    mod crafted_v2 {
        use super::*;
        use proptest::prelude::*;

        fn slot() -> impl Strategy<Value = CraftedSlot> {
            (
                0..5u8,
                proptest::collection::vec(prop_oneof![0..5u8, any::<u8>()], 0..120),
                proptest::option::weighted(0.9, (0..4u8, 0..4u8)),
                proptest::collection::vec((0..4u8, any::<bool>(), 0..4u8), 0..4),
                (0..4u8, 0..4u8),
                proptest::sample::subsequence(vec![0u8, 1, 2, 3], 0..=4),
                proptest::bool::weighted(0.1),
            )
                .prop_map(|(kind, raw, envelope, dir, decoy, wipe, damaged)| CraftedSlot {
                    kind,
                    raw,
                    envelope,
                    dir,
                    decoy,
                    wipe,
                    damaged,
                })
        }

        fn plaintext(i: usize, slot: &CraftedSlot, keys: &[Key; SLOT_COUNT]) -> Zeroizing<Vec<u8>> {
            let key = |k: u8| keys[k as usize].clone();
            let profile = || StoredProfile {
                storage_key: Zeroizing::new([i as u8; 32]),
                secret: Zeroizing::new(vec![i as u8]),
                settings: Zeroizing::new(vec![]),
            };
            let content = match slot.kind {
                1 => SlotContent::Primary {
                    profile: profile(),
                    dir: slot
                        .dir
                        .iter()
                        .map(|&(index, panic, k)| DirEntry {
                            index,
                            kind: if panic { SlotKind::Panic } else { SlotKind::Decoy },
                            key: key(k),
                        })
                        .collect(),
                },
                2 => SlotContent::Decoy { profile: profile() },
                3 => SlotContent::Panic {
                    decoy_index: slot.decoy.0,
                    decoy_key: key(slot.decoy.1),
                    wipe: slot.wipe.clone(),
                },
                _ => {
                    let mut pt = Zeroizing::new(vec![0; crate::format::SLOT_PLAINTEXT_LEN]);
                    pt[..slot.raw.len()].copy_from_slice(&slot.raw);
                    return pt;
                }
            };
            content.encode().unwrap()
        }

        fn pin(n: u8) -> [u8; 6] {
            [b'1' + n; 6]
        }

        /// The file the library would have written: a primary, its decoy, a panic PIN for it and a free slot, PIN and data
        /// key `i` for slot `i`.
        fn intact() -> [CraftedSlot; SLOT_COUNT] {
            let slot = |i: u8| CraftedSlot {
                kind: (i + 1) % 4,
                raw: vec![],
                envelope: (i < 3).then_some((i, i)),
                dir: vec![(1, false, 1), (2, true, 2)],
                decoy: (1, 1),
                wipe: vec![0],
                damaged: false,
            };
            [slot(0), slot(1), slot(2), slot(3)]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(192))]

            /// Whoever can seal the outer layer controls everything in a v2 file. Calls on such a file never panic, keep
            /// its size and version, count attempts and session PIN changes by the rules, and never let two slots answer
            /// to one PIN unless the file already did.
            #[test]
            fn calls_on_a_crafted_v2_file_keep_the_rules(
                forged in proptest::collection::vec((0..SLOT_COUNT, slot()), 0..=SLOT_COUNT),
                rotations in prop_oneof![0..7u32, Just(u32::MAX)],
                max_attempts in 0..4u32,
                failed_attempts in prop_oneof![0..4u32, Just(u32::MAX)],
                managed in any::<bool>(),
                calls in proptest::collection::vec((0..11u8, 0..5u8, 0..5u8, 0..5u8), 1..20),
            ) {
                let mut slots = intact();
                for (i, slot) in forged {
                    slots[i] = slot;
                }
                let storage = Arc::new(MemoryStorage::new());
                let vault = Vault::new(storage.clone(), options(Some([7; 32])));
                let mut file = VaultFile {
                    wraps: None,
                    session_rotations: 0,
                    header: crate::format::Header {
                        kdf: KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 },
                        max_attempts,
                        failed_attempts,
                        salt: [3; 32],
                    },
                    slots: vec![vec![0; crate::format::SLOT_LEN]; SLOT_COUNT],
                };
                file.init_wraps();
                file.session_rotations = rotations;
                // One Argon2id per PIN is enough: the salt never changes.
                let pin_keys: [Key; 5] = std::array::from_fn(|n| vault.shared.slot_key(&pin(n as u8), &file).unwrap());
                let keys: [Key; SLOT_COUNT] = std::array::from_fn(|_| crypto::random_key());
                for (i, slot) in slots.iter().enumerate() {
                    file.randomize_slot(i);
                    if slot.kind != 0 {
                        file.write_plaintext(i, &keys[i], &plaintext(i, slot, &keys));
                    }
                    if let Some((p, data)) = slot.envelope {
                        file.bind_pin(i, &pin_keys[p as usize], &keys[data as usize]);
                    }
                    if slot.damaged {
                        file.slots[i][100] ^= 1;
                    }
                }
                write(&vault, &file);
                let shared_pin = |f: &VaultFile| {
                    pin_keys.iter().any(|k| (0..SLOT_COUNT).filter(|&i| f.resolve(i, k).is_some()).count() > 1)
                };

                let mut session = None;
                let mut admin = managed.then(|| vault.open_admin(&pin(0)).ok()).flatten();
                for (call, p, x, y) in calls {
                    let before = vault.shared.load().unwrap();
                    let (pin, id) = (&pin(p), ProfileId(x));
                    let mut session_changes = 0;
                    match (call, &mut session, &mut admin) {
                        (0..=2, ..) => match vault.unlock(pin) {
                            Ok(s) => session = Some(s),
                            Err(Error::InvalidPin) => prop_assert_eq!(
                                vault.shared.load().unwrap().header.failed_attempts,
                                before.header.failed_attempts.saturating_add(1)
                            ),
                            Err(e) => prop_assert!(matches!(e, Error::Corrupt), "{}", e),
                        },
                        (3 | 4, ..) => admin = vault.open_admin(pin).ok().or(admin),
                        (5, Some(s), _) => {
                            let own = before.read_slot(s.index as usize, &s.key);
                            let primary = own.is_ok_and(|c| c.kind() == SlotKind::Primary);
                            let tried = s.own_rotations;
                            if matches!(s.change_pin(pin), Ok(()) | Err(Error::PinInUse)) {
                                if primary {
                                    prop_assert!(tried < MAX_SESSION_ROTATIONS && s.own_rotations == tried + 1);
                                } else {
                                    prop_assert!(before.session_rotations < MAX_SESSION_ROTATIONS);
                                    session_changes = 1;
                                }
                            }
                        }
                        (6, Some(s), _) => drop(s.save(profile(&[x]))),
                        (7, _, Some(a)) => drop(a.add_decoy(pin, profile(&[x]))),
                        (8, _, Some(a)) => drop(a.add_panic(pin, id, &[ProfileId(y)])),
                        (9, _, Some(a)) => {
                            let target = if y == 0 { PinTarget::Primary } else { PinTarget::Profile(id) };
                            drop(a.change_pin(target, pin));
                        }
                        (10, _, Some(a)) => {
                            drop((a.profiles(), a.read_decoy(id), a.update_decoy(ProfileId(y), profile(b"new"))));
                            drop((a.remove(id), a.session_mut().upgrade_to_v2()));
                        }
                        _ => {}
                    }
                    let stored = storage.snapshot().unwrap();
                    prop_assert_eq!((stored[0], stored.len()), (2, V2_FILE_LEN));
                    let after = vault.shared.load().unwrap();
                    // Only an attempt may reset the count, and only a decoy or panic session's PIN change adds to it.
                    prop_assert!(
                        after.session_rotations == before.session_rotations.wrapping_add(session_changes)
                            || (call < 5 && after.session_rotations == 0)
                    );
                    if call >= 5 {
                        prop_assert_eq!(after.header.failed_attempts, before.header.failed_attempts);
                    }
                    prop_assert!(shared_pin(&before) || !shared_pin(&after), "call {} gave two slots one PIN", call);
                }
            }
        }
    }
}
