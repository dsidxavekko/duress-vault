//! On-disk formats v1 and v2 (see `docs/SPEC.md`, sections 2–3).

use zeroize::Zeroizing;

use crate::crypto::{self, Key};
use crate::error::{Error, Result};

pub const VERSION: u8 = 0x01;
/// Version bytes read as "written by a newer version of the library" rather than as damage. Versions count up by one,
/// so a small range is enough, and random damage rarely lands in it.
/// Versions 1 and 2 are known here.
pub const NEWER_VERSIONS: std::ops::RangeInclusive<u8> = 0x03..=0x0f;
pub const SLOT_COUNT: usize = 4;
pub const SLOT_PLAINTEXT_LEN: usize = 4096;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const SLOT_LEN: usize = NONCE_LEN + SLOT_PLAINTEXT_LEN + TAG_LEN;
pub const HEADER_LEN: usize = 4 * 5 + 32;
pub const INNER_LEN: usize = HEADER_LEN + SLOT_COUNT * SLOT_LEN;
pub const FILE_LEN: usize = 1 + NONCE_LEN + INNER_LEN + TAG_LEN;

const WRAP_LEN: usize = NONCE_LEN + 32 + TAG_LEN;
const ROTATIONS_LEN: usize = 4;
/// What v2 appends to the v1 inner file: the PIN envelopes and the rotation count.
const V2_TRAILER_LEN: usize = SLOT_COUNT * WRAP_LEN + ROTATIONS_LEN;
pub const V2_INNER_LEN: usize = INNER_LEN + V2_TRAILER_LEN;
pub const V2_FILE_LEN: usize = FILE_LEN + V2_TRAILER_LEN;
/// PIN changes that [`crate::Session::change_pin`] allows: to all decoy and panic sessions together between two unlocks
/// of the primary profile, and to each primary session (SPEC, "Experimental v2").
pub const MAX_SESSION_ROTATIONS: u32 = 5;
const KEY_LEN: usize = 32;
const SLOT_HEADER_LEN: usize = 1 + 4;
const DIR_ENTRY_LEN: usize = 1 + 1 + KEY_LEN;
const MAX_DIR_LEN: usize = 1 + (SLOT_COUNT - 1) * DIR_ENTRY_LEN;
const PROFILE_FIXED_LEN: usize = KEY_LEN + 4 + 4;

/// Maximum `secret.len() + settings.len()` of one profile. Identical for every profile kind, so a
/// decoy can hold exactly what the real profile can.
pub const MAX_PROFILE_DATA_LEN: usize = SLOT_PLAINTEXT_LEN - SLOT_HEADER_LEN - PROFILE_FIXED_LEN - MAX_DIR_LEN;

const SLOT_AAD_LABEL: &[u8] = b"duress/v1/slot";

/// Argon2id cost parameters, stored in the vault header.
///
/// The only lower bound is Argon2id's own (`m_cost_kib >= 8 * p_cost`), which suits tests and protects nothing. An
/// application should keep the default unless it measured its slowest supported phone (`docs/API.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 1 lane.
    fn default() -> Self {
        Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 }
    }
}

impl KdfParams {
    /// Upper bounds stop a crafted header from making unlock allocate more memory or run longer than a phone can
    /// afford (SPEC §4): at most 4× the default memory and about 11× its work, a few seconds on a budget phone.
    /// A file outside them is `Corrupt` before any Argon2id work.
    pub const MAX_M_COST_KIB: u32 = 256 * 1024;
    pub const MAX_T_COST: u32 = 8;
    pub const MAX_P_COST: u32 = 4;

    pub(crate) fn validate(&self) -> Result<()> {
        if self.t_cost < 1 || self.p_cost < 1 || u64::from(self.m_cost_kib) < 8 * u64::from(self.p_cost) {
            return Err(Error::InvalidArgument("KDF parameters are too low"));
        }
        if self.m_cost_kib > Self::MAX_M_COST_KIB || self.t_cost > Self::MAX_T_COST || self.p_cost > Self::MAX_P_COST {
            return Err(Error::InvalidArgument("KDF parameters are too high"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Header {
    pub kdf: KdfParams,
    pub max_attempts: u32,
    pub failed_attempts: u32,
    pub salt: [u8; 32],
}

/// The vault after removing the outer seal: header plus fixed-size slot ciphertexts.
#[derive(Clone)]
pub struct VaultFile {
    pub wraps: Option<Vec<Vec<u8>>>,
    /// PIN changes from decoy and panic sessions since the last primary unlock. Stored in v2 only; `0` in v1.
    pub session_rotations: u32,
    pub header: Header,
    pub slots: Vec<Vec<u8>>,
}

impl VaultFile {
    pub fn parse(inner: &[u8]) -> Result<Self> {
        if ![INNER_LEN, V2_INNER_LEN].contains(&inner.len()) {
            return Err(Error::Corrupt);
        }
        let mut r = Reader::new(&inner[..HEADER_LEN]);
        let kdf = KdfParams { m_cost_kib: r.u32()?, t_cost: r.u32()?, p_cost: r.u32()? };
        let max_attempts = r.u32()?;
        let failed_attempts = r.u32()?;
        let salt = r.array32()?;
        kdf.validate().map_err(|_| Error::Corrupt)?;
        let slots = inner[HEADER_LEN..INNER_LEN].as_chunks::<SLOT_LEN>().0.iter().map(|s| s.to_vec()).collect();
        let mut wraps = None;
        let mut session_rotations = 0;
        if inner.len() > INNER_LEN {
            let (envelopes, count) = inner[INNER_LEN..].split_at(SLOT_COUNT * WRAP_LEN);
            wraps = Some(envelopes.as_chunks::<WRAP_LEN>().0.iter().map(|w| w.to_vec()).collect());
            session_rotations = Reader::new(count).u32()?;
        }
        Ok(Self { wraps, session_rotations, header: Header { kdf, max_attempts, failed_attempts, salt }, slots })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.wraps.is_some() { V2_INNER_LEN } else { INNER_LEN });
        let h = &self.header;
        for v in [h.kdf.m_cost_kib, h.kdf.t_cost, h.kdf.p_cost, h.max_attempts, h.failed_attempts] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&h.salt);
        for s in &self.slots {
            debug_assert_eq!(s.len(), SLOT_LEN);
            out.extend_from_slice(s);
        }
        debug_assert_eq!(out.len(), INNER_LEN);
        if let Some(wraps) = &self.wraps {
            for wrap in wraps {
                out.extend_from_slice(wrap);
            }
            out.extend_from_slice(&self.session_rotations.to_le_bytes());
        }
        out
    }

    pub fn slot_aad(&self, index: usize) -> Vec<u8> {
        let h = &self.header;
        let mut aad = Vec::with_capacity(SLOT_AAD_LABEL.len() + 1 + 12 + 32);
        aad.extend_from_slice(if self.wraps.is_some() { b"duress/v2/slot" } else { SLOT_AAD_LABEL });
        aad.push(index as u8);
        for v in [h.kdf.m_cost_kib, h.kdf.t_cost, h.kdf.p_cost] {
            aad.extend_from_slice(&v.to_le_bytes());
        }
        aad.extend_from_slice(&h.salt);
        aad
    }

    /// Fills a slot with fresh random bytes (empty slot / wipe).
    pub fn randomize_slot(&mut self, index: usize) {
        crypto::random_bytes(&mut self.slots[index]);
        if let Some(wraps) = &mut self.wraps {
            crypto::random_bytes(&mut wraps[index]);
        }
    }

    pub fn init_wraps(&mut self) {
        let mut wraps = vec![vec![0; WRAP_LEN]; SLOT_COUNT];
        for w in &mut wraps {
            crypto::random_bytes(w);
        }
        self.wraps = Some(wraps);
        self.session_rotations = 0;
    }

    fn wrap_aad(&self, index: usize) -> Vec<u8> {
        let mut aad = self.slot_aad(index);
        aad.extend_from_slice(b"/pin-wrap");
        aad
    }

    pub fn bind_pin(&mut self, index: usize, pin: &Key, data: &Key) {
        let aad = self.wrap_aad(index);
        debug_assert!(self.wraps.is_some(), "bind_pin is for v2 files");
        if let Some(wraps) = &mut self.wraps {
            wraps[index] = crypto::seal(pin, &aad, data.as_ref());
        }
    }

    pub fn provision(&mut self, index: usize, pin: Key) -> Key {
        if self.wraps.is_none() {
            return pin;
        }
        let data = crypto::random_key();
        self.bind_pin(index, &pin, &data);
        data
    }

    pub fn resolve(&self, index: usize, pin: &[u8; 32]) -> Option<Key> {
        match &self.wraps {
            None => Some(Zeroizing::new(*pin)),
            Some(wraps) => {
                let plain = crypto::open(pin, &self.wrap_aad(index), &wraps[index])?;
                if plain.len() != 32 {
                    return None;
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&plain);
                Some(key)
            }
        }
    }

    pub fn binding(&self, index: usize) -> Option<Vec<u8>> {
        self.wraps.as_ref().map(|w| w[index].clone())
    }

    /// Tries to decrypt a slot; `None` if `key` does not open it.
    pub fn try_open(&self, index: usize, key: &[u8; 32]) -> Option<Zeroizing<Vec<u8>>> {
        crypto::open(key, &self.slot_aad(index), &self.slots[index])
    }

    /// Decrypts and decodes a slot that is expected to open with `key`.
    pub fn read_slot(&self, index: usize, key: &[u8; 32]) -> Result<SlotContent> {
        let pt = self.try_open(index, key).ok_or(Error::Corrupt)?;
        SlotContent::decode(&pt)
    }

    /// Re-encrypts a plaintext slot with a fresh nonce.
    pub fn write_plaintext(&mut self, index: usize, key: &[u8; 32], plaintext: &[u8]) {
        debug_assert_eq!(plaintext.len(), SLOT_PLAINTEXT_LEN);
        let aad = self.slot_aad(index);
        self.slots[index] = crypto::seal(key, &aad, plaintext);
    }

    pub fn write_slot(&mut self, index: usize, key: &[u8; 32], content: &SlotContent) -> Result<()> {
        let pt = content.encode()?;
        self.write_plaintext(index, key, &pt);
        Ok(())
    }

    /// Returns `true` if any slot opens with `key`. Always checks every slot.
    pub fn any_opens(&self, key: &[u8; 32]) -> bool {
        let mut found = false;
        for i in 0..SLOT_COUNT {
            found |=
                if self.wraps.is_some() { self.resolve(i, key).is_some() } else { self.try_open(i, key).is_some() };
        }
        found
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotKind {
    Primary = 1,
    Decoy = 2,
    Panic = 3,
}

impl SlotKind {
    fn from_u8(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Primary),
            2 => Ok(Self::Decoy),
            3 => Ok(Self::Panic),
            _ => Err(Error::Corrupt),
        }
    }
}

/// A profile as stored inside a slot.
#[derive(Clone)]
pub struct StoredProfile {
    pub storage_key: Key,
    pub secret: Zeroizing<Vec<u8>>,
    pub settings: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub struct DirEntry {
    pub index: u8,
    pub kind: SlotKind,
    pub key: Key,
}

#[derive(Clone)]
pub enum SlotContent {
    Primary { profile: StoredProfile, dir: Vec<DirEntry> },
    Decoy { profile: StoredProfile },
    Panic { decoy_index: u8, decoy_key: Key, wipe: Vec<u8> },
}

/// Redacted: shows only the kind and sizes, never keys or secrets.
impl std::fmt::Debug for SlotContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Primary { profile, dir } => write!(
                f,
                "Primary {{ secret: {}B, settings: {}B, dir: {:?} }}",
                profile.secret.len(),
                profile.settings.len(),
                dir.iter().map(|e| (e.index, e.kind)).collect::<Vec<_>>()
            ),
            Self::Decoy { profile } => {
                write!(f, "Decoy {{ secret: {}B, settings: {}B }}", profile.secret.len(), profile.settings.len())
            }
            Self::Panic { decoy_index, wipe, .. } => write!(f, "Panic {{ opens: {decoy_index}, wipe: {wipe:?} }}"),
        }
    }
}

impl SlotContent {
    pub fn kind(&self) -> SlotKind {
        match self {
            Self::Primary { .. } => SlotKind::Primary,
            Self::Decoy { .. } => SlotKind::Decoy,
            Self::Panic { .. } => SlotKind::Panic,
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut body = Zeroizing::new(Vec::with_capacity(SLOT_PLAINTEXT_LEN));
        match self {
            Self::Primary { profile, dir } => {
                encode_profile(&mut body, profile)?;
                if dir.len() > SLOT_COUNT - 1 {
                    return Err(Error::NoFreeSlot);
                }
                body.push(dir.len() as u8);
                for e in dir {
                    body.push(e.index);
                    body.push(e.kind as u8);
                    body.extend_from_slice(e.key.as_ref());
                }
            }
            Self::Decoy { profile } => encode_profile(&mut body, profile)?,
            Self::Panic { decoy_index, decoy_key, wipe } => {
                if wipe.len() > SLOT_COUNT {
                    return Err(Error::Corrupt);
                }
                body.push(*decoy_index);
                body.extend_from_slice(decoy_key.as_ref());
                body.push(wipe.len() as u8);
                body.extend_from_slice(wipe);
            }
        }
        debug_assert!(body.len() <= SLOT_PLAINTEXT_LEN - SLOT_HEADER_LEN);
        let mut out = Zeroizing::new(vec![0u8; SLOT_PLAINTEXT_LEN]);
        out[0] = self.kind() as u8;
        out[1..5].copy_from_slice(&(body.len() as u32).to_le_bytes());
        out[5..5 + body.len()].copy_from_slice(&body);
        Ok(out)
    }

    pub fn decode(pt: &[u8]) -> Result<Self> {
        if pt.len() != SLOT_PLAINTEXT_LEN {
            return Err(Error::Corrupt);
        }
        let kind = SlotKind::from_u8(pt[0])?;
        let body_len = u32::from_le_bytes(pt[1..5].try_into().unwrap()) as usize;
        if body_len > SLOT_PLAINTEXT_LEN - SLOT_HEADER_LEN {
            return Err(Error::Corrupt);
        }
        // The padding is zero (SPEC §3.1). Anything else would be re-sealed verbatim on every unlock and could carry
        // hidden data indefinitely.
        if pt[SLOT_HEADER_LEN + body_len..].iter().any(|&b| b != 0) {
            return Err(Error::Corrupt);
        }
        let mut r = Reader::new(&pt[5..5 + body_len]);
        let content = match kind {
            SlotKind::Primary => {
                let profile = decode_profile(&mut r)?;
                let n = r.u8()? as usize;
                if n > SLOT_COUNT - 1 {
                    return Err(Error::Corrupt);
                }
                // Room for every entry a directory can have: a push that reallocates would free the old block with the
                // other profiles' keys in it.
                let mut dir = Vec::with_capacity(SLOT_COUNT - 1);
                for _ in 0..n {
                    let index = r.index()?;
                    let kind = SlotKind::from_u8(r.u8()?)?;
                    if kind == SlotKind::Primary || dir.iter().any(|e: &DirEntry| e.index == index) {
                        return Err(Error::Corrupt);
                    }
                    dir.push(DirEntry { index, kind, key: r.key()? });
                }
                Self::Primary { profile, dir }
            }
            SlotKind::Decoy => Self::Decoy { profile: decode_profile(&mut r)? },
            SlotKind::Panic => {
                let decoy_index = r.index()?;
                let decoy_key = r.key()?;
                let n = r.u8()? as usize;
                if n > SLOT_COUNT {
                    return Err(Error::Corrupt);
                }
                let mut wipe = Vec::with_capacity(n);
                for _ in 0..n {
                    let w = r.index()?;
                    if wipe.contains(&w) {
                        return Err(Error::Corrupt);
                    }
                    wipe.push(w);
                }
                Self::Panic { decoy_index, decoy_key, wipe }
            }
        };
        r.finish()?;
        Ok(content)
    }
}

pub fn check_profile_size(secret_len: usize, settings_len: usize) -> Result<()> {
    if secret_len.saturating_add(settings_len) > MAX_PROFILE_DATA_LEN {
        return Err(Error::ProfileTooLarge { max: MAX_PROFILE_DATA_LEN });
    }
    Ok(())
}

fn encode_profile(out: &mut Vec<u8>, p: &StoredProfile) -> Result<()> {
    check_profile_size(p.secret.len(), p.settings.len())?;
    out.extend_from_slice(p.storage_key.as_ref());
    out.extend_from_slice(&(p.secret.len() as u32).to_le_bytes());
    out.extend_from_slice(&p.secret);
    out.extend_from_slice(&(p.settings.len() as u32).to_le_bytes());
    out.extend_from_slice(&p.settings);
    Ok(())
}

fn decode_profile(r: &mut Reader<'_>) -> Result<StoredProfile> {
    let storage_key = r.key()?;
    let n = r.u32()? as usize;
    let secret = Zeroizing::new(r.bytes(n)?.to_vec());
    let n = r.u32()? as usize;
    let settings = Zeroizing::new(r.bytes(n)?.to_vec());
    check_profile_size(secret.len(), settings.len()).map_err(|_| Error::Corrupt)?;
    Ok(StoredProfile { storage_key, secret, settings })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Corrupt)?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Corrupt)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }

    fn array32(&mut self) -> Result<[u8; 32]> {
        Ok(self.bytes(32)?.try_into().unwrap())
    }

    fn key(&mut self) -> Result<Key> {
        Ok(Zeroizing::new(self.array32()?))
    }

    fn index(&mut self) -> Result<u8> {
        let i = self.u8()?;
        if (i as usize) < SLOT_COUNT {
            Ok(i)
        } else {
            Err(Error::Corrupt)
        }
    }

    fn finish(&self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::Corrupt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key(b: u8) -> Key {
        Zeroizing::new([b; 32])
    }

    fn profile(secret: Vec<u8>, settings: Vec<u8>) -> StoredProfile {
        StoredProfile { storage_key: key(9), secret: Zeroizing::new(secret), settings: Zeroizing::new(settings) }
    }

    fn content() -> impl Strategy<Value = SlotContent> {
        let data = (0..=MAX_PROFILE_DATA_LEN).prop_flat_map(|n| {
            (
                proptest::collection::vec(any::<u8>(), n),
                proptest::collection::vec(any::<u8>(), 0..=MAX_PROFILE_DATA_LEN - n),
            )
        });
        // Directory and wipe indices are distinct (SPEC §3.1), in any order.
        let dir = proptest::collection::btree_map(
            0..SLOT_COUNT as u8,
            (prop_oneof![Just(SlotKind::Decoy), Just(SlotKind::Panic)], any::<u8>()),
            0..SLOT_COUNT,
        )
        .prop_map(|m| m.into_iter().map(|(index, (kind, k))| (index, kind, k)).collect::<Vec<_>>())
        .prop_shuffle();
        let wipe = proptest::collection::btree_set(0..SLOT_COUNT as u8, 0..=SLOT_COUNT)
            .prop_map(|s| s.into_iter().collect::<Vec<_>>())
            .prop_shuffle();
        prop_oneof![
            (data.clone(), dir).prop_map(|((s, t), dir)| SlotContent::Primary {
                profile: profile(s, t),
                dir: dir.into_iter().map(|(index, kind, k)| DirEntry { index, kind, key: key(k) }).collect(),
            }),
            data.prop_map(|(s, t)| SlotContent::Decoy { profile: profile(s, t) }),
            (0..SLOT_COUNT as u8, any::<u8>(), wipe).prop_map(|(decoy_index, k, wipe)| SlotContent::Panic {
                decoy_index,
                decoy_key: key(k),
                wipe
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Every encodable slot decodes back to the same bytes.
        #[test]
        fn encode_decode_round_trip(c in content()) {
            let pt = c.encode().unwrap();
            prop_assert_eq!(pt.len(), SLOT_PLAINTEXT_LEN);
            let back = SlotContent::decode(&pt).unwrap();
            prop_assert_eq!(&*back.encode().unwrap(), &*pt);
        }

        /// Arbitrary plaintext never panics; it either decodes or is `Corrupt`.
        #[test]
        fn decode_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), SLOT_PLAINTEXT_LEN)) {
            match SlotContent::decode(&bytes) {
                Ok(c) => { c.encode().unwrap(); }
                Err(e) => prop_assert!(matches!(e, Error::Corrupt)),
            }
        }

        /// Flipping bytes of a valid slot (as a buggy or hostile writer might) never panics, and anything that
        /// still decodes re-encodes cleanly.
        #[test]
        fn decode_mutated(c in content(), flips in proptest::collection::vec((0..64usize, any::<u8>()), 1..8)) {
            let mut pt = c.encode().unwrap().to_vec();
            for (pos, b) in flips {
                pt[pos] = b;
            }
            if let Ok(d) = SlotContent::decode(&pt) {
                d.encode().unwrap();
            }
        }

        /// A valid slot with any non-zero byte in its padding is `Corrupt`: the padding cannot carry data.
        #[test]
        fn dirty_padding_is_corrupt(c in content(), at in any::<prop::sample::Index>(), b in 1..=255u8) {
            let mut pt = c.encode().unwrap().to_vec();
            let body_end = SLOT_HEADER_LEN + u32::from_le_bytes(pt[1..5].try_into().unwrap()) as usize;
            prop_assume!(body_end < SLOT_PLAINTEXT_LEN);
            pt[body_end + at.index(SLOT_PLAINTEXT_LEN - body_end)] = b;
            prop_assert!(matches!(SlotContent::decode(&pt), Err(Error::Corrupt)));
        }

        /// Arbitrary inner files of either format never panic the parser.
        #[test]
        fn parse_arbitrary_inner(
            header in proptest::collection::vec(any::<u8>(), HEADER_LEN),
            valid_kdf in any::<bool>(),
            trailer in proptest::option::of(proptest::collection::vec(any::<u8>(), V2_TRAILER_LEN)),
        ) {
            let mut inner = header;
            if valid_kdf {
                // Random costs are nearly always out of bounds, and then nothing behind them is read.
                inner[..12].copy_from_slice(&[0, 0, 1, 0, 3, 0, 0, 0, 1, 0, 0, 0]);
            }
            inner.resize(INNER_LEN, 0);
            inner.extend(trailer.iter().flatten());
            match VaultFile::parse(&inner) {
                Ok(f) => {
                    prop_assert_eq!(f.wraps.is_some(), trailer.is_some());
                    prop_assert_eq!(f.to_bytes(), inner);
                }
                Err(_) => prop_assert!(!valid_kdf),
            }
        }
    }

    #[test]
    fn wrong_lengths_are_corrupt() {
        assert!(matches!(SlotContent::decode(&[0u8; 10]), Err(Error::Corrupt)));
        assert!(matches!(VaultFile::parse(&[0u8; 10]), Err(Error::Corrupt)));
        let mut pt = vec![0u8; SLOT_PLAINTEXT_LEN];
        pt[0] = 2;
        pt[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(SlotContent::decode(&pt), Err(Error::Corrupt)));
    }

    /// A directory or wipe list naming the same slot twice is `Corrupt` (SPEC §3.1).
    #[test]
    fn duplicate_indices_are_corrupt() {
        let entry = |index| DirEntry { index, kind: SlotKind::Decoy, key: key(1) };
        let dup_dir = SlotContent::Primary { profile: profile(vec![1], vec![]), dir: vec![entry(1), entry(1)] };
        assert!(matches!(SlotContent::decode(&dup_dir.encode().unwrap()), Err(Error::Corrupt)));
        let dup_wipe = SlotContent::Panic { decoy_index: 1, decoy_key: key(1), wipe: vec![0, 2, 0] };
        assert!(matches!(SlotContent::decode(&dup_wipe.encode().unwrap()), Err(Error::Corrupt)));
        let distinct = SlotContent::Panic { decoy_index: 1, decoy_key: key(1), wipe: vec![0, 2] };
        assert!(SlotContent::decode(&distinct.encode().unwrap()).is_ok());
    }

    /// More directory entries or wipe targets than a vault has slots are refused on writing and `Corrupt` on reading.
    #[test]
    fn oversized_lists_are_refused() {
        let entry = |index| DirEntry { index, kind: SlotKind::Decoy, key: key(1) };
        let full = |n: u8| SlotContent::Primary { profile: profile(vec![], vec![]), dir: (0..n).map(entry).collect() };
        assert!(matches!(full(SLOT_COUNT as u8).encode(), Err(Error::NoFreeSlot)));
        let panic = |wipe| SlotContent::Panic { decoy_index: 1, decoy_key: key(1), wipe };
        assert!(matches!(panic(vec![0; SLOT_COUNT + 1]).encode(), Err(Error::Corrupt)));

        // The count byte follows storage key and two empty lengths (primary), or index and key (panic).
        let mut pt = full(0).encode().unwrap();
        pt[SLOT_HEADER_LEN + 32 + 4 + 4] = SLOT_COUNT as u8;
        assert!(matches!(SlotContent::decode(&pt), Err(Error::Corrupt)));
        let mut pt = panic(vec![]).encode().unwrap();
        pt[SLOT_HEADER_LEN + 1 + 32] = SLOT_COUNT as u8 + 1;
        assert!(matches!(SlotContent::decode(&pt), Err(Error::Corrupt)));
    }

    /// The debug form ends up in logs and panic messages: sizes and slot numbers only.
    #[test]
    fn debug_output_shows_no_secrets_or_keys() {
        let p = || profile(b"seed words".to_vec(), b"EUR".to_vec());
        let dir = vec![DirEntry { index: 2, kind: SlotKind::Decoy, key: key(1) }];
        let shown = |c: SlotContent| format!("{c:?}");
        assert_eq!(
            shown(SlotContent::Primary { profile: p(), dir }),
            "Primary { secret: 10B, settings: 3B, dir: [(2, Decoy)] }"
        );
        assert_eq!(shown(SlotContent::Decoy { profile: p() }), "Decoy { secret: 10B, settings: 3B }");
        assert_eq!(
            shown(SlotContent::Panic { decoy_index: 2, decoy_key: key(1), wipe: vec![0, 1] }),
            "Panic { opens: 2, wipe: [0, 1] }"
        );
    }

    /// Someone who knows a PIN can seal an envelope of any length under it; only a 32-byte data key is one.
    #[test]
    fn an_envelope_with_a_key_of_the_wrong_length_does_not_open() {
        let inner = vec![0; INNER_LEN];
        let mut file = VaultFile {
            wraps: None,
            session_rotations: 0,
            header: Header { kdf: KdfParams::default(), max_attempts: 0, failed_attempts: 0, salt: [7; 32] },
            slots: inner[HEADER_LEN..].chunks(SLOT_LEN).map(<[u8]>::to_vec).collect(),
        };
        file.init_wraps();
        let (pin, data) = (key(1), key(2));
        file.bind_pin(0, &pin, &data);
        assert!(file.resolve(0, &pin).is_some_and(|k| k == data));
        for len in [0, 31, 33] {
            let envelope = crypto::seal(&pin, &file.wrap_aad(0), &vec![2; len]);
            file.wraps.as_mut().unwrap()[0] = envelope;
            assert!(file.resolve(0, &pin).is_none(), "{len} bytes");
            assert!(!file.any_opens(&pin));
        }
    }

    /// `pt` with another `body_len`.
    fn with_body_len(pt: &[u8], len: usize) -> Vec<u8> {
        let mut pt = pt.to_vec();
        pt[1..5].copy_from_slice(&(len as u32).to_le_bytes());
        pt
    }

    /// The limits themselves, one step past the last valid value: a crafted slot is `Corrupt` and never a panic, and
    /// nothing in it is ignored.
    #[test]
    fn values_just_past_a_limit_are_corrupt() {
        let corrupt = |pt: &[u8]| matches!(SlotContent::decode(pt), Err(Error::Corrupt));
        let panic = SlotContent::Panic { decoy_index: 1, decoy_key: key(1), wipe: vec![] }.encode().unwrap();
        let body = 1 + 32 + 1;
        assert!(!corrupt(&panic));

        // The first slot number that does not exist: as the decoy, and in the wipe list.
        let mut pt = panic.to_vec();
        pt[SLOT_HEADER_LEN] = SLOT_COUNT as u8;
        assert!(corrupt(&pt), "decoy index");
        let mut pt = with_body_len(&panic, body + 1);
        pt[SLOT_HEADER_LEN + body - 1] = 1;
        pt[SLOT_HEADER_LEN + body] = SLOT_COUNT as u8 - 1;
        assert!(!corrupt(&pt), "the last slot can be wiped");
        pt[SLOT_HEADER_LEN + body] = SLOT_COUNT as u8;
        assert!(corrupt(&pt), "wipe index");

        // A body longer than its content, by one zero byte that would otherwise be padding, and one longer than the slot.
        assert!(corrupt(&with_body_len(&panic, body + 1)), "byte after the content");
        assert!(corrupt(&with_body_len(&panic, SLOT_PLAINTEXT_LEN - SLOT_HEADER_LEN + 1)), "body past the end");

        // A directory with an entry for every slot, although one is the primary's own. Each entry alone is valid.
        let entry = |index| DirEntry { index, kind: SlotKind::Decoy, key: key(1) };
        let dir: Vec<_> = (0..SLOT_COUNT as u8 - 1).map(entry).collect();
        let full = SlotContent::Primary { profile: profile(vec![], vec![]), dir }.encode().unwrap();
        assert!(!corrupt(&full));
        let (count, entry_len) = (32 + 4 + 4, 1 + 1 + 32);
        let end = count + 1 + (SLOT_COUNT - 1) * entry_len;
        let mut pt = with_body_len(&full, end + entry_len);
        pt[SLOT_HEADER_LEN + count] = SLOT_COUNT as u8;
        pt[SLOT_HEADER_LEN + end] = SLOT_COUNT as u8 - 1;
        pt[SLOT_HEADER_LEN + end + 1] = SlotKind::Decoy as u8;
        assert!(corrupt(&pt), "directory");
    }

    /// The largest KDF parameters are allowed, and one more of any is not.
    #[test]
    fn kdf_limits_are_inclusive() {
        let max = KdfParams {
            m_cost_kib: KdfParams::MAX_M_COST_KIB,
            t_cost: KdfParams::MAX_T_COST,
            p_cost: KdfParams::MAX_P_COST,
        };
        assert!(max.validate().is_ok());
        for over in [
            KdfParams { m_cost_kib: max.m_cost_kib + 1, ..max },
            KdfParams { t_cost: max.t_cost + 1, ..max },
            KdfParams { p_cost: max.p_cost + 1, ..max },
        ] {
            assert!(matches!(over.validate(), Err(Error::InvalidArgument(_))), "{over:?}");
        }
    }
}
