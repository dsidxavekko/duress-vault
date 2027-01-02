//! PIN rotation on format v2 (SPEC §5): the limits on session PIN changes, what resets them, storage failures
//! and data key replacement.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use duress_core::*;

const PRIMARY: &[u8] = b"482915";
const DECOY: &[u8] = b"1379";
const PANIC: &[u8] = b"0000";
const SECRET: [u8; 32] = [7; 32];
/// Four PIN envelopes and the rotation count at the end of the v2 inner file (SPEC, format v2).
const ENVELOPES: usize = 4 * 72;

/// Memory storage that counts writes and can refuse the n-th write from now.
#[derive(Default)]
struct Store {
    inner: MemoryStorage,
    stores: AtomicUsize,
    /// `0` refuses nothing; `n` refuses the n-th write from now.
    fail_in: AtomicUsize,
}

impl Storage for Store {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, b: &[u8]) -> io::Result<()> {
        if self.fail_in.load(Ordering::SeqCst) > 0 && self.fail_in.fetch_sub(1, Ordering::SeqCst) == 1 {
            return Err(io::Error::other("write refused"));
        }
        self.stores.fetch_add(1, Ordering::SeqCst);
        self.inner.store(b)
    }
}

fn open(st: &Arc<Store>) -> Vault {
    Vault::new(
        st.clone(),
        VaultOptions {
            device_secret: Some(SECRET),
            min_unlock_duration: Duration::ZERO,
            allow_without_device_secret: false,
        },
    )
}

fn p(secret: &str) -> Profile {
    Profile::new(secret.as_bytes().to_vec(), vec![])
}

fn secret(v: &Vault, pin: &[u8]) -> Result<String> {
    v.unlock(pin).map(|s| String::from_utf8(s.secret().to_vec()).unwrap())
}

/// A v2 vault with the real profile, one decoy and a panic PIN opening it.
fn setup(max_attempts: u32) -> (Vault, Arc<Store>, ProfileId) {
    let st = Arc::new(Store::default());
    let v = open(&st);
    let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts };
    let mut admin = v.create(fast, PRIMARY, p("real")).unwrap();
    let d = admin.add_decoy(DECOY, p("decoy")).unwrap();
    admin.add_panic(PANIC, d, &[]).unwrap();
    admin.session_mut().upgrade_to_v2().unwrap();
    (v, st, d)
}

/// An admin handle whose own PIN was changed elsewhere says the same for a PIN in use and an unused one, on v1 and
/// after an upgrade, and writes nothing.
#[test]
fn a_stale_v1_admin_handle_is_not_a_pin_oracle() {
    for upgrade in [false, true] {
        let st = Arc::new(Store::default());
        let v = open(&st);
        let fast = CreateOptions { kdf: KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }, max_attempts: 0 };
        let mut stale = v.create(fast, PRIMARY, p("real")).unwrap();
        stale.add_decoy(DECOY, p("decoy")).unwrap();
        let mut owner = v.open_admin(PRIMARY).unwrap();
        if upgrade {
            owner.session_mut().upgrade_to_v2().unwrap();
        }
        owner.change_pin(PinTarget::Primary, b"555555").unwrap();
        let before = st.load().unwrap();
        for pin in [b"555555".as_slice(), DECOY, b"999999"] {
            let r = stale.change_pin(PinTarget::Primary, pin);
            if upgrade {
                assert!(matches!(r, Err(Error::InvalidPin)), "{r:?}");
            } else {
                assert!(matches!(r, Err(Error::Corrupt)), "{r:?}");
            }
        }
        assert_eq!(st.load().unwrap(), before);
    }
}

fn outer() -> XChaCha20Poly1305 {
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"duress/v1/outer"), &SECRET).expand(b"outer-key", &mut key).unwrap();
    XChaCha20Poly1305::new((&key).into())
}

fn inner(st: &Store) -> Vec<u8> {
    let file = st.inner.snapshot().unwrap();
    outer().decrypt(XNonce::from_slice(&file[1..25]), Payload { msg: &file[25..], aad: &file[..1] }).unwrap()
}

fn seal(st: &Store, inner: &[u8]) {
    let nonce = [1; 24];
    let ct = outer().encrypt(XNonce::from_slice(&nonce), Payload { msg: inner, aad: &[2] }).unwrap();
    st.inner.replace(Some([&[2u8][..], &nonce, &ct].concat()));
}

fn rotations(st: &Store) -> u32 {
    let inner = inner(st);
    u32::from_le_bytes(inner[inner.len() - 4..].try_into().unwrap())
}

fn failed_attempts(st: &Store) -> u32 {
    u32::from_le_bytes(inner(st)[16..20].try_into().unwrap())
}

/// Changes the PIN of the profile `pin` opens `n` times, to fresh PINs, and returns the last one.
fn rotate(v: &Vault, pin: &str, n: usize) -> String {
    let mut session = v.unlock(pin.as_bytes()).unwrap();
    let mut current = pin.to_string();
    for i in 0..n {
        current = format!("{pin}-{i}");
        session.change_pin(current.as_bytes()).unwrap();
    }
    current
}

#[test]
fn a_decoy_session_cannot_guess_past_the_limit_and_nothing_is_wiped() {
    assert_eq!(MAX_SESSION_ROTATIONS, 5);
    for max_attempts in [3, 0] {
        let (v, st, _) = setup(max_attempts);
        let mut decoy = v.unlock(DECOY).unwrap();
        for guess in [PRIMARY, PANIC, PRIMARY, PANIC, PRIMARY] {
            assert!(matches!(decoy.change_pin(guess), Err(Error::PinInUse)));
        }
        let before = st.inner.snapshot();
        for guess in [PRIMARY, PANIC, b"9999", DECOY].into_iter().cycle().take(20) {
            assert!(matches!(decoy.change_pin(guess), Err(Error::PinChangeLimit)));
        }
        assert_eq!(st.inner.snapshot(), before, "a refused change writes nothing");
        assert_eq!(failed_attempts(&st), 0);
        // Locking and unlocking with the decoy PIN does not give the changes back.
        let mut relocked = v.unlock(DECOY).unwrap();
        assert!(matches!(relocked.change_pin(b"9999"), Err(Error::PinChangeLimit)));
        assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
        assert_eq!(secret(&v, PRIMARY).unwrap(), "real", "max_attempts = {max_attempts}");
    }
}

#[test]
fn retyping_ones_own_pin_never_wipes_and_never_counts_as_a_wrong_pin() {
    for pin in [PRIMARY, DECOY] {
        let (v, st, _) = setup(1);
        let mut session = v.unlock(pin).unwrap();
        for i in 0..8 {
            let got = session.change_pin(pin);
            if i < MAX_SESSION_ROTATIONS {
                assert!(matches!(got, Err(Error::PinInUse)));
            } else {
                assert!(matches!(got, Err(Error::PinChangeLimit)));
            }
            assert_eq!(failed_attempts(&st), 0);
        }
        assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
        assert_eq!(secret(&v, PRIMARY).unwrap(), "real");
    }

    // An earlier wrong PIN stays counted: a PIN change neither adds to the count nor takes from it.
    let (v, st, _) = setup(3);
    let mut decoy = v.unlock(DECOY).unwrap();
    assert!(v.unlock(b"wrong").is_err());
    assert!(matches!(decoy.change_pin(DECOY), Err(Error::PinInUse)));
    assert_eq!(failed_attempts(&st), 1);
    decoy.change_pin(b"2468").unwrap();
    assert_eq!(failed_attempts(&st), 1);
}

/// Changes made in the real profile must not be missing in a decoy unlocked later: in a vault without another profile an
/// unlock always gives all of them, so an earlier refusal would show that there is one.
#[test]
fn changes_in_the_primary_session_leave_a_decoy_all_of_its_own() {
    for used in 0..=MAX_SESSION_ROTATIONS as usize {
        for refused in [false, true] {
            let (v, st, _) = setup(0);
            let mut primary = v.unlock(PRIMARY).unwrap();
            for i in 0..used {
                if refused {
                    assert!(matches!(primary.change_pin(DECOY), Err(Error::PinInUse)));
                } else {
                    primary.change_pin(format!("real-{i}").as_bytes()).unwrap();
                }
                assert_eq!(rotations(&st), 0);
            }
            drop(primary);
            rotate(&v, "1379", MAX_SESSION_ROTATIONS as usize);
            assert_eq!(rotations(&st), MAX_SESSION_ROTATIONS);
        }
    }
}

/// A primary session is limited too, for as long as its handle lives, by whatever mix of successes and refusals. Only
/// the primary PIN gives a new handle. What decoys used up does not limit it, and it does not give anything back to them.
#[test]
fn a_primary_session_has_its_own_limit() {
    let (v, st, _) = setup(0);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let mut decoy = v.unlock(DECOY).unwrap();
    for _ in 0..MAX_SESSION_ROTATIONS {
        assert!(matches!(decoy.change_pin(PRIMARY), Err(Error::PinInUse)));
    }
    // The session inside an admin handle counts as well, and its admin calls do not reset the count.
    admin.session_mut().change_pin(b"222222").unwrap();
    admin.change_pin(PinTarget::Primary, b"333333").unwrap();
    let mut primary = admin.into_session();
    for _ in 1..MAX_SESSION_ROTATIONS {
        assert!(matches!(primary.change_pin(DECOY), Err(Error::PinInUse)));
    }
    let before = st.inner.snapshot();
    for guess in [DECOY, PANIC, b"fresh"] {
        assert!(matches!(primary.change_pin(guess), Err(Error::PinChangeLimit)));
    }
    assert_eq!(st.inner.snapshot(), before, "a refused change writes nothing");
    assert_eq!(rotations(&st), MAX_SESSION_ROTATIONS, "the decoy's count stays");
    assert!(matches!(decoy.change_pin(b"fresh"), Err(Error::PinChangeLimit)));

    v.unlock(b"333333").unwrap().change_pin(b"444444").unwrap();
    assert_eq!(rotations(&st), 0);
}

/// A session writes as often whichever kind it is, whatever the answer.
#[test]
fn every_kind_of_session_writes_as_often() {
    for pin in [PRIMARY, DECOY, PANIC] {
        let (v, st, _) = setup(0);
        let mut session = v.unlock(pin).unwrap();
        for (new, free) in [(&b"2468"[..], true), (b"2468", false)] {
            let writes = st.stores.load(Ordering::SeqCst);
            assert_eq!(session.change_pin(new).is_ok(), free, "{pin:?}");
            assert_eq!(st.stores.load(Ordering::SeqCst) - writes, 2, "{pin:?}");
        }
    }
}

#[test]
fn decoy_and_panic_sessions_share_the_stored_limit() {
    let (v, st, _) = setup(0);
    let mut decoy = v.unlock(DECOY).unwrap();
    let mut other = v.unlock(DECOY).unwrap();
    for session in [&mut decoy, &mut other] {
        for _ in 0..2 {
            assert!(matches!(session.change_pin(PRIMARY), Err(Error::PinInUse)));
        }
    }
    assert!(matches!(decoy.change_pin(PRIMARY), Err(Error::PinInUse)));
    for session in [&mut decoy, &mut other] {
        let writes = st.stores.load(Ordering::SeqCst);
        assert!(matches!(session.change_pin(b"fresh"), Err(Error::PinChangeLimit)));
        assert_eq!(st.stores.load(Ordering::SeqCst), writes);
    }
    // The panic session wipes the primary and opens the decoy; its unlock does not reset the count either.
    let mut panic = v.unlock(PANIC).unwrap();
    let writes = st.stores.load(Ordering::SeqCst);
    assert!(matches!(panic.change_pin(b"fresh"), Err(Error::PinChangeLimit)));
    assert_eq!(st.stores.load(Ordering::SeqCst), writes);
    assert_eq!(rotations(&st), MAX_SESSION_ROTATIONS);
}

#[test]
fn only_a_primary_unlock_or_open_admin_resets_the_count() {
    let (v, st, _) = setup(0);
    let pin = rotate(&v, "1379", 3);
    assert_eq!(rotations(&st), 3);

    assert!(v.unlock(pin.as_bytes()).is_ok());
    assert!(v.unlock(b"wrong").is_err());
    assert!(matches!(v.open_admin(pin.as_bytes()), Err(Error::InvalidPin)));
    assert_eq!(rotations(&st), 3);
    // Survives reopening the vault.
    let reopened = open(&st);
    assert!(reopened.unlock(pin.as_bytes()).is_ok());
    assert_eq!(rotations(&st), 3);
    let pin = rotate(&reopened, &pin, 2);
    let mut decoy = reopened.unlock(pin.as_bytes()).unwrap();
    assert!(matches!(decoy.change_pin(b"next"), Err(Error::PinChangeLimit)));

    assert!(reopened.unlock(PRIMARY).is_ok());
    assert_eq!(rotations(&st), 0);
    decoy.change_pin(b"next").unwrap();
    assert_eq!(rotations(&st), 1);
    assert!(reopened.open_admin(PRIMARY).is_ok());
    assert_eq!(rotations(&st), 0);

    // A panic unlock leaves it alone.
    decoy.change_pin(b"other").unwrap();
    assert!(reopened.unlock(PANIC).is_ok());
    assert_eq!(rotations(&st), 1);
}

#[test]
fn auto_wipe_and_admin_changes_leave_the_count() {
    let (v, st, _) = setup(1);
    rotate(&v, "1379", 2);
    assert!(v.unlock(b"wrong").is_err());
    assert_eq!(rotations(&st), 2);
    assert!(v.unlock(PRIMARY).is_err(), "wiped");
    assert_eq!(rotations(&st), 2);

    // Admin changes are neither counted nor limited.
    let (v, st, d) = setup(0);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let mut decoy = v.unlock(DECOY).unwrap();
    for _ in 0..MAX_SESSION_ROTATIONS {
        assert!(matches!(decoy.change_pin(PRIMARY), Err(Error::PinInUse)));
    }
    for i in 0..7 {
        admin.change_pin(PinTarget::Profile(d), format!("d{i}").as_bytes()).unwrap();
        admin.change_pin(PinTarget::Primary, format!("p{i}").as_bytes()).unwrap();
    }
    assert_eq!(rotations(&st), MAX_SESSION_ROTATIONS);
}

#[test]
fn a_refused_write_at_either_store_of_a_session_change() {
    for (pin, expected) in [(PRIMARY, "real"), (DECOY, "decoy")] {
        for collide in [false, true] {
            let (v, st, _) = setup(0);
            let mut session = v.unlock(pin).unwrap();
            let new: &[u8] = if collide { PANIC } else { b"2468" };
            // The count: nothing changes.
            let before = st.inner.snapshot();
            st.fail_in.store(1, Ordering::SeqCst);
            assert!(matches!(session.change_pin(new), Err(Error::Io(_))));
            assert_eq!(st.inner.snapshot(), before);
            // The second write: the change stays counted, the old PIN and the session keep working.
            st.fail_in.store(2, Ordering::SeqCst);
            assert!(matches!(session.change_pin(new), Err(Error::Io(_))));
            assert_eq!(rotations(&st), if pin == PRIMARY { 0 } else { 1 });
            assert!(matches!(secret(&v, b"2468"), Err(Error::InvalidPin)));
            session.set_settings(b"still mine").unwrap();
            if !collide {
                session.change_pin(new).unwrap();
                assert_eq!(secret(&v, new).unwrap(), expected);
                assert!(matches!(secret(&v, pin), Err(Error::InvalidPin)));
            } else {
                // The failed call used up one change, so four are left, in the primary's handle too.
                for _ in 1..MAX_SESSION_ROTATIONS {
                    assert!(matches!(session.change_pin(new), Err(Error::PinInUse)));
                }
                assert!(matches!(session.change_pin(new), Err(Error::PinChangeLimit)));
                assert_eq!(secret(&v, pin).unwrap(), expected);
            }
        }
    }
}

/// Puts the PIN envelopes of the older `inner` file into the current one, as someone who kept a copy could.
fn splice_old_envelopes(st: &Store, old: &[u8]) {
    let mut new = inner(st);
    let at = new.len() - 4 - ENVELOPES;
    new[at..at + ENVELOPES].copy_from_slice(&old[at..at + ENVELOPES]);
    seal(st, &new);
}

#[test]
fn an_old_envelope_does_not_open_data_after_a_primary_change() {
    for by_admin in [false, true] {
        let (v, st, _) = setup(0);
        let mut admin = v.open_admin(PRIMARY).unwrap();
        let key = admin.session().blob_key();
        let old = inner(&st);
        let mut stale = v.unlock(PRIMARY).unwrap();
        if by_admin {
            admin.change_pin(PinTarget::Primary, b"222222").unwrap();
            admin.session_mut().save(p("after")).unwrap();
            assert_eq!(admin.profiles().unwrap().len(), 2);
        } else {
            let mut session = v.unlock(PRIMARY).unwrap();
            session.change_pin(b"222222").unwrap();
            session.save(p("after")).unwrap();
            assert!(matches!(admin.profiles(), Err(Error::InvalidPin)), "the older admin handle is stale");
        }
        assert!(matches!(stale.save(p("stale")), Err(Error::InvalidPin)));
        assert_eq!(v.open_admin(b"222222").unwrap().session().blob_key(), key, "SDK files stay readable");
        assert_eq!(secret(&v, b"222222").unwrap(), "after");
        splice_old_envelopes(&st, &old);
        assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)), "by_admin = {by_admin}");
    }
}

#[test]
fn an_old_envelope_does_not_open_a_decoy_changed_by_admin() {
    let (v, st, d) = setup(0);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let old = inner(&st);
    let mut stale = v.unlock(DECOY).unwrap();
    admin.change_pin(PinTarget::Profile(d), b"2468").unwrap();
    admin.update_decoy(d, p("after")).unwrap();
    assert!(matches!(stale.set_settings(b"stale"), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, b"2468").unwrap(), "after");
    splice_old_envelopes(&st, &old);
    assert!(matches!(v.unlock(DECOY), Err(Error::Corrupt)));
}

/// Earlier PINs are not remembered (SPEC §5): A to B and back to A works for every kind of session, and both changes
/// count. Only the primary gets a new data key, so only its old envelopes stop opening the current file.
#[test]
fn a_replaced_pin_can_be_set_again() {
    const B: &[u8] = b"2468";
    for (a, expected) in [(PRIMARY, "real"), (DECOY, "decoy"), (PANIC, "decoy")] {
        let (v, st, _) = setup(0);
        let mut session = v.unlock(a).unwrap();
        // Taken after the unlock, so that a panic PIN's wipe is already in it.
        let old = inner(&st);
        session.change_pin(B).unwrap();
        assert!(matches!(secret(&v, a), Err(Error::InvalidPin)));
        // The primary counts in its handle, the others in the file.
        let stored = |n: u32| if a == PRIMARY { 0 } else { n };
        assert_eq!(rotations(&st), stored(1));
        session.change_pin(a).unwrap();
        assert_eq!(rotations(&st), stored(2));
        assert!(matches!(secret(&v, B), Err(Error::InvalidPin)));
        assert_eq!(secret(&v, a).unwrap(), expected);

        // A new data key does not open with the envelope from before the first change; a kept one does.
        splice_old_envelopes(&st, &old);
        if a == PRIMARY {
            assert!(matches!(v.unlock(a), Err(Error::Corrupt)));
        } else {
            assert_eq!(secret(&v, a).unwrap(), expected);
        }
    }
}

/// The documented limit: a decoy session cannot replace the decoy's data key, which the primary and panic slots hold.
#[test]
fn a_decoy_session_change_keeps_the_data_key() {
    let (v, st, _) = setup(0);
    let old = inner(&st);
    let mut session = v.unlock(DECOY).unwrap();
    session.change_pin(b"2468").unwrap();
    session.save(p("after")).unwrap();
    splice_old_envelopes(&st, &old);
    assert_eq!(secret(&v, DECOY).unwrap(), "after");
}

#[test]
fn panic_still_opens_the_decoy_after_admin_changed_its_pin_and_its_own() {
    let (v, _, d) = setup(0);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    let panic = admin.profiles().unwrap().into_iter().find(|i| i.kind == ProfileKind::Panic).unwrap().id;
    admin.change_pin(PinTarget::Profile(d), b"2468").unwrap();
    admin.change_pin(PinTarget::Profile(panic), b"5555").unwrap();
    assert_eq!(&*admin.read_decoy(d).unwrap().secret, b"decoy");
    assert!(matches!(v.unlock(PANIC), Err(Error::InvalidPin)));
    let mut session = v.unlock(b"5555").unwrap();
    assert_eq!(session.secret(), b"decoy");
    session.save(p("edited")).unwrap();
    assert!(matches!(v.unlock(PRIMARY), Err(Error::InvalidPin)), "wiped");
    assert_eq!(secret(&v, b"2468").unwrap(), "edited");
}

/// A preview file without the rotation count is not accepted.
#[test]
fn a_preview_v2_file_is_corrupt() {
    let (v, st, _) = setup(0);
    assert_eq!(st.inner.snapshot().unwrap().len(), V2_FILE_LEN);
    assert_eq!(V2_FILE_LEN, 16_929);
    let mut old = inner(&st);
    old.truncate(old.len() - 4);
    seal(&st, &old);
    let planted = st.inner.snapshot();
    assert_eq!(planted.as_ref().unwrap().len(), 16_925);
    assert!(matches!(v.unlock(PRIMARY), Err(Error::Corrupt)));
    assert_eq!(st.inner.snapshot(), planted);
}

/// A damaged panic slot cannot be re-pointed and might hold the decoy's key, so the decoy keeps it.
#[cfg(feature = "insecure-test-rng")]
#[test]
fn a_damaged_panic_slot_makes_a_decoy_change_keep_the_data_key() {
    let (v, st, d) = setup(0);
    let file = st.inner.snapshot().unwrap();
    st.inner.replace(Some(testing::tamper_slot(&file, Some(SECRET), PANIC, &[3, 0xff, 0xff, 0xff, 0xff])));
    let old = inner(&st);
    let mut admin = v.open_admin(PRIMARY).unwrap();
    admin.change_pin(PinTarget::Profile(d), b"2468").unwrap();
    assert!(matches!(secret(&v, DECOY), Err(Error::InvalidPin)));
    assert_eq!(secret(&v, b"2468").unwrap(), "decoy");
    splice_old_envelopes(&st, &old);
    assert_eq!(secret(&v, DECOY).unwrap(), "decoy");
}

/// A slot whose envelope opens and whose payload does not authenticate: its PIN gets `Corrupt`, counts and changes
/// nothing else, also past the attempt limit and also for a panic PIN. The next wrong PIN wipes as usual.
#[test]
fn the_pin_of_a_damaged_slot_never_wipes() {
    const HEADER: usize = 52;
    const SLOT: usize = 24 + 4096 + 16;
    const COUNTER: std::ops::Range<usize> = 16..20;
    let (v, st, _) = setup(2);
    let intact = inner(&st);
    let mut seen = Vec::new();
    for slot in 0..4 {
        let mut damaged = intact.clone();
        damaged[HEADER + slot * SLOT + 100] ^= 1;
        // The panic PIN comes last: it also gets `Corrupt`, after its wipe, when the decoy it opens is damaged.
        let Some(pin) = [PRIMARY, DECOY, PANIC].into_iter().find(|pin| {
            seal(&st, &damaged);
            matches!(v.unlock(pin), Err(Error::Corrupt))
        }) else {
            continue; // the free slot
        };
        seen.push(pin);
        seal(&st, &damaged);
        for attempt in 1..=5u32 {
            let writes = st.stores.load(Ordering::SeqCst);
            assert!(matches!(v.unlock(pin), Err(Error::Corrupt)));
            assert_eq!(st.stores.load(Ordering::SeqCst) - writes, 2);
            let mut expected = damaged.clone();
            expected[COUNTER].copy_from_slice(&attempt.to_le_bytes());
            assert!(inner(&st) == expected, "only the counter changes");
        }
        for wrong in [&b"999999"[..], PRIMARY, DECOY, PANIC] {
            assert!(matches!(v.unlock(wrong), Err(Error::InvalidPin)), "the wrong PIN wiped every slot");
        }
    }
    seen.sort();
    assert_eq!(seen, [PANIC, DECOY, PRIMARY], "each kind of slot was damaged once");
}

/// The slots and the envelopes, by index, that differ between two inner files.
fn changed(a: &[u8], b: &[u8]) -> (Vec<usize>, Vec<usize>) {
    const HEADER: usize = 4 * 5 + 32;
    const SLOT: usize = 24 + 4096 + 16;
    const ENVELOPE: usize = 24 + 32 + 16;
    assert_eq!(a.len(), HEADER + SLOT_COUNT * (SLOT + ENVELOPE) + 4);
    let differ = |start: usize, len: usize| {
        let part = |i: usize| start + i * len..start + (i + 1) * len;
        (0..SLOT_COUNT).filter(|&i| a[part(i)] != b[part(i)]).collect()
    };
    (differ(HEADER, SLOT), differ(HEADER + SLOT_COUNT * SLOT, ENVELOPE))
}

/// Someone who can open the outer layer of two copies must not learn from the slots which kind of profile changed its PIN:
/// each kind rewrites one slot and the envelope of the same slot, that of the PIN that was typed. The stored count does
/// tell: it stays for the primary and grows for the others (SPEC, "What the limit does not hide").
#[test]
fn a_session_change_rewrites_the_same_parts_for_every_kind() {
    for pin in [PRIMARY, DECOY, PANIC] {
        let (v, st, _) = setup(0);
        let mut session = v.unlock(pin).unwrap();
        let mut old = inner(&st);
        for new in [&b"2468"[..], b"1357"] {
            session.change_pin(new).unwrap();
            let now = inner(&st);
            let (slots, envelopes) = changed(&old, &now);
            assert_eq!(envelopes.len(), 1, "{pin:?}");
            assert_eq!(slots, envelopes, "{pin:?}");
            old = now;
        }
        // A refused PIN changes neither, again for every kind.
        assert!(matches!(session.change_pin(b"1357"), Err(Error::PinInUse)));
        assert_eq!(changed(&old, &inner(&st)), (vec![], vec![]), "{pin:?}");
        // What was sealed again still opens, and does what it did.
        let expected = if pin == PRIMARY { "real" } else { "decoy" };
        assert_eq!(secret(&v, b"1357").unwrap(), expected);
    }
}
