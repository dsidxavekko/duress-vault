//! Routes the callbacks of an app's `VaultStorage` to the Dart isolate they belong to.
//!
//! UniFFI keeps one table of callback functions per process, and the last one registered wins. A Dart callback runs
//! only on the thread of the isolate that made it; called from anywhere else it aborts the process, and an app cannot
//! catch that. So the Dart bindings do not register their table with UniFFI. They register [`ROUTER`], and name
//! themselves with [`duress_ffi_dart_enter`] at the start of every call into Rust (`crates/duress-dart-gen` patches
//! both into the generated code). The router then calls the table of the isolate that is making the current call, and
//! only if the storage belongs to it. Otherwise the vault call fails with `Io`.
//!
//! The other bindings do not use this module: their callbacks may come from any thread.

use std::cell::Cell;
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

use uniffi::{LiftReturn, Lower, RustBuffer, RustCallStatus, RustCallStatusCode};

use crate::{StorageError, UniFfiTag, UniFfiTraitVtableVaultStorage as Callbacks};

/// The upper half of a storage handle is the number of the isolate that made it.
const ISOLATE_SHIFT: u32 = 32;

type Loaded = <Result<Option<Vec<u8>>, StorageError> as LiftReturn<UniFfiTag>>::ReturnType;
type Stored = <Result<(), StorageError> as LiftReturn<UniFfiTag>>::ReturnType;

static ROUTER: Callbacks = Callbacks { uniffi_free: free, uniffi_clone: clone, load, store, delete };

thread_local! {
    /// The isolate making the current call on this thread, and its callbacks once it has any.
    static CURRENT: Cell<(u32, Option<&'static Callbacks>)> = const { Cell::new((0, None)) };
}

/// Handles stay below 2^63 because Dart integers are signed.
const MAX_ISOLATE: u32 = 0x7FFF_FFFF;

/// A new isolate number, or 0 once all are used. No number is given twice; [`owner`] refuses 0, so an isolate that gets
/// it cannot use storage of its own, and never reaches another isolate's.
#[no_mangle]
pub extern "C" fn duress_ffi_dart_new_isolate() -> u32 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    next_isolate(&LAST)
}

/// `last` has 64 bits, so that it does not wrap when the numbers run out.
fn next_isolate(last: &AtomicU64) -> u32 {
    let number = last.fetch_add(1, Ordering::Relaxed) + 1;
    u32::try_from(number).ok().filter(|n| *n <= MAX_ISOLATE).unwrap_or(0)
}

/// Says which isolate is calling. `callbacks` is null until the isolate has built its first app-supplied storage.
///
/// # Safety
/// `callbacks` is null or points to a filled-in table that is never freed.
#[no_mangle]
pub unsafe extern "C" fn duress_ffi_dart_enter(isolate: u32, callbacks: *const Callbacks) {
    // SAFETY: the caller's promise above.
    let callbacks = unsafe { callbacks.as_ref() };
    if callbacks.is_some() {
        crate::uniffi_duress_ffi_fn_init_callback_vtable_vaultstorage(NonNull::from(&ROUTER));
    }
    CURRENT.set((isolate, callbacks));
}

/// The callbacks for `handle`, if the isolate it belongs to is the one calling.
fn owner(handle: u64) -> Option<&'static Callbacks> {
    let (isolate, callbacks) = CURRENT.get();
    callbacks.filter(|_| isolate != 0 && handle >> ISOLATE_SHIFT == u64::from(isolate))
}

fn refuse(status: &mut RustCallStatus) {
    let reason = String::from("this vault's storage belongs to another isolate");
    status.code = RustCallStatusCode::UnexpectedError;
    status.error_buf = ManuallyDrop::new(<String as Lower<UniFfiTag>>::lower(reason));
}

extern "C" fn load(handle: u64, out: &mut Loaded, status: &mut RustCallStatus) {
    match owner(handle) {
        Some(callbacks) => (callbacks.load)(handle, out, status),
        None => refuse(status),
    }
}

extern "C" fn store(handle: u64, bytes: RustBuffer, out: &mut Stored, status: &mut RustCallStatus) {
    match owner(handle) {
        Some(callbacks) => (callbacks.store)(handle, bytes, out, status),
        None => {
            bytes.destroy();
            refuse(status);
        }
    }
}

extern "C" fn delete(handle: u64, out: &mut Stored, status: &mut RustCallStatus) {
    match owner(handle) {
        Some(callbacks) => (callbacks.delete)(handle, out, status),
        None => refuse(status),
    }
}

/// Without its isolate the entry stays in that isolate's table, which is all that can be done from here.
extern "C" fn free(handle: u64) {
    if let Some(callbacks) = owner(handle) {
        (callbacks.uniffi_free)(handle);
    }
}

/// 0 is never a valid handle: every call on it is refused.
extern "C" fn clone(handle: u64) -> u64 {
    owner(handle).map_or(0, |callbacks| (callbacks.uniffi_clone)(handle))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    thread_local! {
        /// The calls that reached the app's callbacks on this thread.
        static CALLS: RefCell<Vec<(&'static str, u64)>> = const { RefCell::new(Vec::new()) };
    }

    fn note(call: &'static str, handle: u64) {
        CALLS.with_borrow_mut(|c| c.push((call, handle)));
    }

    fn calls() -> Vec<(&'static str, u64)> {
        CALLS.take()
    }

    extern "C" fn app_load(handle: u64, _: &mut Loaded, _: &mut RustCallStatus) {
        note("load", handle);
    }

    extern "C" fn app_store(handle: u64, bytes: RustBuffer, _: &mut Stored, _: &mut RustCallStatus) {
        assert_eq!(bytes.destroy_into_vec(), b"vault");
        note("store", handle);
    }

    extern "C" fn app_delete(handle: u64, _: &mut Stored, _: &mut RustCallStatus) {
        note("delete", handle);
    }

    extern "C" fn app_free(handle: u64) {
        note("free", handle);
    }

    extern "C" fn app_clone(handle: u64) -> u64 {
        note("clone", handle);
        handle + 1
    }

    static APP: Callbacks = Callbacks {
        uniffi_free: app_free,
        uniffi_clone: app_clone,
        load: app_load,
        store: app_store,
        delete: app_delete,
    };

    fn enter(isolate: u32, callbacks: Option<&'static Callbacks>) {
        // SAFETY: null or a static table.
        unsafe { duress_ffi_dart_enter(isolate, callbacks.map_or(std::ptr::null(), |c| c)) }
    }

    /// Makes all five calls through the router. Returns the status of `load`, `store` and `delete`, and the cloned handle.
    fn call_all(handle: u64) -> ([RustCallStatus; 3], u64) {
        let [mut loading, mut storing, mut deleting] = std::array::from_fn(|_| RustCallStatus::default());
        (ROUTER.load)(handle, &mut RustBuffer::new(), &mut loading);
        (ROUTER.store)(handle, RustBuffer::from_vec(b"vault".to_vec()), &mut (), &mut storing);
        (ROUTER.delete)(handle, &mut (), &mut deleting);
        let cloned = (ROUTER.uniffi_clone)(handle);
        (ROUTER.uniffi_free)(handle);
        ([loading, storing, deleting], cloned)
    }

    fn assert_refused(handle: u64) {
        let (statuses, cloned) = call_all(handle);
        for status in statuses {
            assert_eq!(status.code, RustCallStatusCode::UnexpectedError);
            let reason = ManuallyDrop::into_inner(status.error_buf).destroy_into_vec();
            assert_eq!(reason, b"this vault's storage belongs to another isolate");
        }
        assert_eq!(cloned, 0, "0 is never a valid handle");
        assert_eq!(calls(), [], "a refused call must not reach a Dart callback: it would abort the process");
    }

    fn handle(isolate: u32) -> u64 {
        u64::from(isolate) << ISOLATE_SHIFT | 7
    }

    #[test]
    fn isolate_numbers_are_distinct_and_never_zero() {
        let (a, b) = (duress_ffi_dart_new_isolate(), duress_ffi_dart_new_isolate());
        assert!(a != 0 && b != 0 && a != b);
        assert!(i64::try_from(handle(a)).is_ok(), "Dart integers are signed");
    }

    #[test]
    fn isolate_numbers_run_out_without_repeating() {
        let last = AtomicU64::new(u64::from(MAX_ISOLATE) - 1);
        assert_eq!(next_isolate(&last), MAX_ISOLATE);
        assert!(i64::try_from(handle(MAX_ISOLATE)).is_ok(), "Dart integers are signed");
        assert_eq!([next_isolate(&last), next_isolate(&last)], [0, 0]);
    }

    #[test]
    fn the_calling_isolate_reaches_its_own_callbacks() {
        let own = duress_ffi_dart_new_isolate();
        enter(own, Some(&APP));
        let h = handle(own);
        let (statuses, cloned) = call_all(h);
        assert!(statuses.iter().all(|s| s.code == RustCallStatusCode::Success));
        assert_eq!(cloned, h + 1);
        assert_eq!(calls(), [("load", h), ("store", h), ("delete", h), ("clone", h), ("free", h)]);
    }

    #[test]
    fn storage_of_another_isolate_is_refused() {
        let (own, other) = (duress_ffi_dart_new_isolate(), duress_ffi_dart_new_isolate());
        enter(own, Some(&APP));
        assert_refused(handle(other));
        // The isolate that owns it is served once it is the one calling, and the first one no longer is.
        enter(other, Some(&APP));
        assert_eq!(call_all(handle(other)).1, handle(other) + 1);
        calls();
        assert_refused(handle(own));
    }

    #[test]
    fn a_call_without_an_isolate_or_its_callbacks_is_refused() {
        let own = duress_ffi_dart_new_isolate();
        assert_refused(handle(own)); // this thread never entered
        enter(own, None);
        assert_refused(handle(own)); // entered before its first storage was built
        enter(0, Some(&APP));
        assert_refused(7); // isolate 0 is nobody, even for a handle that names it
    }

    #[test]
    fn another_thread_does_not_inherit_the_isolate() {
        let own = duress_ffi_dart_new_isolate();
        enter(own, Some(&APP));
        std::thread::spawn(move || assert_refused(handle(own))).join().unwrap();
    }
}
