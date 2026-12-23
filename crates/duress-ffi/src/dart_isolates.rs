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
use std::sync::atomic::{AtomicU32, Ordering};

use uniffi::{LiftReturn, Lower, RustBuffer, RustCallStatus, RustCallStatusCode};

use crate::{StorageError, UniFfiTag, UniFfiTraitVtableVaultStorage as Callbacks};

/// The upper half of a storage handle is the number of the isolate that made it.
const ISOLATE_SHIFT: u32 = 32;

type Loaded = <Result<Option<Vec<u8>>, StorageError> as LiftReturn<UniFfiTag>>::ReturnType;
type Stored = <Result<(), StorageError> as LiftReturn<UniFfiTag>>::ReturnType;

static ROUTER: Callbacks = Callbacks { uniffi_free: free, uniffi_clone: clone, load, store };

thread_local! {
    /// The isolate making the current call on this thread, and its callbacks once it has any.
    static CURRENT: Cell<(u32, Option<&'static Callbacks>)> = const { Cell::new((0, None)) };
}

/// A new isolate number, never 0. Handles stay below 2^63 because Dart integers are signed.
#[no_mangle]
pub extern "C" fn duress_ffi_dart_new_isolate() -> u32 {
    static LAST: AtomicU32 = AtomicU32::new(0);
    LAST.fetch_add(1, Ordering::Relaxed).wrapping_add(1) & 0x7FFF_FFFF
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
