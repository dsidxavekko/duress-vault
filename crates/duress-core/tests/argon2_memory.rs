//! The core wipes the Argon2id working memory itself, without the zeroing allocator of the bindings. A test allocator
//! looks at every large block at the moment it is freed. One test only: the allocator is shared by the whole binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use duress_core::*;

/// Larger than anything else the library allocates (a vault file is under 17 KiB).
const M_COST_KIB: u32 = 256;
const LARGE: usize = M_COST_KIB as usize * 1024;

static WATCH: AtomicBool = AtomicBool::new(false);
static FREED: AtomicUsize = AtomicUsize::new(0);
static DIRTY: AtomicUsize = AtomicUsize::new(0);

struct Watching;

// SAFETY: every call goes to `System` unchanged. A block is only read while it is still allocated, and only when it is
// at least `LARGE` bytes, which here is the initialised Argon2id memory.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() >= LARGE && WATCH.load(Ordering::SeqCst) {
            FREED.fetch_add(1, Ordering::SeqCst);
            if (0..layout.size()).any(|i| ptr.add(i).read_volatile() != 0) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

#[test]
fn argon2id_memory_is_zero_when_freed() {
    let options =
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true };
    let vault = Vault::new(Arc::new(MemoryStorage::new()), options);
    let kdf = KdfParams { m_cost_kib: M_COST_KIB, t_cost: 1, p_cost: 1 };
    let profile = Profile::new(b"real".to_vec(), vec![]);

    WATCH.store(true, Ordering::SeqCst);
    vault.create(CreateOptions { kdf, max_attempts: 0 }, b"482915", profile).unwrap();
    vault.unlock(b"482915").unwrap();
    assert!(matches!(vault.unlock(b"000000"), Err(Error::InvalidPin)));
    WATCH.store(false, Ordering::SeqCst);

    assert!(FREED.load(Ordering::SeqCst) >= 3, "the Argon2id memory was not seen");
    assert_eq!(DIRTY.load(Ordering::SeqCst), 0, "Argon2id memory was freed without being wiped");
}
