//! Argon2id memory that cannot be allocated is an `Error::Kdf`, not an abort, and the attempt was already counted. A
//! test allocator refuses large blocks. One test only: the allocator is shared by the whole binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use duress_core::*;

/// Larger than anything else the library allocates (a vault file is under 17 KiB).
const M_COST_KIB: u32 = 256;
const LARGE: usize = M_COST_KIB as usize * 1024;

static REFUSE: AtomicBool = AtomicBool::new(false);

struct Refusing;

// SAFETY: every call goes to `System` unchanged, or returns null, which is how an allocator reports failure.
unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LARGE && REFUSE.load(Ordering::SeqCst) {
            return std::ptr::null_mut();
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Refusing = Refusing;

#[derive(Default)]
struct Counting(MemoryStorage, AtomicUsize);

impl Storage for Counting {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        self.0.load()
    }
    fn store(&self, bytes: &[u8]) -> io::Result<()> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.store(bytes)
    }
    fn lock(&self) -> io::Result<StorageLock> {
        self.0.lock()
    }
}

#[test]
fn argon2id_without_memory_is_an_error_and_the_attempt_is_counted() {
    let options =
        VaultOptions { device_secret: None, min_unlock_duration: Duration::ZERO, allow_without_device_secret: true };
    let storage = Arc::new(Counting::default());
    let vault = Vault::new(storage.clone(), options);
    let kdf = KdfParams { m_cost_kib: M_COST_KIB, t_cost: 1, p_cost: 1 };
    let create = || vault.create(CreateOptions { kdf, max_attempts: 0 }, b"482915", Profile::new(vec![1], vec![]));

    REFUSE.store(true, Ordering::SeqCst);
    assert!(matches!(create(), Err(Error::Kdf)));
    REFUSE.store(false, Ordering::SeqCst);
    assert_eq!(storage.1.load(Ordering::SeqCst), 0);
    create().unwrap();

    for pin in [b"482915", b"000000"] {
        let before = storage.1.load(Ordering::SeqCst);
        REFUSE.store(true, Ordering::SeqCst);
        let r = vault.unlock(pin);
        REFUSE.store(false, Ordering::SeqCst);
        assert!(matches!(r, Err(Error::Kdf)));
        // The counter is on disk before Argon2id starts (SPEC §5 step 2), and the final write takes place as always.
        assert_eq!(storage.1.load(Ordering::SeqCst) - before, 2);
    }
    assert_eq!(vault.unlock(b"482915").unwrap().secret(), &[1]);
}
