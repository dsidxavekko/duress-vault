//! A global allocator that overwrites every heap block with zeros before freeing it.
//!
//! PINs, profile data and keys cross the FFI boundary as byte buffers that UniFFI allocates, copies and frees on its
//! own (the `RustBuffer`s, and the temporary `Vec`s it lifts arguments into and lowers results from). None of those
//! copies is ours to wrap in `Zeroizing`. Zeroing in the allocator covers all of them, and every other heap copy made
//! on the Rust side of the library, whichever language calls it.
//!
//! It does not reach memory the foreign runtime owns (the `ByteArray`, `Data`, `Uint8List` or `bytes` the app gets),
//! nor values left on the stack.

use std::alloc::{GlobalAlloc, Layout};
use std::mem::MaybeUninit;

use zeroize::Zeroize;

/// Wraps another allocator; `dealloc` zeroes the block first. `realloc` keeps `GlobalAlloc`'s default (allocate,
/// copy, free the old block), so the old block is zeroed too instead of being grown or shrunk in place.
pub struct WipeOnFree<A>(pub A);

unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // `zeroize` writes with volatile stores, so the compiler cannot drop them as dead stores before the free. As
        // `MaybeUninit`, because part of the block may never have been written, and a `&mut [u8]` to such bytes is
        // undefined behaviour.
        std::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), layout.size()).zeroize();
        self.0.dealloc(ptr, layout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::cell::RefCell;

    thread_local! {
        /// Contents of every block as the inner allocator received it for freeing, on this thread.
        static FREED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    /// Inner allocator that records what it is asked to free.
    struct Recording;

    unsafe impl GlobalAlloc for Recording {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            System.alloc(layout)
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let seen = std::slice::from_raw_parts(ptr, layout.size()).to_vec();
            FREED.with(|f| f.borrow_mut().push(seen));
            System.dealloc(ptr, layout)
        }
    }

    fn take_freed() -> Vec<Vec<u8>> {
        FREED.with(|f| std::mem::take(&mut *f.borrow_mut()))
    }

    /// Fills a block that `alloc` has just returned.
    unsafe fn fill(block: *mut u8, byte: u8, len: usize) {
        if !block.is_null() {
            std::ptr::write_bytes(block, byte, len);
        } else {
            panic!("out of memory");
        }
    }

    #[test]
    fn block_is_zero_when_freed() {
        let a = WipeOnFree(Recording);
        let layout = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let p = a.alloc(layout);
            fill(p, 0xA5, 64);
            a.dealloc(p, layout);
        }
        assert_eq!(take_freed(), vec![vec![0u8; 64]]);
    }

    #[test]
    fn realloc_zeroes_the_old_block() {
        let a = WipeOnFree(Recording);
        let layout = Layout::from_size_align(16, 8).unwrap();
        unsafe {
            let p = a.alloc(layout);
            fill(p, 0x5A, 16);
            let q = a.realloc(p, layout, 4096);
            let bigger = Layout::from_size_align(4096, 8).unwrap();
            assert_eq!(std::slice::from_raw_parts(q, 16), &[0x5A; 16], "contents must move");
            assert_eq!(take_freed(), vec![vec![0u8; 16]], "old block wiped");
            a.dealloc(q, bigger);
        }
        assert_eq!(take_freed(), vec![vec![0u8; 4096]]);
    }
}
