//! The heap: a TLSF allocator (rlsf, with the firmware's parameters) over a static buffer,
//! counting the bytes allocated and their peak.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use critical_section::Mutex;
use rlsf::Tlsf;

type Tlsf32 = Tlsf<'static, usize, usize, { usize::BITS as usize }, { usize::BITS as usize }>;

pub struct Heap {
    tlsf: Mutex<RefCell<Tlsf32>>,
    allocated: AtomicUsize,
    peak: AtomicUsize,
}

impl Heap {
    pub const fn empty() -> Self {
        Self {
            tlsf: Mutex::new(RefCell::new(Tlsf::new())),
            allocated: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    /// Gives the allocator `size` bytes at `start`, aligned to 16 bytes (its granularity).
    ///
    /// # Safety
    ///
    /// Once only, before the first allocation, with memory nothing else uses.
    pub unsafe fn init(&self, start: usize, size: usize) {
        assert_eq!(start % 16, 0, "the heap's start is aligned to 16 bytes");
        critical_section::with(|cs| {
            // SAFETY: the caller gives memory nothing else uses
            let given = unsafe {
                NonNull::slice_from_raw_parts(NonNull::new_unchecked(start as *mut u8), size)
            };
            unsafe { self.tlsf.borrow_ref_mut(cs).insert_free_block_ptr(given) };
        });
    }

    /// The most bytes allocated at once so far.
    pub fn peak(&self) -> usize {
        self.peak.load(Relaxed)
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = critical_section::with(|cs| self.tlsf.borrow_ref_mut(cs).allocate(layout));
        match ptr {
            Some(ptr) => {
                let allocated = self.allocated.fetch_add(layout.size(), Relaxed) + layout.size();
                self.peak.fetch_max(allocated, Relaxed);
                ptr.as_ptr()
            }
            None => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        critical_section::with(|cs| {
            // SAFETY: `ptr` came from `alloc` with this layout
            unsafe {
                self.tlsf
                    .borrow_ref_mut(cs)
                    .deallocate(NonNull::new_unchecked(ptr), layout.align())
            }
        });
        self.allocated.fetch_sub(layout.size(), Relaxed);
    }
}
