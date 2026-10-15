//! The fit check's scenario as a refine-style PVM program.
//!
//! VOS's zero-hostcall refine convention: the arguments arrive in `a0`
//! and `a1` (φ7, φ8), the output is the bytes `a0` and `a1` point at
//! when the program returns, and it returns through `ra` (φ0), the
//! host's halt address. A panic executes `unimp`, which the PVM reports
//! as a panic: what kills a VOS handler.
//!
//! The output is the scenario's, then four little-endian `u64`s from
//! the allocator: allocations, bytes requested, the peak of live bytes,
//! and the arena's high-water mark.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::{Cell, UnsafeCell};

/// The heap: a bump arena in `.bss`.
const ARENA: usize = 4 << 20;

#[repr(C, align(16))]
struct Arena(UnsafeCell<[u8; ARENA]>);

// The PVM runs one thread.
unsafe impl Sync for Arena {}

static ARENA_BYTES: Arena = Arena(UnsafeCell::new([0; ARENA]));

/// A bump allocator that counts what it is asked for. Freeing the last
/// block, or growing it, reuses its space; nothing else is reused.
struct Counting {
    top: Cell<usize>,
    live: Cell<usize>,
    peak: Cell<usize>,
    allocations: Cell<u64>,
    bytes: Cell<u64>,
}

// The PVM runs one thread.
unsafe impl Sync for Counting {}

#[global_allocator]
static HEAP: Counting = Counting {
    top: Cell::new(0),
    live: Cell::new(0),
    peak: Cell::new(0),
    allocations: Cell::new(0),
    bytes: Cell::new(0),
};

impl Counting {
    fn base(&self) -> usize {
        ARENA_BYTES.0.get() as usize
    }

    fn record(&self, grown: usize, shrunk: usize, requested: usize) {
        self.allocations.set(self.allocations.get() + 1);
        self.bytes.set(self.bytes.get() + requested as u64);
        self.live.set(self.live.get() + grown - shrunk);
        self.peak.set(self.peak.get().max(self.live.get()));
    }

    /// Whether `ptr` is the last block, `size` long.
    fn is_last(&self, ptr: *mut u8, size: usize) -> bool {
        ptr as usize + size == self.base() + self.top.get()
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.base();
        let start = (base + self.top.get()).next_multiple_of(layout.align()) - base;
        let Some(end) = start.checked_add(layout.size()).filter(|end| *end <= ARENA) else {
            return core::ptr::null_mut();
        };
        self.top.set(end);
        self.record(layout.size(), 0, layout.size());
        (base + start) as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if self.is_last(ptr, layout.size()) {
            self.top.set(ptr as usize - self.base());
        }
        self.live.set(self.live.get() - layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let start = ptr as usize - self.base();
        if self.is_last(ptr, layout.size()) && start + new_size <= ARENA {
            self.top.set(start + new_size);
            self.record(new_size, layout.size(), new_size);
            return ptr;
        }
        // SAFETY: the caller's layout, at the new size.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: a fresh block, then the old one's bytes, then its free.
        unsafe {
            let new = self.alloc(new_layout);
            if !new.is_null() {
                core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                // `alloc` counted the new block; the copy is the realloc.
                self.dealloc(ptr, layout);
            }
            new
        }
    }
}

/// The two words returned in `a0` and `a1`: the output.
#[repr(C)]
pub struct Output {
    ptr: *const u8,
    len: usize,
}

/// # Safety
///
/// The host passes `len` readable bytes at `args`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(args: *const u8, len: usize) -> Output {
    // SAFETY: the host's argument region, per the convention.
    let input = unsafe { core::slice::from_raw_parts(args, len) };
    let mut out: Vec<u8> = cipher_clerk_fit_scenario::run(input);
    let stats = [
        HEAP.allocations.get(),
        HEAP.bytes.get(),
        HEAP.peak.get() as u64,
        HEAP.top.get() as u64,
    ];
    for stat in stats {
        out.extend_from_slice(&stat.to_le_bytes());
    }
    let out = out.leak();
    Output {
        ptr: out.as_ptr(),
        len: out.len(),
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: an illegal instruction, which the PVM reports as a panic.
    unsafe { core::arch::asm!("unimp", options(noreturn)) }
}
