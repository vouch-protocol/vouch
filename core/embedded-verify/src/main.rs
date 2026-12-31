//! The smallest useful Vouch Protocol check on a microcontroller: verify one
//! signed credential (Ed25519, eddsa-jcs-2022) against its issuer key at a
//! time the caller supplies.
//!
//! This is a size probe. It links for `thumbv6m-none-eabi` (Raspberry Pi Pico)
//! and `riscv32imc-unknown-none-elf` (ESP32-C3) with only `vouch-core`, so the
//! CI can prove the no_std build links and see how big it is. Real firmware
//! keeps the same call and brings its board's runtime, heap and clock.

// The unit tests build for the host, with std and the test harness.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

use vouch_core::credentials;

/// The shared eddsa-jcs-2022 test vector, signed credential included.
const VECTOR: &str =
    include_str!("../../../test-vectors/data-integrity-eddsa-jcs-2022/vector.json");

/// The vector's issuer public key (`ed25519.public_key_b64`, decoded).
const ISSUER_KEY: [u8; 32] = [
    0x4c, 0xb5, 0xab, 0xf6, 0xad, 0x79, 0xfb, 0xf5, 0xab, 0xbc, 0xca, 0xfc, 0xc2, 0x69, 0xd8, 0x5c,
    0xd2, 0x65, 0x1e, 0xd4, 0xb8, 0x85, 0xb5, 0x86, 0x9f, 0x24, 0x1a, 0xed, 0xf0, 0xa5, 0xba, 0x29,
];

/// The time a real device reads from its RTC or a trusted time source.
const NOW: &str = "2026-04-26T10:01:00Z";

/// Verify the credential: proof, issuer binding and validity window.
///
/// This probe checks an Ed25519 credential on purpose: it measures the
/// smallest check a chip can make. [`credentials::verify`] asks for the
/// post-quantum proof too by default, so the probe says plainly that it takes
/// the Ed25519 proof alone (`require_pq: false`).
fn verify(text: &str, key: &[u8], now: &str) -> bool {
    // `nesting::parse` refuses text nested too deep before serde_json reads
    // it. Firmware should read every JSON input this way.
    let Ok(vector) = vouch_core::nesting::parse(text) else {
        return false;
    };
    let ed25519_alone = vouch_core::delegation::ChainOptions {
        require_pq: false,
        ..Default::default()
    };
    let credential = &vector["signed_credential"];
    match credentials::verify_explained(credential, key, now, 60, &ed25519_alone) {
        Ok((r, _)) => r.proof_valid && r.time_valid && r.chain_valid,
        Err(_) => false,
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let ok = verify(
        core::hint::black_box(VECTOR),
        core::hint::black_box(&ISSUER_KEY[..]),
        core::hint::black_box(NOW),
    );
    core::hint::black_box(ok);
    loop {}
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// A 96 KiB bump heap that frees nothing: enough to measure, not to run in a
/// loop. Firmware uses a real allocator (for example embedded-alloc).
const HEAP_SIZE: usize = 96 * 1024;

/// The heap's bytes, aligned so the start address itself is aligned too.
#[repr(C, align(16))]
struct HeapMemory([u8; HEAP_SIZE]);

struct BumpHeap {
    memory: UnsafeCell<HeapMemory>,
    next: UnsafeCell<usize>,
}

/// Where an allocation goes in a heap of `heap_size` bytes at address `base`
/// whose first free byte is at offset `next`: the offset of the first address
/// at or after it that is a multiple of `align`, and the new `next`. `None`
/// when it does not fit. It aligns the address, not the offset, so it is right
/// wherever the linker puts the heap.
fn place(
    base: usize,
    next: usize,
    size: usize,
    align: usize,
    heap_size: usize,
) -> Option<(usize, usize)> {
    let addr = base.checked_add(next)?;
    let aligned = addr.checked_add(align - 1)? & !(align - 1);
    let start = aligned - base;
    let end = start.checked_add(size)?;
    (end <= heap_size).then_some((start, end))
}
// One core, no interrupts touching the heap: the probe never shares it.
unsafe impl Sync for BumpHeap {}

unsafe impl GlobalAlloc for BumpHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let next = &mut *self.next.get();
        let base = self.memory.get() as *mut u8;
        match place(
            base as usize,
            *next,
            layout.size(),
            layout.align(),
            HEAP_SIZE,
        ) {
            Some((start, end)) => {
                *next = end;
                base.add(start)
            }
            None => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[cfg(not(test))]
#[global_allocator]
static HEAP: BumpHeap = BumpHeap {
    memory: UnsafeCell::new(HeapMemory([0; HEAP_SIZE])),
    next: UnsafeCell::new(0),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocations_are_aligned_by_address() {
        // A heap starting at an odd address still hands out aligned addresses.
        for base in [0x2000_0000usize, 0x2000_0001, 0x2000_0003, 0x2000_0007] {
            let mut next = 0;
            for (size, align) in [(3, 1), (8, 8), (5, 4), (16, 16), (1, 2)] {
                let (start, end) = place(base, next, size, align, HEAP_SIZE).unwrap();
                assert_eq!((base + start) % align, 0, "base {base:#x} align {align}");
                assert!(start >= next && end == start + size);
                next = end;
            }
        }
        assert_eq!(place(0x1000, HEAP_SIZE - 2, 4, 1, HEAP_SIZE), None);
        assert_eq!(place(usize::MAX - 1, 0, 1, 8, HEAP_SIZE), None);
    }

    #[test]
    fn the_heap_hands_out_aligned_pointers() {
        assert_eq!(core::mem::align_of::<HeapMemory>(), 16);
        static TEST_HEAP: BumpHeap = BumpHeap {
            memory: UnsafeCell::new(HeapMemory([0; HEAP_SIZE])),
            next: UnsafeCell::new(0),
        };
        for (size, align) in [(1, 1), (3, 8), (7, 2), (5, 16), (9, 4), (1, 8)] {
            let layout = Layout::from_size_align(size, align).unwrap();
            let p = unsafe { TEST_HEAP.alloc(layout) };
            assert!(!p.is_null());
            assert_eq!(p as usize % align, 0, "size {size} align {align}");
        }
        let too_big = Layout::from_size_align(HEAP_SIZE, 1).unwrap();
        assert!(unsafe { TEST_HEAP.alloc(too_big) }.is_null());
    }

    #[test]
    fn the_probe_verifies_the_vector() {
        assert!(verify(VECTOR, &ISSUER_KEY, NOW));
    }

    #[test]
    fn the_default_check_asks_for_the_post_quantum_proof_too() {
        let vector = vouch_core::nesting::parse(VECTOR).unwrap();
        let checked = credentials::verify(&vector["signed_credential"], &ISSUER_KEY, NOW, 60);
        assert!(!checked.is_ok_and(|r| r.proof_valid && r.time_valid && r.chain_valid));
    }
}
