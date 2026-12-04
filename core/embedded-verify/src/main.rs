//! The smallest useful Vouch Protocol check on a microcontroller: verify one
//! signed credential (Ed25519, eddsa-jcs-2022) against its issuer key at a
//! time the caller supplies.
//!
//! This is a size probe. It links for `thumbv6m-none-eabi` (Raspberry Pi Pico)
//! and `riscv32imc-unknown-none-elf` (ESP32-C3) with only `vouch-core`, so the
//! CI can prove the no_std build links and see how big it is. Real firmware
//! keeps the same call and brings its board's runtime, heap and clock.

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;

use vouch_core::credentials;
use vouch_core::serde_json;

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
fn verify(text: &str, key: &[u8], now: &str) -> bool {
    let Ok(vector) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    match credentials::verify(&vector["signed_credential"], key, now, 60) {
        Ok(r) => r.proof_valid && r.time_valid && r.chain_valid,
        Err(_) => false,
    }
}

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

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

/// A 96 KiB bump heap that frees nothing: enough to measure, not to run in a
/// loop. Firmware uses a real allocator (for example embedded-alloc).
const HEAP_SIZE: usize = 96 * 1024;

struct BumpHeap {
    memory: UnsafeCell<[u8; HEAP_SIZE]>,
    next: UnsafeCell<usize>,
}

// One core, no interrupts touching the heap: the probe never shares it.
unsafe impl Sync for BumpHeap {}

unsafe impl GlobalAlloc for BumpHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let next = &mut *self.next.get();
        let start = (*next + layout.align() - 1) & !(layout.align() - 1);
        let end = match start.checked_add(layout.size()) {
            Some(end) if end <= HEAP_SIZE => end,
            _ => return core::ptr::null_mut(),
        };
        *next = end;
        (self.memory.get() as *mut u8).add(start)
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static HEAP: BumpHeap = BumpHeap {
    memory: UnsafeCell::new([0; HEAP_SIZE]),
    next: UnsafeCell::new(0),
};
