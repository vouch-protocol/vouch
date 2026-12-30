# Vouch Protocol on microcontrollers

A robot arm, a drone flight controller or a door lock often runs on a small chip with no operating system. Think of a Raspberry Pi Pico or an ESP32-C3. There is no file system there, no network stack you can count on, and often no reliable clock.

I still want that chip to check a Vouch Protocol credential before it acts. So the Rust core builds without the standard library.

## What you get

Build `vouch-core` with the `alloc` feature and without its default `std` feature:

```toml
[dependencies]
vouch-core = { version = "4", default-features = false, features = ["alloc"] }
```

The chip needs a heap (any global allocator works), and nothing else from an operating system. In that build the core can:

- verify Ed25519 credentials signed with `eddsa-jcs-2022`,
- canonicalize JSON with JCS (RFC 8785),
- turn a `did:key` into its public key,
- check that each grant in a chain only narrows what the grant above it allowed,
- check a robot command against its signed physical scope (force, speed, speed near people, zones, shift windows).

ML-DSA-44 and SLH-DSA proofs verify too, if you have the flash for them.

`credentials::verify` asks for the post-quantum proof by default, as every Vouch Protocol verifier does since 5.0. A chip that checks Ed25519 credentials alone says so with `ChainOptions { require_pq: false, .. }` and `credentials::verify_explained`. The `core/embedded-verify` size probe does exactly that, on purpose: it measures the smallest check, an Ed25519 credential.

The answers are the same as on a laptop. Same canonical bytes, same signatures, same verdicts. CI runs the shared test vectors (JCS, the hybrid proofs and the grant chains among them) against both builds on every pull request.

## You pass in the time

The core never reads a clock. Every check that cares about time takes `now` from you, as an ISO 8601 string such as `2026-05-01T12:01:00Z`. On a chip that usually comes from an RTC, GPS or a time value your gateway signed.

```rust
use vouch_core::credentials;
use vouch_core::serde_json::Value;

fn allowed(credential: &Value, issuer_key: &[u8], now: &str) -> bool {
    match credentials::verify(credential, issuer_key, now, 60) {
        Ok(r) => r.proof_valid && r.time_valid && r.chain_valid,
        Err(_) => false,
    }
}
```

Read JSON with `vouch_core::nesting::parse`, so it gets the depth check below. It also refuses a whole number past 64 bits: write one that large as text. If you build `Value`s yourself, use the `serde_json` that `vouch-core` re-exports, so your `Value`s and the core's match.

## Deeply nested JSON is refused

Reading JSON is recursive: every level of `[` or `{` takes another slice of stack. A laptop has megabytes of stack and a guard page under it. A microcontroller has a few kilobytes and nothing under it, so running off the end quietly overwrites other memory.

So the no_std build refuses JSON that nests more than 32 levels deep (`vouch_core::nesting::NO_STD_MAX_NESTING`). It checks with a plain scan of the text, before anything recursive reads it. Every public function that takes JSON checks it the same way before it does anything else, so a value you built yourself gets the same limit. That covers JSON passed directly and JSON inside a parameter struct, such as `DecisionInput`, `IssueRequest`, `BuildCredentialOptions` or one of the robotics `Build...` and `Mint...` structs. A function that takes a batch of credentials skips a deep one on its own, the same as one that does not verify, and the rest of the batch still counts. A few helpers skip the check because they need no deep stack anyway: ones that read a single field, and the digests over the JCS form, which give the true digest at any depth. The error says `nested more than 32 levels deep, the limit of the no_std build`.

A credential nests 3 to 12 levels, even with a flat delegation chain of any length, so this does not get in the way of normal use. The one thing to know: a delegation chain in the older nested form gets 4 levels deeper with every link, so a nested chain of more than seven links is refused here. Use the flat form on a chip.

JCS itself walks a value with its own stack, so canonicalizing needs the same small stack at any depth.

## How much stack it needs

I measured how much stack each check uses, in a release build of the no_std library (`opt-level = "s"`). The method: run the check on its own thread, fill that thread's whole stack with a known pattern first, then find the deepest byte the pattern no longer holds, and count from the very top of the stack. So each number includes the thread's own start-up cost, about 6 KiB here, the way a board's runtime also uses some stack before your code runs. I took the largest of three runs, rounded up, and checked one of them by shrinking the thread's stack until it failed.

| Check | Stack |
| --- | --- |
| Nothing (the thread's own start-up) | 6 KiB |
| Parse a credential (`nesting::parse`) | 9 KiB |
| Parse JSON nested right at the 32-level limit | 20 KiB |
| Canonicalize a credential (JCS) | 8 KiB |
| Verify a proof (`data_integrity::verify_proof`) | 20 KiB |
| Verify a credential (`credentials::verify`) | 20 KiB |
| Verify a six-link delegation chain | 21 KiB |
| Check a robot command (`check_physical_action`) | 7 KiB |
| Check a non-revocation proof | 8 KiB |
| Build a revocation tree root over 64 ids (issuer side) | 56 KiB |

These numbers come from an x86-64 host. Arm and RISC-V frames are a bit different, so give your main stack about twice the largest number for the checks you run: 48 KiB covers everything a verifier does, including input at the nesting limit. Building a revocation tree is issuer work and needs more.

## What stays in the std build

Some things need an operating system, so they are only in the default `std` build:

- **Fresh randomness.** Making a new key, a random credential id or a hedged post-quantum signature needs an OS random source. In the no_std build these return an error. Pass in what you have instead: a seed for `Ed25519KeyPair::from_seed`, a host nonce, a `stateKey` for log segments.
- **The system clock.** `LogClock::System` returns an error. Pass the time in.
- **Reading gzip.** Bitstring status lists are gzip-compressed, so reading one returns an error, and a check that needs one fails closed. Writing one works in both builds: the compressor is plain Rust, and it gives the same bytes as the std build.
- **Trigonometry.** Two-body orbit propagation and the narrow-beam check use `sin`, `cos` and `acos`. There is no exact version of those without the standard library, so they return an error instead of a value that might differ. Exponential trust decay and a node's standing work in both builds: their powers are worked out exactly with plain arithmetic, so a microcontroller gets the same bits as a server.
- **Threshold signing and identity recovery** (FROST and Shamir shares) are left out of the no_std build.

Each of those errors says what is missing, so nothing fails silently.

One small difference to know about: JSON text the no_std build hands back lists object members in sorted order, where the std build keeps the order they were written in. Keeping that order without std would mean hashing keys with a fixed seed on chips that have no atomics, and crafted keys could then collide on purpose, so the no_std build keeps them sorted. The canonical bytes, and so every signature, are the same.

## How big is it

The `core/embedded-verify` example verifies one signed credential and links for both chips with only `vouch-core`. Built with `opt-level = "s"` and LTO, the flash it takes is about:

| What it checks | Raspberry Pi Pico (`thumbv6m-none-eabi`) | ESP32-C3 (`riscv32imc-unknown-none-elf`) |
| --- | --- | --- |
| The proof only (`data_integrity::verify_proof`) | 148 KiB | 189 KiB |
| The full credential (`credentials::verify`: proof, issuer, time window, chain) | 287 KiB | 357 KiB |

The Pico has 2 MiB of flash and ESP32-C3 boards usually have 4 MiB, so both fit with room to spare. The heap holds the parsed credential while it is checked; the example sets aside 96 KiB for it.

## Building it yourself

```sh
rustup target add thumbv6m-none-eabi riscv32imc-unknown-none-elf
cargo build --release --manifest-path core/vouch-core/Cargo.toml --no-default-features --features alloc --target thumbv6m-none-eabi
cargo build --release --manifest-path core/embedded-verify/Cargo.toml --target riscv32imc-unknown-none-elf
cargo test --manifest-path core/vouch-core/Cargo.toml --no-default-features --features alloc
```

The last line runs the whole test suite against the no_std library on your own machine. `tests/no_std_path.rs` walks through the flow a chip runs: verify, check a grant, check a robot command, all with a caller's seed and a caller's time. It also checks that 127-level JSON is refused on a 32 KiB thread stack.

The example uses a tiny linker script and a heap that never frees, so it shows that the build links and how big it is. In real firmware, keep the same calls and bring your board's runtime crate, a real allocator and your own time source.
