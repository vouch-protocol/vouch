# Microcontrollers: the Rust core without the standard library

A small chip with no operating system can check a Vouch Protocol credential before it acts. Use this when a motor controller, sensor board or similar device should refuse commands nobody signed.

It works because the Rust core (`vouch-core`) also builds without the Rust standard library. It's built and tested for two chips:

- the Raspberry Pi Pico (RP2040, target `thumbv6m-none-eabi`),
- the ESP32-C3 (target `riscv32imc-unknown-none-elf`).

The full guide is `docs/microcontrollers.md` in the repository.

## How to build it

Turn off the default `std` feature and turn on `alloc`. The chip needs a heap (any global allocator) and nothing else from an operating system.

```toml
[dependencies]
vouch-core = { version = "4", default-features = false, features = ["alloc"] }
```

```bash
rustup target add thumbv6m-none-eabi riscv32imc-unknown-none-elf
cargo build --release --manifest-path core/vouch-core/Cargo.toml --no-default-features --features alloc --target thumbv6m-none-eabi
```

`core/embedded-verify` is a small example. It links for both chips and verifies one signed credential.

## What it can do

- Verify Ed25519 credentials signed with `eddsa-jcs-2022`.
- Canonicalize JSON with JCS (RFC 8785). That means writing JSON in one fixed form so the signed bytes are always the same.
- Turn a `did:key` into its public key.
- Check that each grant in a chain only narrows what the grant above it allowed.
- Check a robot command against its signed physical scope (force, speed, speed near people, zones, shift windows).
- Verify ML-DSA-44 and SLH-DSA proofs, when there's flash for them.

The answers are the same as the default build: the same canonical bytes, the same signatures, the same verdicts. CI runs the shared test vectors against both builds.

## The caller passes in the time

The core never reads a clock. Every check that cares about time takes `now` from you.

You pass it as an ISO 8601 string such as `2026-05-01T12:01:00Z`. It can come from an RTC (a real-time clock chip), GPS, or a time value a gateway signed.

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

Read JSON with `vouch_core::nesting::parse`. Build values with the `serde_json` that `vouch-core` re-exports.

## Nesting limit and stack

On a chip, running out of stack silently overwrites other memory. So this build refuses JSON nested more than 32 levels deep (`NO_STD_MAX_NESTING`), before anything recursive reads it.

Every public function that takes JSON checks this first. That includes JSON inside a parameter struct such as `DecisionInput`, `IssueRequest` or a robotics `Build...` struct. A batch skips a deep credential on its own.

Normal use never meets the limit:

- A credential nests 3 to 12 levels.
- A delegation chain in the older nested form grows 4 levels per link. So a nested chain of more than seven links is refused.
- The flat form stays shallow at any length.

Measured stack use, including the thread's own start-up of about 6 KiB:

- about 20 KiB to verify a proof or a credential,
- 21 KiB for a six-link delegation chain,
- 7 KiB for a robot command check,
- 20 KiB to parse JSON at the 32-level limit,
- 56 KiB to build a revocation tree root over 64 ids (issuer work).

These numbers come from an x86-64 host. So give the main stack about twice the largest number you use. 48 KiB covers everything a verifier does.

## Size

The example that verifies one credential takes about 287 KiB of flash on the Pico and 357 KiB on the ESP32-C3. Checking only the proof takes about 148 KiB and 189 KiB.

The Pico has 2 MiB of flash. ESP32-C3 boards usually have 4 MiB.

## What stays in the default build

Each of these returns an error in the microcontroller build, so nothing fails silently:

- Fresh randomness: a new key, a random credential id, or a hedged post-quantum signature. Pass in a seed (`Ed25519KeyPair::from_seed`), a host nonce, or a `stateKey` instead.
- The system clock (`LogClock::System`). Pass the time in.
- Reading gzip. So bitstring status lists can't be read, and a check that needs one fails closed (refuses). Writing a status list works, with the same bytes as the default build.
- Threshold signing (FROST) and identity recovery (Shamir shares).

One small difference: JSON text the microcontroller build hands back lists object members in sorted order. The default build keeps the order they were written in. Canonical bytes and signatures are the same.

From the next release, the maths behind fading trust, a node's standing, orbit positions and the narrow-beam check works on a microcontroller too, and gives the same answer on every platform. Before that, trust decay, orbit propagation and the narrow-beam check return an error on a microcontroller.
