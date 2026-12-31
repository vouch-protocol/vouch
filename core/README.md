# Vouch Protocol core (Rust)

One byte-exact implementation of the Vouch Protocol primitives, shared by every
language SDK so that JCS canonicalization and Data Integrity proofs are never
re-derived per language (which is how subtle cross-platform verification drift
creeps in). It is one pure Rust crate, compiled to multiple outputs.

```
core/
  vouch-core/   the canonical crate: all protocol logic + interop tests
  wasm/         wasm-bindgen wrapper  -> @vouch-protocol-official/core-wasm  (browser + Node)
  uniffi/       UniFFI + C-FFI wrapper -> Swift, Kotlin/Java bindings + a cbindgen C header
```

Apache-2.0, protocol-pure (no downstream product names; the `brand-guard` CI
applies).

## What the core does

- **JCS canonicalization** (RFC 8785)
- **Ed25519** keygen, sign, verify
- **did:key** and **multikey** (Ed25519 `0xed01`, ML-DSA-44 `0x1210`) encode/decode
- **Data Integrity proofs**, cryptosuite `eddsa-jcs-2022` (build/verify)
- **Vouch credentials** build + verify (with validity-window checks)
- **Delegation** time-bound chain validation (Specification 9.3 step 6)
- **Post-quantum**: ML-DSA-44 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205)
  keygen/sign/verify; **proof sets** (one Ed25519 proof with an ML-DSA-44
  proof, an SLH-DSA proof, or both, each an independent proof). The earlier
  composite `hybrid-eddsa-mldsa44-jcs-2026` proof is refused by every
  verifier as of 4.0; issue such credentials again as a proof set
- **Revocation**: BitstringStatusList status checks, the rules for reading a
  status list, its signature check, and the encoder every SDK uses, which writes
  the same bytes zlib writes at its highest level (`vouch_status_list_rules`)
- **Proofs and key formats** for the SDKs: signing inputs, proof shapes (the
  host's key signs), verification, proof sets, Multikey, secret-key Multikeys,
  base58, the strict Ed25519 checks and ML-DSA-44 key checks
  (`vouch_proof_rules`)
- **Protocol times** (`vouch_time_rules`), the **root of trust** with robot
  identity chains (`vouch_root_of_trust_rules`), **identity recovery**
  (`vouch_recovery_rules`), and **reasoned actions** with the intent recheck
  (`vouch_reasoning_rules`)
- **Robotics**: every robotics check and builder behind one JSON entry point
  (`vouch_robotics_call`, `vouch_robotics_call_limited`), long logs checked in
  segments, and builders for a signer the core does not hold
- **The verifier's decision**: shape, trusted issuers, proofs, the delegation
  chain, status, the passport and the replay identity, with the host supplying
  keys, fetched documents and status lists
- **Issuance**: intent checks, lifetime, parent grants and grant-chain links,
  the window clamp and the proof (or a signing input for a KMS or backend signer)
- **Grant chains and attenuation**: grant digests, chain binding and the rule
  that no step is broader than the one before it
- **Authority state, lineage and live passes**: build and verify, freshness,
  equivocation proofs, LivePass checks (one vitals service or M of N) and
  decayed trust

## Revoked DIDs and trace spans in the Rust SDK

`RevocationRegistry` (feature `sdk`) keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, implement `RevocationStore` and pass it to `RevocationRegistry::with_store`. `sdk::telemetry::enable` gives your tracer one span for each sign, delegate and verify.

## Heartbeats in the Rust SDK

With the `sdk` feature, an agent sends heartbeats and a program runs the vitals service that checks them, the same way as in Python, TypeScript and Go:

```rust
use std::{sync::Arc, time::Duration};
use vouch_core::sdk::{AgentIdentity, Vitals};

let vitals = Arc::new(Vitals::new(AgentIdentity::create()?)?);
let agent = AgentIdentity::create()?;
let live_pass = vitals.check(&agent.heartbeat(vitals.did())?)?;

agent.start_heartbeats(&vitals, Duration::from_secs(60))?;
let latest = agent.live_pass();
agent.stop_heartbeats();
```

`sdk::HeartbeatSession` is the step-by-step form, and `canary::CanaryChain` holds the chain of secrets that links one heartbeat to the next. The timer sends a refused heartbeat again and starts a new session after a lapse. A broken canary chain is reported instead, because it means a second copy of the key is running.

## Who calls it

- The Python SDK (`vouch-protocol`) runs these rules through `core/python`, a
  PyO3 extension built into the package as `vouch._core`. Each wheel carries it,
  one per platform.
- The TypeScript SDK (`@vouch-protocol-official/sdk`) runs these rules through
  the WASM build, `@vouch-protocol-official/core-wasm`, which it depends on.
- The Go sidecar and its `signer` package run them through the C ABI, linking
  the `core/uniffi` static library with cgo.
- Swift and Kotlin/Java use the UniFFI bindings, and .NET, C and C++ use the C
  ABI.

Each SDK keeps only the host's jobs: fetching, stores, keys and its own API.

## Cross-implementation interop (the whole point)

Every cryptographic primitive is verified against shared vectors in
`test-vectors/`, and a proof built by the Rust core verifies in the TypeScript
SDK and vice versa. Proven by tests, not by assertion:

- `jcs`: Rust canonical output is byte-identical to the shared RFC 8785 vectors.
- `keys`: Rust derives the same Ed25519 public key from the shared seed (KAT).
- `data-integrity-eddsa-jcs-2022`: a NEW shared vector that the Rust core
  generated; both the Rust core and the TS SDK verify it AND reproduce the exact
  same `proofValue` (Ed25519/JCS/SHA-256 are deterministic). See
  `core/vouch-core/tests/interop_eddsa_vector.rs`.
- `hybrid`: Rust FIPS-204 verifies the SDK's `@noble/post-quantum` ML-DSA-44
  signature.
- `bitstring-status-list`: Rust decodes the Python-generated list and reports
  identical bits; `verify_status` agrees with the sample entries.

## Build and test

```
cd core/vouch-core && cargo test          # the core + all interop tests

cd core/wasm && ./build-npm.sh 0.1.0       # -> pkg/ (publishable) ; node smoke.mjs to smoke-test

cd core/uniffi && cargo build --release    # then generate bindings:
cargo run --release --bin uniffi-bindgen -- generate src/vouch_core.udl --language kotlin --out-dir generated/kotlin
cargo run --release --bin uniffi-bindgen -- generate src/vouch_core.udl --language swift  --out-dir generated/swift
cbindgen --config cbindgen.toml --crate vouch-core-uniffi --output generated/c/vouch_core.h
```

## Outputs

- **WASM**: `@vouch-protocol-official/core-wasm` (web target, runs in browser and
  Node). JS API uses base64 for binary and JSON strings for credentials. See
  `core/wasm/README.npm.md`, including the Node ESM `crypto` polyfill note for
  keygen/ML-DSA signing (browsers need nothing).
- **UniFFI**: Swift (`vouch_core.swift` + FFI header + modulemap) and Kotlin
  (`vouch_core.kt`) bindings, generated from `src/vouch_core.udl`.
- **C-FFI**: `generated/c/vouch_core.h` (cbindgen), a clean C API where every
  value is a C string (JSON or base64); returned strings are freed with
  `vouch_string_free`. For .NET P/Invoke, C/C++ and the Go sidecar (cgo).

For mobile, vendor the generated bindings + the Rust crate into the app package
and compile on the build server. An EAS build needs an
`eas-build-pre-install` hook to install the Rust toolchain (rustup + the Android
targets + cargo-ndk) so the core compiles for the device.

## Budgets, pacing, reputation and task limits

New in the next release. With the `sdk` feature, the Rust SDK has `sdk::BudgetVerifier`, `sdk::FileLimitStore`, `sdk::PaceKeeper`, `sdk::ReputationEngine`, `sdk::compile_task`, `sdk::TaskGrantGuard` and `sdk::IssuingEpochs`. The names match Python's, and so do the refusal words. The guide is at https://vouch-protocol.org/help/#limits-every-language

`sdk::FileLimitStore` keeps totals over a restart on Linux, macOS and Windows. The file and its folder have to be yours alone. On Windows the store reads who owns them and who may change them, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in the next release: a signed list of an operator's devices. Start with `sdk::enroll_census_device` and `sdk::build_census`.

The other pacing checks are there too, one function for each, such as `sdk::prove_position`, `sdk::check_pipeline_step`, `sdk::decide_step_admission`, `sdk::admit_workload` and `sdk::attest_restraint`. A function that makes a signed record takes your signer and signs it.
