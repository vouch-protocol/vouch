# Vouch Protocol C bindings

These are the **C bindings shipped with the core**, not a separate code SDK. The
canonical Rust core (`vouch-core`) exposes a plain C ABI through a
cbindgen-generated header, and this directory packages that header plus a
prebuilt shared library and a working example. C and C++ programs (and anything
that can call C, including .NET P/Invoke) link against it. Apache-2.0.

**Reference:** the Rust core behind this header is on [docs.rs](https://docs.rs/vouch-core), and the wrapper packages, the policy file and the refusal reasons are in the [developer reference](https://vouch-protocol.org/reference/).

```
sdks/cpp/
  include/vouch_core.h     the C header (cbindgen-generated)
  include/vouch.hpp        the C++ layer: identities, signing, verifying
  include/vouch_guard.hpp  the C++ guard: may this call run?
  lib/libvouch_core_uniffi.so   prebuilt shared library (linux-x64)
  examples/example.c       a working example + Makefile
  CMakeLists.txt           CMake build of the example
  build-native.sh          rebuild the library + header from the core
```

## What it gives you

JCS canonicalization, Ed25519, did:key/multikey, Data Integrity proofs
(eddsa-jcs-2022), credential verify, delegation (build a link, validate a chain's
time-bound rule), dual-proof ML-DSA-44 verify (the earlier composite proof is refused), and
BitstringStatusList revocation. `vouch.hpp` wraps the whole C ABI for C++.
`vouch::AgentIdentity` holds an identity and signs with it. `vouch::Agent` is the same class under its older name, so code that uses `vouch::Agent` keeps working.
`AgentIdentity::verify` decides on the Rust core and accepts the agent's own
credentials and those of issuers named with `AgentIdentity::trust(did, public_key)` (a
did:key only once named, and a short-lived credential once), and
`vouch_robotics_call` / `vouch_robotics_call_limited` reach every robotics check
and builder, with the host's limits for long logs. A curated robotics surface in the
`vouch::robotics` namespace verifies a robot credential (classical or hybrid
post-quantum), mints and verifies identity, checks regulatory conformance, verifies
a passport, and checks a physical action. The black-box head, perception segment and
robot credential checks take the moment to check at (`now_iso`, empty or NULL for the host
clock). Every value crossing the ABI is a NUL-terminated
UTF-8 C string: JSON for credentials and proofs, base64 for binary. Returned
strings are heap allocated and must be freed with `vouch_string_free`. On error a
function returns NULL and writes a message to the `err_out` argument (also freed
with `vouch_string_free`).

## Quickstart

```c
#include "vouch_core.h"
#include <stdio.h>

int main(void) {
    char *err = NULL;
    char *canon = vouch_canonicalize("{\"b\":1,\"a\":2}", &err);
    printf("%s\n", canon);          // {"a":1,"b":2} sorted: {"a":2,"b":1}
    vouch_string_free(canon);

    char *ok = vouch_verify_proof(signed_credential_json, public_key_base64, &err);
    // ok is "true" or "false"; on error ok is NULL and err holds the message.
    vouch_string_free(ok);
    return 0;
}
```

## Guard a call

`vouch_guard.hpp` (C++17) decides if a call may run. The policy says who may call and what they may do. Each credential works once.

```cpp
#include "vouch_guard.hpp"

vouch::Guard gate(vouch::Policy::load());  // reads vouch-policy.json

// Runs only when the call is allowed. Else it throws vouch::RefusedError.
std::string row = gate.run(credential, vouch::Call("read_customer", "customers/7"),
                           [] { return read_customer(7); });
```

- Rules in code: `vouch::Rules("crm").trusted_root(boss_did).allow("read_customer", "customers/**")`. Give it to `vouch::Guard` in place of the policy.
- To get the answer without running anything, call `gate.check(credential, call)`. Read `allowed()`. On a no, `help()` says what the caller can do next.
- For an MCP server, call `gate.check_tool_call(params_json, "customers/{id}")`. On a yes, run `tool()` with `arguments_json()`. Give it the tool's input schema too, as the last argument, when the tool has one.
- With more than one server, write a `vouch::ReplayStore` that they share, and give it as `GuardOptions::replay_store`.
- To accept a `did:web` or `did:webvh` caller, or to check a status list, give the guard your own `fetch_document`, `fetch_did_log` and `fetch_status_list` functions. The C++ package has no HTTP client.

## Help for errors

A `vouch::VouchError` has a `help()` text that says what to do next, in one or two plain sentences. `has_help()` tells you if there is one. The error message is the same as before. `vouch::help_for(reason)` looks up the help for a reason you already have.

## Build the example

With the Makefile (gcc or clang):

```
cd examples
make run
```

With CMake:

```
cmake -S . -B build
cmake --build build
./build/example
```

## Linking your own program

```
cc -I/path/to/sdks/cpp/include myprog.c -L/path/to/sdks/cpp/lib -lvouch_core_uniffi -o myprog
LD_LIBRARY_PATH=/path/to/sdks/cpp/lib ./myprog
```

For static linking, run `./build-native.sh` to produce `lib/libvouch_core_uniffi.a`
(around 50 MB) and link that instead. The prebuilt shared library here is
linux-x64; run `build-native.sh` on macOS or Windows to produce the `.dylib` or
`.dll`.

## Interop

The example reads the shared vector at `test-vectors/` and confirms it verifies
the shared signed credential and reproduces the identical proofValue, so a proof
built here matches every other Vouch SDK.
