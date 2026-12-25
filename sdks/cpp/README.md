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
UTF-8 C string: JSON for credentials and proofs, base64 for binary. So
`vouch.hpp` refuses a `std::string` that holds a zero character with a
`VouchError`, and the core always reads the whole text you pass. Returned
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

## Names shared with the other SDKs

In `vouch.hpp`, the same thing has the same name as in every other Vouch Protocol SDK. The earlier names keep working and give the same answer.

- `vouch::verify_with_keys(credential_json, options)` verifies a credential with the keys you hold. The options are `public_key_b64` (required), `mldsa44_public_key_b64`, `slhdsa128_public_key_b64`, `now`, `clock_skew_seconds`, `trusted_root` and `require_post_quantum`. .NET, Java and Swift use the same option names. The positional `verify_with_keys`, `verify_with_roots` and `verify_with_root_keys` are the earlier forms.
- `trusted_root` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `vouch::attach_proof` adds one signature (Ed25519) to a finished credential.
- `vouch::generate_slhdsa128` makes an SLH-DSA key pair. `vouch::slhdsa128_generate` is its earlier name.

```cpp
vouch::VerifyOptions options;
options.public_key_b64 = public_key;
options.trusted_root = "did:web:yourcompany.com";
std::string answer = vouch::verify_with_keys(credential_json, options);
```

There are three signatures: Ed25519, ML-DSA-44 and SLH-DSA. `verify_with_keys` always needs the Ed25519 signature. Giving the ML-DSA-44 key or the SLH-DSA key makes that signature required too.

## Help for errors

A `vouch::VouchError` has a `help()` text that says what to do next, in one or two plain sentences. `has_help()` tells you if there is one. The error message is the same as before. `vouch::help_for(reason)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a code: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it in `code()` on `vouch::VouchError`, with `has_code()` to tell you if there is one, and `vouch::code_for(reason)` looks it up. In C it is `vouch_code_for`, and the JSON answer of `vouch_verify_delegated_chain` has a `code` key.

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
