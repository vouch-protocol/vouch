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
`vouch::AgentIdentity` holds an identity and signs with it. `vouch::Agent` is the same class under its older name, so code that uses `vouch::Agent` keeps working. (`vouch::AgentIdentity` is new in 4.5.0; on 4.4.1 use `vouch::Agent`)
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

`AgentIdentity::load()` opens the identity `vouch init` saved. `from_backend` signs with a key held in a key service.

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
- To accept a `did:web` or `did:webvh` caller, or to check a status list, give the guard your own `fetch_document`, `fetch_did_log` and `fetch_status_list` functions. `vouch::safe_fetch_did_document`, `safe_fetch_did_log` and `safe_fetch_json` below can do the fetching.
- The guard can also check a revocation list (`RevocationRegistry`), authority epochs (`AuthorityEpochs`), the calling workload (`SpiffeBindings`), agent cards (`check_agent_card`), OpenAI tool calls (`check_openai_tool_call`) and Hasura requests (`HasuraWebhook`), and hand each decision to your tracer (`GuardOptions::on_span`).

### Where revocations are kept, and trace spans

`vouch::RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, or to share them between servers, write your own `vouch::RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`vouch::telemetry::enable(hook)` gives your tracer one span for each sign, verify and live pass check, with the same names and fields as the Python SDK. A guard gives its own spans to its span option. Heartbeat checks give no span.

## Stop an agent from code (new in 4.5.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```cpp
vouch::Guard gate(vouch::Policy::load());
vouch::RevokeResult done = gate.revoke("did:key:z6Mk...");  // refused from its next call on
std::cout << done.message << "\n";
gate.unrevoke("did:key:z6Mk...");                           // let it in again
```

- `revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a path: `gate.revoke(std::filesystem::path("grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.revoked()` lists who is stopped. A script with no guard calls `vouch::revoke(what, "vouch-policy.json")`, `vouch::unrevoke` and `vouch::revoked`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `vouch::PolicyError`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Audit trail of every decision (new in 4.5.0)

A guard writes down every decision it makes, allowed or refused, before its answer goes back. You do not have to turn it on. The trail is `vouch-audit.jsonl` next to the policy file, or in the current folder for rules written in code. When the guard starts, it says where it records on `std::clog`. Read the trail with `vouch history <DID>`.

```cpp
vouch::Guard gate(vouch::Policy::load());
std::optional<std::string> where = gate.audit_path();  // nothing when recording is off

vouch::GuardOptions options;
options.audit = vouch::Audit::off();                                // record nothing
options.audit = vouch::Audit::file("logs/audit.jsonl").required();  // this file, and refuse a call it cannot record
options.audit = vouch::Audit::default_place().required();           // the default file, required
```

- An entry holds the time, the agent's DID, the action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds a tool call's arguments or a credential.
- The policy can say the same with `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}` or `"audit": {"required": true}`. The setting in code wins.
- When the default place cannot be written, the guard keeps serving and says how to fix it. A file you named that cannot be written stops the guard from starting with `vouch::PolicyError`. With `required()`, a call whose entry cannot be written is refused with `vouch::REASON_AUDIT_NOT_WRITTEN`.
- Several processes, in any language, can share one trail: every writer takes the same lock.

## Trust data

`vouch_trust.hpp` has status lists (`vouch::StatusList`), the narrowing check (`vouch::attenuation`), the root of trust (`vouch::root_of_trust`), fleet records (`vouch::VouchFleet::DeviceRegistry`), `did:key`, `vouch::multikey` and protocol times. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

In `vouch.hpp`, the same thing has the same name as in every other Vouch Protocol SDK. The earlier names keep working and give the same answer.

(The options form, with `VerifyOptions` and `trusted_root`, is new in 4.5.0; on 4.4.1 pass the values by position, with `verify_with_roots` for trusted roots.)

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

## Text rules

A call that sends text holding a zero character stops with a clear error.

## Help for errors

A `vouch::VouchError` has a `help()` text that says what to do next, in one or two plain sentences. `has_help()` tells you if there is one. The error message is the same as before. `vouch::help_for(reason)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a code: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it in `code()` on `vouch::VouchError`, with `has_code()` to tell you if there is one, and `vouch::code_for(reason)` looks it up. In C it is `vouch_code_for`, and the JSON answer of `vouch_verify_delegated_chain` has a `code` key.

## Check a credential with your agent

```cpp
#include "vouch.hpp"

vouch::Agent agent = vouch::Agent::create("agent.example");
agent.trust("did:web:partner.example", partner_public_key_b64);   // an issuer you accept

if (agent.verify(credential_json)) {
  vouch::Credential asked(credential_json);
  // Now check asked.action(), asked.target() and asked.resource() against the call.
}
```

`Agent::verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `Agent::trust`. A did:key counts only once you have named it.
- The signature is good, and that issuer's key made it.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`Agent::verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It does not check post-quantum signatures.** It refuses a credential that carries one. `vouch::verify_decision` checks those.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`Agent::verify_with(credential_json, public_key_b64)` is a smaller check. It checks the signature and the dates under the key you give. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `Agent::verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```cpp
// You fetched the list. The URL is in credentialStatus.statusListCredential.
vouch::VerifyOutcome outcome =
    agent.verify(credential_json, vouch::StatusCheck::lists({{url, list_text}}));

// Or your own code checks the status.
vouch::VerifyOutcome outcome =
    agent.verify(credential_json, vouch::StatusCheck::by_caller());

if (!outcome.valid) std::cout << outcome.reason << "\n";
```

Fetch a list over https, and only from the website of an issuer you trust. `Agent::verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`Agent::load(did, seed_b64, public_key_b64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `vouch::VouchError`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```cpp
#include "vouch_audit.hpp"

vouch::AuditTrail trail("audit.jsonl");
trail.append("pay", "did:web:agent.example", "invoice-7");
std::cout << trail.verify(); // {"ok":true, ...}
```

## Fetch safely, and sign through the sidecar

`vouch_fetch.hpp` gets DID documents, did:webvh logs and status lists over https from public addresses only, and `vouch_sidecar.hpp` has `vouch::SidecarClient`, which asks the signing sidecar to sign so the key stays out of your program. For https you give `vouch::Network::tls` your own TLS function, because this SDK adds no TLS library. Both headers need POSIX sockets and `-pthread`.

```cpp
#include "vouch_sidecar.hpp"

vouch::SidecarClient sidecar;  // http://127.0.0.1:8877
std::string credential = sidecar.sign(R"({"action":"read","target":"crm","resource":"customers/7"})");
```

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

## Budgets, pacing, reputation and task limits

New in the next release. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `vouch::BudgetVerifier`, `vouch::FileLimitStore` (`vouch_limits.hpp`), `vouch::pacing::PaceKeeper` (`vouch_pacing.hpp`), `vouch::reputation::ReputationEngine` (`vouch_reputation.hpp`), `vouch::governor::TaskGrantGuard` (`vouch_governor.hpp`). The guide is at https://vouch-protocol.org/help/#limits-every-language

`vouch::FileLimitStore` keeps totals over a restart on Linux and macOS. It does not open on Windows, because there it cannot check who else may change the file. Use `vouch::MemoryLimitStore` there, or keep the file on Linux or macOS.

Also new in the next release: a signed list of an operator's devices. Start with `vouch::pacing::enroll_census_device` and `vouch::pacing::build_census`.

The rest of the pacing profile is there too (new in the next release): proven ordering, the pipeline bound, sequential delays, sealed concerns, registered steps, redlines, disclosure rounds, oversight, compute custody and proof of restraint. There is one function for each rule in `vouch::pacing`, in the `vouch_pacing_<part>.hpp` headers that `vouch_pacing.hpp` includes. Start with `vouch::pacing::prove_position` or `vouch::pacing::register_concern`.
