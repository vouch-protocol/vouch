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
time-bound rule), post-quantum proof sets with ML-DSA-44 or ML-DSA-65, made and asked for by
default (the earlier composite proof is refused), and
BitstringStatusList revocation. `vouch.hpp` wraps the whole C ABI for C++.
`vouch::AgentIdentity` holds an identity and signs with it.
`AgentIdentity::verify` decides on the Rust core and accepts the agent's own
credentials and those of issuers named with `AgentIdentity::trust(did, public_key, mldsa_public_key)` (a
did:key only once named, and a short-lived credential once), and
`vouch_robotics_call` / `vouch_robotics_call_limited` reach every robotics check
and builder, with the host's limits for long logs. A curated robotics surface in the
`vouch::robotics` namespace verifies a robot credential (classical or hybrid
post-quantum), mints and verifies identity, checks regulatory conformance, verifies
a passport, and checks a physical action. The black-box head, perception segment and
robot credential checks take the moment to check at (`now_iso`, empty or NULL for the host
clock). Robot credentials carry two proofs by default, the Ed25519 proof and an ML-DSA-44
proof beside it: a builder's params give the signer's `mldsaSecretKey` and `mldsaPublicKey`,
or `"postQuantum": false` for the Ed25519 proof alone. Each robot check takes a last
`post_quantum_json` argument, `{"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}`.
Empty keeps the default rule, which asks for both proofs: pin the issuer's ML-DSA key, or set
`requirePostQuantum` false to accept the Ed25519 proof alone. `vouch::robotics::proof_reference`
gives the reference one record makes to another signed record. Every value crossing the ABI is a NUL-terminated
UTF-8 C string: JSON for credentials and proofs, base64 for binary. So
`vouch.hpp` refuses a `std::string` that holds a zero character with a
`VouchError`, and the core always reads the whole text you pass. Returned
strings are heap allocated and must be freed with `vouch_string_free`. On error a
function returns NULL and writes a message to the `err_out` argument (also freed
with `vouch_string_free`).

`AgentIdentity::load()` opens the identity `vouch init` saved. `from_backend` signs with a key held in a key service.

## Start here (new in 5.0.0)

Build the library once. You need Rust for this step.

```
cd sdks/cpp
mkdir -p lib
./build-native.sh
```

Save this as `start.cpp` in `sdks/cpp`. It signs an action, checks it, gives a
helper a permission, and guards a call.

```cpp
#include <iostream>
#include "vouch_guard.hpp"

int main() {
  // Sign one action.
  vouch::AgentIdentity boss = vouch::AgentIdentity::create();
  std::string credential = boss.sign("read_customer", "crm", "customers/7");

  // Verify it.
  std::cout << boss.verify(credential) << "\n";  // 1

  // Delegate: the helper may read customers for you.
  vouch::AgentIdentity helper = vouch::AgentIdentity::create();
  std::string grant = boss.delegate(helper.agent_line(), "read_customer", "crm", "customers");
  vouch::SignOptions under;
  under.parent_credential = grant;
  std::string asked = helper.sign("read_customer", "crm", "customers/7", under);

  // Guard: the function runs only when the call is allowed. Both credentials
  // carry two proofs, Ed25519 and ML-DSA. The guard pins only the boss: the
  // grant names the helper's ML-DSA key, because it was made with its line.
  vouch::Guard gate(vouch::Rules("crm")
                        .trusted_root(boss.did())
                        .trust_key(boss)
                        .allow("read_customer", "customers/**"));
  std::string row = gate.run(asked, vouch::Call("read_customer", "customers/7"),
                             [] { return std::string("customer 7"); });
  std::cout << row << "\n";  // customer 7
}
```

Then build and run it:

```
g++ -std=c++17 -Iinclude start.cpp -o start -Llib -lvouch_core_uniffi -pthread
LD_LIBRARY_PATH=lib ./start
```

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
- Pin each signer's keys with `trust_key(did, ed25519_multikey, mldsa_multikey)`, or `trust_key(identity)` for an identity you hold. A did:key names only the Ed25519 key, so the guard needs the ML-DSA key pinned to check the post-quantum proof. An agent you gave a grant to needs no pin when the grant names its key: `boss.delegate(helper.agent_line(), ...)`. A DID's keys are pinned once.
- To get the answer without running anything, call `gate.check(credential, call)`. Read `allowed()`. On a no, `help()` says what the caller can do next.
- For an MCP server, call `gate.check_tool_call(params_json, "customers/{id}")`. On a yes, run `tool()` with `arguments_json()`. Give it the tool's input schema too, as the last argument, when the tool has one.
- With more than one server, write a `vouch::ReplayStore` that they share, and give it as `GuardOptions::replay_store`.
- To accept a `did:web` or `did:webvh` caller, or to check a status list, give the guard your own `fetch_document`, `fetch_did_log` and `fetch_status_list` functions. `vouch::safe_fetch_did_document`, `safe_fetch_did_log` and `safe_fetch_json` below can do the fetching.
- The guard can also check a revocation list (`RevocationRegistry`), authority epochs (`AuthorityEpochs`), the calling workload (`SpiffeBindings`), agent cards (`check_agent_card`), OpenAI tool calls (`check_openai_tool_call`) and Hasura requests (`HasuraWebhook`), and hand each decision to your tracer (`GuardOptions::on_span`). A card that lists the Vouch Protocol A2A extension (`vouch::A2A_EXTENSION_URI`) has its credential in that entry: see [the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).

### Where revocations are kept, and trace spans

`vouch::RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, or to share them between servers, write your own `vouch::RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`vouch::telemetry::enable(hook)` gives your tracer one span for each sign, verify and live pass check, with the same names and fields as the Python SDK. A guard gives its own spans to its span option. Heartbeat checks give no span.

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a credential in the `Vouch-Credential` header that names this action and this exact request. It gives the same answers as the Python and TypeScript guards, and the refusal to send back (401, 403, 413 or 503).

```cpp
vouch::HttpCall call{"POST", "https", target};          // the path and query as sent
call.headers = headers;                                  // every header line, in order
call.read_body = [&](size_t max) { return read_at_most(max + 1); };
vouch::HttpDecision d = vouch::HttpGuard(gate).check(call, {"charge"});
if (!d.allowed()) respond(d.status, d.content_type, d.body);
```

Include `vouch_http_guard.hpp`. Give the handler `d.request_body`, the bytes that were checked.

To hold a spending cap to what a request spends, name the amount and say where it is:

```cpp
vouch::HttpRoute pay;                    // POST /pay/5: the path says it
pay.action = "pay";
pay.amount = "path:total";
pay.params = {{"total", "5"}};           // what your router matched
vouch::HttpRoute charge;                 // POST /charge with {"total": 5}: the JSON body says it
charge.action = "charge";
charge.amount = "body:total";
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a request with a JSON body can carry it there, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it (new in 5.1.0). The credential then names the URL and `#sha256:` with the SHA-256 of the other members in canonical form (RFC 8785). A request that uses the body and a header is refused. On a route with its own `resource` or with `bind_body` off, the signature does not cover the body, so the guard does not look in it, and `looked_in_body` in the answer is false: use nothing from `vouchProtocol` there. Set `body_credential = true` to take a credential from the body there too. The guard then refuses a body it cannot read whole as JSON.
- `target` is the whole path the client asked for. A router that takes a prefix off, such as `/admin`, still counts: a credential for `/x` does not open `/admin/x`.
- `path:total` is a path parameter in `route.params`, and `body:total` is a member of the JSON body. Write the place your handler reads. Plain `total` works too, and the guard then looks in the path, then in the JSON body, or in the query on a `GET`. When it reads the amount outside the path, it logs once what to write. For the query, write `query:total`, and read it from the query and nowhere else. A request that also says the amount somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
- Beside an amount in the URL, a body the guard cannot look into, such as an upload, is refused. Set `route.body_has_no_amount = true` when the handler never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500 parts, and a `GET` has no body. Some servers read no further than that.
- Give `read_body` for every request, also for a `GET`. A body that cannot be read is refused.
- A resource such as `files/{path...}` could not work. Setting `route.resource` to it throws a `vouch::VouchError`.

To read the caller's workload from its mTLS client certificate, build the guard with a `PeerCertificate` (below) and set `call.peer_certificate` to the chain your TLS layer verified.

## Stop an agent from code (new in 5.0.0)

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

## Audit trail of every decision (new in 5.0.0)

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

## Heartbeats and live passes (new in 5.0.0)

An agent sends a signed heartbeat every interval. A vitals service checks it and gives back a live pass, which the agent sends with each call. Include `vouch_heartbeat.hpp` and build with `-pthread`.

```cpp
#include "vouch_heartbeat.hpp"

vouch::AgentIdentity agent = vouch::AgentIdentity::create();
vouch::Vitals vitals(vouch::AgentIdentity::create());
// The agent's line, from its owner: it names the second key.
vitals.trust_agent(agent.agent_line());

std::string live_pass = vitals.check(agent.heartbeat(vitals.did()));

// Or keep a fresh pass on a timer, then read agent.live_pass().
agent.stop_heartbeats();
agent.start_heartbeats(vitals, 60);
agent.stop_heartbeats();
```

Heartbeats and live passes carry two signatures, Ed25519 and ML-DSA (new in 5.1.0), and a check asks for both.

- The vitals service needs each agent's ML-DSA key before its first heartbeat: `vitals.trust_agent(agent_line)`, or `Vitals::Options::agent_keys`. Take the line from the agent's owner, never from a heartbeat.
- An agent or service with no ML-DSA key is refused. Add one with `vouch init --add-post-quantum-key`.
- A guard or other checker needs the service's key too: `vouch::LivePass::verify(pass, vitals_did, "", 30, false, "", vitals_mldsa_key)`, or a pin in the policy's `trust.keys`.
- For an older peer, opt out on both sides: `post_quantum = false` to sign with one signature, `require_post_quantum = false` to check one.

A refusal is a `vouch::HeartbeatRefused` that says why in plain words, the same words as every other Vouch Protocol SDK. A vitals service never gives a pass to a heartbeat from its own DID or key. `vouch::HeartbeatSession` is the step-by-step form, and `vouch::CanaryChain` the chain of secrets that links one heartbeat to the next. To reach a vitals service on another machine, give `start_heartbeats` its DID and your own function that sends the heartbeat and returns the answer.

## The caller's workload (new in 5.0.0)

The guard can read the caller's SPIFFE ID from its TLS client certificate. An ID your code passes in then does not count.

```cpp
#include <vouch_guard.hpp>

vouch::GuardOptions options;
options.spiffe = bindings;  // which workload each agent runs as
options.peer_certificate = std::make_shared<vouch::PeerCertificate>(
    std::map<std::string, std::string>{{"example.org", ca_pem}}, verify);
call.peer_certificate = chain;  // DER or PEM, leaf first, from your TLS layer
```

Leave `verify` out: the core checks the signatures. Give it only to check them with your own TLS library. Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused by name.
`vouch::call_resource(arguments_json, "reports/{path}")` gives what a call must name as its resource.

## Trust data

`vouch_trust.hpp` has status lists (`vouch::StatusList`), the narrowing check (`vouch::attenuation`), the root of trust (`vouch::root_of_trust`), fleet records (`vouch::VouchFleet::DeviceRegistry`), `did:key`, `vouch::multikey` and protocol times. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

In `vouch.hpp`, the same thing has the same name as in every other Vouch Protocol SDK, and each thing has one name.

- `vouch::verify_with_keys(credential_json, options)` verifies a credential with the keys you hold. The options are `public_key_b64` (required), `mldsa_public_key_b64`, `slhdsa128_public_key_b64`, `now`, `clock_skew_seconds`, `trusted_root` and `require_post_quantum`. .NET, Java and Swift use the same option names.
- `trusted_root` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `vouch::attach_proof` adds one signature (Ed25519) to a finished credential.
- `vouch::generate_slhdsa128` makes an SLH-DSA key pair.

```cpp
vouch::VerifyOptions options;
options.public_key_b64 = public_key;
options.trusted_root = "did:web:yourcompany.com";
std::string answer = vouch::verify_with_keys(credential_json, options);
```

There are three signatures: Ed25519, ML-DSA (ML-DSA-44 or ML-DSA-65; the key's length says which) and SLH-DSA. `verify_with_keys` always needs the Ed25519 signature. It also needs a post-quantum signature, unless `require_post_quantum` is false. Giving the ML-DSA key or the SLH-DSA key makes that signature required too.

## Text rules

A call that sends text holding a zero character stops with a clear error.

## Help for errors

A `vouch::VouchError` has a `help()` text that says what to do next, in one or two plain sentences. `has_help()` tells you if there is one. The error message is the same as before. `vouch::help_for(reason)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a code: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it in `code()` on `vouch::VouchError`, with `has_code()` to tell you if there is one, and `vouch::code_for(reason)` looks it up. In C it is `vouch_code_for`, and the JSON answer of `vouch_verify_delegated_chain` has a `code` key.

## Check a credential with your agent

```cpp
#include "vouch.hpp"

vouch::AgentIdentity agent = vouch::AgentIdentity::create("agent.example");
agent.trust("did:web:partner.example", partner_public_key_b64,   // an issuer you accept
            partner_mldsa_public_key_b64);

if (agent.verify(credential_json)) {
  vouch::Credential asked(credential_json);
  // Now check asked.action(), asked.target() and asked.resource() against the call.
}
```

`AgentIdentity::verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `AgentIdentity::trust`. A did:key counts only once you have named it.
- The signatures are good, and that issuer's keys made them: the Ed25519 one, and the post-quantum one under the ML-DSA key you gave to trust.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`AgentIdentity::verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`AgentIdentity::verify_with(credential_json, public_key_b64, mldsa_public_key_b64)` is a smaller check. It checks the signatures and the dates under the keys you give. A credential with a post-quantum proof needs the ML-DSA key. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `AgentIdentity::verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```cpp
// You fetched the list. The URL is in credentialStatus.statusListCredential.
vouch::VerifyOutcome outcome =
    agent.verify(credential_json, vouch::StatusCheck::lists({{url, list_text}}));

// Or your own code checks the status.
vouch::VerifyOutcome outcome =
    agent.verify(credential_json, vouch::StatusCheck::by_caller());

if (!outcome.valid) std::cout << outcome.reason << "\n";
```

Fetch a list over https, and only from the website of an issuer you trust. `AgentIdentity::verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`AgentIdentity::load(did, seed_b64, public_key_b64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `vouch::VouchError`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Post-quantum by default

`sign`, `delegate` and `issue_replica` put two proofs on each credential: one made with the Ed25519 key and one made with the ML-DSA key. `verify` asks for both.

A DID holds only the Ed25519 key. So when you trust an issuer, give its ML-DSA key too. The issuer reads it with `mldsa_public_key_b64()`.

```cpp
server.trust(partner_did, partner_public_key_b64, partner_mldsa_public_key_b64);
```

- `AgentIdentity::create` makes an ML-DSA-44 key. `AgentIdentity::create("", 300, "mldsa65-jcs-2024")` makes an ML-DSA-65 key instead. `vouch::generate_mldsa("ML-DSA-87")` makes an ML-DSA-87 key, but nothing signs or verifies with ML-DSA-87 yet.
- To sign with the Ed25519 key alone, set `post_quantum = false` in `SignOptions`, `DelegateOptions`, `ReplicaOptions`, `CallOptions`, `SignToolsOptions` or `TrustBuildOptions`, or pass `false` to `media::bind_media_identity(identity, members, false)`. An identity with no ML-DSA key, such as one loaded from an Ed25519 key alone or one whose key is held elsewhere, has to do this.
- To accept a credential with the Ed25519 proof alone, set `require_post_quantum = false` in `AgentVerifyOptions`, `VerifyOptions` or `IdentityChainOptions`, or `"requirePostQuantum": false` in the options of `verify_delegated_chain` and `media::c2pa_step`. This works only while you know no ML-DSA key for that issuer. Once you know one, its proof is always needed.
- Reasoned actions and escrow receipts carry the same two proofs. To sign one, give `mldsaSecretKey` and `mldsaPublicKey` beside the seed, or `"postQuantum": false`. To check one, give the signer's ML-DSA Multikey as `mldsaPublicKey` (the escrow's as `escrowMldsaPublicKey`), or `"requirePostQuantum": false` to accept the Ed25519 proof alone.
- An ML-DSA key is written as a Multikey that starts with "u". The older "z" form is refused.

## Signed records carry both signatures (new in 5.1.0)

Budgets, reputation receipts, governor records, audit heads and the other signed records carry two signatures, Ed25519 and ML-DSA, and a check asks for both. A signer with no ML-DSA key, or with its key held elsewhere, is refused. `vouch init --add-post-quantum-key` adds one to a saved identity. A check takes the signer's ML-DSA key from you, never from the record.

```cpp
#include <iostream>
#include "vouch_reputation.hpp"

vouch::AgentIdentity bank = vouch::AgentIdentity::create();
const std::string ed25519 = bank.did().substr(std::string("did:key:").size());
const std::string mldsa = vouch::multikey::encode_mldsa_public(
    vouch::detail::base64_bytes(bank.mldsa_public_key_b64()));

std::string receipt = vouch::reputation::build_state_receipt(
    bank, R"({"agent":"did:web:agent.example","interactionId":"i-1","action":"pay","result":"success"})");
std::cout << vouch::reputation::verify_state_receipt(receipt, ed25519, mldsa).allowed << "\n";
```

For records made with 5.0.0 or older, which have one signature, turn the check off with `require_post_quantum = false` (an argument, `BudgetVerifier::require_post_quantum(false)`, or `"requirePostQuantum": false` in a JSON request). To sign with the Ed25519 key alone, set `post_quantum = false`, or `"postQuantum": false`.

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

`signed_head` takes the signer's ML-DSA keys as `mldsaSecretKey` and `mldsaPublicKey`, and a check of that head takes its ML-DSA Multikey: `trail.verify(head, ed25519, mldsa)`.

## Fetch safely, and sign through the sidecar

`vouch_fetch.hpp` gets DID documents, did:webvh logs and status lists over https from public addresses only, and `vouch_sidecar.hpp` has `vouch::SidecarClient`, which asks the signing sidecar to sign so the key stays out of your program. For https you give `vouch::Network::tls` your own TLS function, because this SDK adds no TLS library. Both headers need POSIX sockets and `-pthread`.

```cpp
#include "vouch_sidecar.hpp"

vouch::SidecarClient sidecar;  // http://127.0.0.1:8877
std::string credential = sidecar.sign(R"({"action":"read","target":"crm","resource":"customers/7"})");
```

## More examples

Each block starts with the headers it needs. Put the headers at the top of your
file and the rest inside `main`. A heading marked "new in 5.0.0" uses
names that 4.4.0 does not have. `vouch_trust.hpp` has
`generate_did_key_identity()`, a quick way to get a DID and its key.

### Identities and keys (new in 5.0.0)

```cpp
#include <cstdlib>
#include "vouch.hpp"
#include "vouch_trust.hpp"

// An identity for your own domain, saved locked with a password.
vouch::AgentIdentity shop = vouch::AgentIdentity::create("shop.example.com");
std::string where = shop.save("a long passphrase");

// Open it again. VOUCH_KEY_PASSPHRASE unlocks it.
setenv("VOUCH_KEY_PASSPHRASE", "a long passphrase", 1);
vouch::AgentIdentity again = vouch::AgentIdentity::load(shop.did());

// A key that stays in a key service. Your function gets the bytes to sign in
// base64 and gives back the signature in base64.
auto service = vouch::root_of_trust::generate_did_key_identity();  // stands in for yours
std::string public_key = service.did.substr(std::string("did:key:").size());
vouch::AgentIdentity remote = vouch::AgentIdentity::from_backend(
    "did:web:shop.example.com", public_key, [service](const std::string& bytes_b64) {
      char* err = nullptr;
      return vouch::detail::take(
          vouch_ed25519_sign(service.seed_b64.c_str(), bytes_b64.c_str(), &err), err);
    });
// The ML-DSA key is not here, so it signs with the Ed25519 key alone.
vouch::SignOptions classical;
classical.post_quantum = false;
std::string paid = remote.sign("pay", "bank", "accounts/7", classical);
```

### Sign an agent card

```cpp
#include <iostream>
#include "vouch.hpp"

// The card exactly as you will serve it. Every address in it must be the agent's own.
vouch::AgentIdentity billing = vouch::AgentIdentity::create("agents.example.com");
std::string signed_card = billing.sign_agent_card(
    R"({"name": "Billing agent", "url": "https://agents.example.com/a2a"})");
std::cout << signed_card << "\n";
```

### Say how much, and hand on a smaller permission (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch.hpp"

vouch::AgentIdentity boss = vouch::AgentIdentity::create();
vouch::AgentIdentity helper = vouch::AgentIdentity::create();

// The helper may pay from this account, at most 50 each time.
vouch::DelegateOptions cap;
cap.max_spend = 50;
std::string grant = boss.delegate(helper.agent_line(), "pay", "bank", "accounts/7", cap);

vouch::SignOptions pay;
pay.parent_credential = grant;
pay.amount = 20;
std::string credential = helper.sign("pay", "bank", "accounts/7", pay);

// A third party accepts the helper because its permission starts at the boss.
vouch::AgentIdentity server = vouch::AgentIdentity::create();
server.trust(boss.did(), boss.public_key_b64(), boss.mldsa_public_key_b64());
vouch::AgentVerifyOptions from;
from.trusted_root = {boss.did()};
vouch::VerifyOutcome outcome = server.verify(credential, from);
std::cout << outcome.valid << " " << outcome.reason << "\n";
```

### Read a credential, and sign any JSON document (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch.hpp"
#include "vouch_trust.hpp"

vouch::AgentIdentity agent = vouch::AgentIdentity::create();
std::string credential = agent.sign("read", "crm", "customers/7");

// What it says. This reads it and does not verify it.
vouch::Credential read(credential);
std::cout << read.action() << " " << read.resource() << "\n";

// Is it well formed? The shape only, never trust.
std::string shape = vouch::check_structure_only(
    "{\"credential\":" + credential + ",\"now\":\"" + vouch::detail::iso_now() + "\"}");

// One signature on any JSON document, and the check.
auto key = vouch::root_of_trust::generate_did_key_identity();
std::string note = R"({"note":"shipped","order":7})";
std::string signed_note = vouch::attach_proof(note, key.seed_b64, key.did + "#key-1",
                                              "2026-07-01T00:00:00Z");
// build_proof gives the proof alone.
std::string proof = vouch::build_proof(note, key.seed_b64, key.did + "#key-1",
                                       "2026-07-01T00:00:00Z");

// The bytes that are signed, the same in every language.
std::string canonical = vouch::canonicalize(R"({"b":1,"a":2})");  // {"a":2,"b":1}
```

### Guard tool calls (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch_guard.hpp"

vouch::AgentIdentity agent = vouch::AgentIdentity::create();
vouch::Policy policy = vouch::Rules("crm")
                           .trusted_root(agent.did())
                           .trust_key(agent)  // both public keys of the caller
                           .allow("read_customer", "customers/**")
                           .policy();

// Ask the rules alone, for a caller you have already verified.
vouch::RuleDecision rule = policy.check(agent.did(), "read_customer", "crm", "customers/7");

vouch::Guard gate(policy);

// OpenAI: the credential comes beside the call.
std::string call = R"({"type":"function","id":"call_1",
  "function":{"name":"read_customer","arguments":"{\"id\": 8}"}})";
vouch::Decision openai = gate.check_openai_tool_call(
    call, agent.sign("read_customer", "crm", "customers/8"), "customers/{id}");

// A2A: give the card's text as you got it. This one carries no credential.
vouch::Decision card = gate.check_agent_card(R"({"name":"Billing agent"})");

// Hasura: call authenticate from your auth webhook with the request headers.
vouch::HasuraWebhook hook(gate, "https://db.example.com/v1/graphql");
vouch::HasuraResponse answer = hook.authenticate({});  // no credential: 401

// What to say after a no.
std::cout << vouch::help_for("credential already used") << "\n";
```

### More checks on a guard (new in 5.0.0)

Each is a function of yours, or a store you fill. A function that throws
refuses the call.

```cpp
#include <iostream>
#include "vouch_guard.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
auto registry = std::make_shared<vouch::RevocationRegistry>();
registry->revoke("did:web:rogue.example");

// Cancel every grant given before an authority's latest epoch. Pin both keys
// of the authority; a did:key already names the Ed25519 one.
const Json mldsa = Json::parse(vouch::generate_mldsa());  // stands in for the authority's
const std::string authority_mldsa = vouch::multikey::encode_mldsa_public(
    vouch::detail::base64_bytes(mldsa.at("public_b64").as_text()));
auto epochs = std::make_shared<vouch::AuthorityEpochs>(
    R"({"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH":{"ed25519":null,"mldsa":")" +
    authority_mldsa + "\"}}");

vouch::GuardOptions options;
options.replay_store = std::make_shared<vouch::MemoryReplayStore>(10000);
options.revocation_registry = [registry](const std::string& did) { return registry->is_revoked(did); };
options.authority_epochs = epochs;
// The workload a credential is tied to. The file is the one `vouch bind` writes.
options.spiffe = vouch::SpiffeBindings::from_file("bindings.json");
// Ask for a live session, and whether the authority still stands.
options.last_pulse = [](const std::string&) { return std::string("2026-07-01T00:00:00Z"); };
options.authority_source = [](const std::string&) { return std::string(R"({"status":"active"})"); };
// One span for each decision, to put on your tracer.
options.on_span = [](const std::string& span) { std::cout << span << "\n"; };

vouch::Guard gate(vouch::Rules("crm")
                      .trusted_root("did:web:boss.example")
                      .allow("read_customer", "customers/**"),
                  options);
```

### Sign the calls your agent makes (new in 5.0.0)

```cpp
#include "vouch_call.hpp"

vouch::AgentIdentity agent = vouch::AgentIdentity::create();

// Your own functions: each run is signed first.
vouch::SignToolsOptions for_reports;
for_reports.target = "reports-api";
auto tools = vouch::sign_tools(
    agent,
    {{"read_report", [](const std::string& arguments, const std::string& credential) {
        return arguments;
      }}},
    for_reports);
std::string report = tools["read_report"](R"({"id":3})");

// A tool on a guarded MCP server. The two functions are your MCP client.
vouch::McpSession session(
    [](const std::string& cursor) {
      return std::string(R"({"tools":[{"name":"read_customer","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}},
        "_meta":{"com.vouch-protocol/intent":{"resource":"customers/{id}"}}}]})");
    },
    [](const vouch::ToolRequest& request) { return std::string(R"({"content":[]})"); });
vouch::CallOptions options;
options.target = "crm";
// Each call carries both proofs, Ed25519 and ML-DSA. An identity whose key is
// held elsewhere sets options.post_quantum = false.
std::string result = agent.call(session, "read_customer", R"({"id":"7"})", options);
```

### Fetch safely (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch_fetch.hpp"

// Only public addresses are fetched. This one is this machine, so it throws.
try {
  vouch::safe_fetch_json("https://127.0.0.1/status.json");
} catch (const vouch::VouchError& refused) {
  std::cout << refused.what() << "\n";
}
```

### Cancelled credentials, narrowing and roots of trust (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch_trust.hpp"

auto issuer = vouch::root_of_trust::generate_did_key_identity();
const std::string url = "https://issuer.example.com/status/1";

// Make a list, cancel entry 7, and sign it before you publish it.
vouch::StatusList list(url);
list.revoke(7);
const std::string now = vouch::detail::iso_now();
std::string signed_list = vouch::attach_proof(
    vouch::build_status_list_credential(issuer.did, list, 3600, now), issuer.seed_b64,
    issuer.did + "#key-1", now);

std::string credential = "{\"issuer\":\"" + issuer.did + "\",\"credentialStatus\":" +
                         vouch::build_status_list_entry(url, 7) + "}";
std::string status = vouch::check_credential_status(
    credential, "{\"" + url + "\":" + signed_list + "}",
    vouch::detail::base64_encode(vouch::ed25519_public_from_did_key(issuer.did)), "", now, 30);
std::cout << status << "\n";  // reason: revoked

// Each link in a delegation chain must be no wider than the one before.
auto link = [](const std::string& from, const std::string& to, const std::string& resource) {
  return R"({"issuer":")" + from + R"(","subject":")" + to +
         R"(","intent":{"action":"read","target":"depot","resource":")" + resource +
         R"("},"validFrom":"2026-07-01T09:00:00Z","validUntil":"2026-07-01T12:00:00Z"})";
};
vouch::attenuation::Options at;
at.now_iso = "2026-07-01T10:00:00Z";
vouch::attenuation::Verdict wider = vouch::attenuation::validate_chain(
    {link("did:web:a.example", "did:web:b.example", "https://depot/shelves"),
     link("did:web:b.example", "did:web:c.example", "https://depot")},
    at);  // not valid: the second link asks for more

// Follow an agent's identity back to the organization behind it. Each link
// carries both proofs, Ed25519 and ML-DSA. A did:key names only its Ed25519
// key, so the verifier pins each issuer's ML-DSA key.
namespace rot = vouch::root_of_trust;
auto root = rot::generate_did_key_identity();
auto bank = rot::generate_did_key_identity();
auto agent = rot::generate_did_key_identity();
std::string recognized = rot::build_recognized_issuer(root, bank.did);
std::string identity = rot::build_agent_identity_credential(bank, agent.did, R"({"owner":"Acme"})");
vouch::IdentityChainOptions pins;
pins.mldsa_keys = {{root.did, root.mldsa_public_b64}, {bank.did, bank.mldsa_public_b64}};
vouch::IdentityChainResult found = rot::verify_identity_chain(identity, recognized, root.did, pins);
std::cout << found.ok << " " << found.issuer_did << "\n";
```

### Fleets of devices (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch.hpp"
#include "vouch_json.hpp"
#include "vouch_trust.hpp"

vouch::AgentIdentity fleet = vouch::AgentIdentity::create();
vouch::AgentIdentity device = vouch::AgentIdentity::create();
std::string grant = fleet.delegate(device.did(), "read", "depot", "shelves");
vouch::SignOptions under;
under.parent_credential = grant;
std::string action = device.sign("read", "depot", "shelves/3", under);

// Enroll the device, and cancel it when it is lost.
vouch::VouchFleet::DeviceRegistry registry;
registry.enroll(device.did(), grant);

// Offline: the grant and the action, checked under the fleet's key. Both
// carry two proofs; a did:key names only its Ed25519 key, so the ML-DSA keys
// are pinned as "mldsaKeys".
using vouch::detail::Json;
Json chain = Json::array();  // each credential as text
chain.push(Json::text(grant));
chain.push(Json::text(action));
Json options = Json::object();
options.set("nowIso", Json::text(vouch::detail::iso_now()));
Json mldsa_keys = Json::object();
for (const vouch::AgentIdentity* who : {&fleet, &device}) {
  mldsa_keys.set(who->did(), Json::text(vouch::multikey::encode_mldsa_public(
                                 vouch::detail::base64_bytes(who->mldsa_public_key_b64()))));
}
options.set("mldsaKeys", mldsa_keys);
std::string checked = vouch::verify_delegated_chain(
    chain.dump(), "{\"" + fleet.did() + "\":\"" + fleet.public_key_b64() + "\"}", options.dump());
std::cout << checked << "\n";
registry.revoke(device.did());
```

### Keys, DIDs and times (new in 5.0.0)

```cpp
#include <fstream>
#include "vouch.hpp"
#include "vouch_trust.hpp"

auto key = vouch::root_of_trust::generate_did_key_identity();

// A DID and its public key, both ways.
std::vector<uint8_t> raw = vouch::ed25519_public_from_did_key(key.did);
std::string did = vouch::did_key_from_ed25519_public(raw);

// A public key as one short text, and back.
std::string text = vouch::multikey::encode_ed25519_public(raw);
std::vector<uint8_t> back = vouch::multikey::decode(text).public_key;

// A time, read the one way every language reads it.
vouch::ProtocolInstant when = vouch::parse_protocol_time("2026-07-01T00:00:00Z");

// The whole history of a did:webvh identity, from its did.jsonl file.
std::ifstream file("../../test-vectors/did-webvh/example.jsonl");
std::string log((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
std::string resolved = vouch::verify_did_webvh_log(
    "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com", log,
    "2026-07-01T00:00:00Z");
```

### Post-quantum, group signing and recovery (new in 5.0.0)

The group and recovery functions take and give JSON text.

```cpp
#include "vouch.hpp"
#include "vouch_json.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
auto key = vouch::root_of_trust::generate_did_key_identity();
char* err = nullptr;

// An ML-DSA-44 signature next to the Ed25519 one.
Json mldsa = Json::parse(vouch::generate_mldsa());
std::string dual = vouch::sign_dual(
    "{\"issuer\":\"" + key.did + "\"}", key.seed_b64, mldsa.at("secret_b64").as_text(),
    mldsa.at("public_b64").as_text(), key.did + "#key-1", key.did + "#key-2",
    "2026-07-01T00:00:00Z");

// SLH-DSA-SHA2-128s, a second kind of post-quantum signature.
Json slh = Json::parse(vouch::generate_slhdsa128());
std::string signature = vouch::slhdsa128_sign(
    "{\"secretKey\":\"" + slh.at("secretKey").as_text() + "\",\"message\":\"aGVsbG8=\"}");

// Any 2 of 3 members make one normal Ed25519 signature.
Json group = Json::parse(vouch::threshold_generate_key(2, 3));
const std::string message = "cGF5IDc=";  // "pay 7"
Json commitments = Json::object();
std::vector<std::pair<Json, std::string>> members;  // a share and its nonces
for (size_t i = 0; i < 2; i++) {
  const Json& share = group.at("shares").as_list()[i];
  Json round = Json::parse(vouch::threshold_commit(share.dump()));
  commitments.set(share.at("identifier").as_text(), round.at("commitments"));
  members.emplace_back(share, round.at("nonces").as_text());
}
Json shares = Json::object();
for (const auto& [share, nonces] : members) {
  shares.set(share.at("identifier").as_text(),
             Json::text(vouch::threshold_sign_share(message, share.dump(), nonces, commitments.dump())));
}
std::string together = vouch::threshold_aggregate(message, commitments.dump(), shares.dump(),
                                                  group.at("group_public_key").dump());

// Split an identity between 3 people. Any 2 bring it back.
std::string parts = vouch::recovery_split_identity(key.seed_b64, 2, 3);
std::string restored = vouch::recovery_recover_identity(parts, key.did);
```

### Records you can check later (new in 5.0.0)

These take and give JSON text. The signer holds its Ed25519 seed and its ML-DSA key pair.

```cpp
#include <iostream>
#include "vouch_audit.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
auto key = vouch::root_of_trust::generate_did_key_identity();
const std::string public_b64 =
    vouch::detail::base64_encode(vouch::ed25519_public_from_did_key(key.did));
const std::string signer = "{\"did\":\"" + key.did + "\",\"verificationMethod\":\"" + key.did +
                           "#key-1\",\"created\":\"2026-07-01T00:00:00Z\",\"seed\":\"" +
                           key.seed_b64 + "\",\"mldsaSecretKey\":\"" + key.mldsa_secret_b64 +
                           "\",\"mldsaPublicKey\":\"" + key.mldsa_public_b64 + "\"}";

// Say what you expect before an action.
std::string committed = vouch::commit_outcome(
    "{\"signer\":" + signer +
    R"(,"claim":{"price":10},"settlement":{"method":"oracle","resolutionCriteria":"close"}})");

// A permission with limits, and a check against them.
std::string built = vouch::build_capability(
    "{\"signer\":" + signer +
    R"(,"to":"did:web:helper.example","attenuation":"{\"action\":[\"pay\"]}",)"
    R"("caveats":["{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}"],)"
    R"("validFrom":"2026-07-01T00:00:00Z","now":"2026-07-01T00:00:00Z"})");
const Json link = Json::parse(built).at("document");
Json ask = Json::object();
Json chain = Json::array();
chain.push(link.is_text() ? link : Json::text(link.dump()));
ask.set("chain", chain);
ask.set("context", Json::text(R"({"action":"pay","amount":50})"));
ask.set("rootIssuer", Json::text(key.did));
ask.set("now", Json::text("2026-07-01T00:10:00Z"));
const std::string mldsa = vouch::multikey::encode_mldsa_public(
    vouch::detail::base64_bytes(key.mldsa_public_b64));
std::string verdict = vouch::verify_capability(ask.dump(), [&](const std::string&) {
  // A did:key carries its Ed25519 key. The ML-DSA key is pinned beside it.
  return R"({"ed25519":null,"mldsa":")" + mldsa + "\"}";
});
std::cout << verdict << "\n";

// Announce a big action and make it wait, so a person can stop it.
std::string waiting = vouch::commit_intent(
    "{\"signer\":" + signer +
    R"(,"intent":{"action":"wire","target":"bank","resource":"accounts/7"},)"
    R"("reversibilityClass":"irreversible-financial","minSeconds":3600,)"
    R"("opensAt":"2026-07-01T00:00:00Z"})");
```

### Reasons, sessions and authority (new in 5.0.0)

```cpp
#include <iostream>
#include <fstream>
#include "vouch_audit.hpp"
#include "vouch_trust.hpp"

using vouch::detail::Json;
auto key = vouch::root_of_trust::generate_did_key_identity();

// Seal the reason for an action when you sign it.
std::string intent = R"({"action":"pay","target":"bank","resource":"accounts/7"})";
const Json pq = Json::parse(vouch::generate_mldsa());  // the signer's ML-DSA key pair
std::string reasoned = vouch::sign_reasoned_action(
    "{\"mldsaSecretKey\":\"" + pq.at("secret_b64").as_text() +
    "\",\"mldsaPublicKey\":\"" + pq.at("public_b64").as_text() +
    "\",\"seed\":\"" + key.seed_b64 + "\",\"issuerDid\":\"" + key.did +
    "\",\"verificationMethod\":\"" + key.did + "#key-1\",\"intent\":" + intent +
    ",\"justification\":{\"intent\":" + intent +
    R"(,"evidenceAnchors":[{"type":"tool_result","claim":"invoice approved",)"
    R"("ref":"urn:invoice:7","evidenceHash":"zQmExample"}]},)"
    R"("validFrom":"2026-07-01T00:00:00Z","credentialId":"urn:uuid:3"})");

// An authority says whether it still stands.
char* err = nullptr;
std::string state = vouch::detail::take(
    vouch_sign_authority_state(
        ("{\"issuerDid\":\"" + key.did +
         R"(","credentialId":"urn:uuid:4","authorityEpoch":1,"status":"active",)"
         R"("validFrom":"2026-07-01T00:00:00Z","validUntil":"2026-07-02T00:00:00Z",)"
         "\"mldsaSecretKey\":\"" + key.mldsa_secret_b64 + "\",\"mldsaPublicKey\":\"" +
         key.mldsa_public_b64 + "\","
         "\"seed\":\"" + key.seed_b64 + "\",\"verificationMethod\":\"" + key.did +
         R"(#key-1","created":"2026-07-01T00:00:00Z"})")
            .c_str(),
        &err),
    err);

// The next two read the shared test vectors in this repository.
auto read = [](const std::string& path) {
  std::ifstream file(path);
  return Json::parse(std::string((std::istreambuf_iterator<char>(file)),
                                 std::istreambuf_iterator<char>()));
};

// A live pass: proof that a session was just checked.
const Json sessions = read("../../test-vectors/trust-wrappers/vector.json");
const Json& one = sessions.at("livePass").at("cases").as_list()[0];
// This example pass has one signature. A pass has two by default.
vouch::LivePassCheck live = vouch::LivePass::verify(
    one.at("livePass").dump(), one.at("key").as_text(), one.at("now").as_text(), 30, false, "", "", false);
std::cout << live.ok << "\n";

// Proof that one key signed two different versions of a session. A check asks
// for both signatures: pass the agent's ML-DSA key after its Ed25519 key. This
// example proof has one signature, so it says so.
const Json twice = read("../../test-vectors/heartbeat-equivocation/vector.json");
std::string proven = vouch::verify_equivocation_proof(
    twice.at("cases").as_list()[0].at("proof").dump(),
    twice.at("ed25519").at("public_key_b64").as_text(), "", false);
std::cout << proven << "\n";
```

`vouch::verify_authority_state_bound(state_json, request_json)` checks a signed
authority state against the authorities you trust, with both their keys.

### Robots, media and messages (new in 5.0.0)

```cpp
#include <iostream>
#include "vouch_media.hpp"
#include "vouch_trust.hpp"

using vouch::Json;
auto key = vouch::root_of_trust::generate_did_key_identity();
auto chip = vouch::root_of_trust::generate_did_key_identity();

// A robot's identity, tied to its hardware. attestation is your hardware
// root's statement, as multibase. It carries two proofs: the Ed25519 proof and
// an ML-DSA-44 proof made with the key's ML-DSA key pair.
std::string robot = vouch::robotics::mint_robot_identity(
    key.seed_b64, R"({"robotDid":"did:web:arm-7.example.com","make":"Acme","model":"Arm",)"
                  R"("serial":"7","rootKind":"TPM","rootPublicMultibase":")" +
                      chip.did.substr(8) +
                      R"(","attestation":"uAQID","validFrom":"2026-07-01T00:00:00Z",)"
                      R"("mldsaSecretKey":")" + key.mldsa_secret_b64 + R"(","mldsaPublicKey":")" +
                      key.mldsa_public_b64 + R"("})");

// Sign a picture, and check who made it.
std::vector<uint8_t> picture = {'p', 'i', 'x'};
Json who = Json::object();
who.set("did", Json::text(key.did));
who.set("displayName", Json::text("Ana"));
who.set("mldsaSecretKey", Json::text(key.mldsa_secret_b64));
who.set("mldsaPublicKey", Json::text(key.mldsa_public_b64));
std::string record = vouch::media::sign_image_native(
                         picture, vouch::detail::base64_bytes(key.seed_b64), who)
                         .at("record")
                         .as_text();
Json keys = Json::object();
keys.set("mldsaPublicKey", Json::text(vouch::multikey::encode_mldsa_public(
                               vouch::detail::base64_bytes(key.mldsa_public_b64))));
bool genuine = vouch::media::verify_image_native(picture, record, keys).at("valid").as_boolean();

// Send a message to an agent by its DID, whatever the route.
struct Http : vouch::transport::Transport {
  std::string name() const override { return "http"; }
  bool can_route(const std::string&) override { return true; }
  std::optional<std::string> resolve(const std::string&) override {
    return "https://b.example/inbox";
  }
  std::string send(const std::string& wire, const std::string& to) override {
    return "delivered";  // send the wire text with your own client
  }
};
Json message = Json::object();
message.set("from", Json::text("did:web:a.example"));
message.set("to", Json::text("did:web:b.example"));
message.set("payload", Json::text(R"({"issuer":"did:web:a.example"})"));
std::string wire = vouch::transport::build_envelope(message).at("wire").as_text();
vouch::transport::TransportManager manager({std::make_shared<Http>()});
std::cout << manager.dispatch(wire).transport << "\n";
```

### Why a check failed (new in 5.0.0)

`vouch::verify_decision` takes one JSON request and answers in JSON. When the
credential is refused for its dates, `cause` says if the signature holds, and
`windowTime` is the signed time it ended or starts. When your revoked list
refuses it, `revokedEntry` names what is on the list.

```cpp
#include <iostream>
#include "vouch.hpp"
#include "vouch_json.hpp"

using vouch::detail::Json;
vouch::AgentIdentity agent = vouch::AgentIdentity::create();
std::string credential = agent.sign("read", "crm", "customers/7");

// Check it as if it were years later, so it has ended.
Json request = Json::object();
request.set("credential", Json::text(credential));
request.set("now", Json::text("2036-01-01T00:00:00Z"));
Json answer = Json::parse(vouch::verify_decision(request.dump()));
std::cout << answer.at("reason").as_text() << " " << answer.at("cause").as_text() << " "
          << answer.at("windowTime").as_text() << "\n";

// The same credential, today, with its agent on your revoked list.
request.set("now", Json::text(vouch::detail::iso_now()));
request.set("revokedList",
            Json::text("{\"version\":1,\"revoked\":[{\"did\":\"" + agent.did() +
                       "\",\"at\":\"2026-07-01T00:00:00Z\"}]}"));
Json stopped = Json::parse(vouch::verify_decision(request.dump()));
std::cout << stopped.at("reason").as_text() << " " << stopped.at("revokedEntry").as_text() << "\n";
```

### Limit how long a grant lasts, and leave things out of a rule (new in 5.0.0)

`credential.maxGrantLifetime` in the policy sets the longest a grant may last.
A rule's `except` list names what the rule does not cover. In a policy file they
look like this:

```json
{
  "version": 1,
  "credential": {"maxGrantLifetime": "30d"},
  "rules": [{"did": "*", "allow": [
    {"action": "read", "resource": "reports/**", "except": ["reports/pay/**"]}
  ]}]
}
```

In code, `Rules::from_json` sets the limit and `RuleOptions::except` sets the list:

```cpp
#include <iostream>
#include "vouch_guard.hpp"

vouch::AgentIdentity boss = vouch::AgentIdentity::create();
vouch::AgentIdentity helper = vouch::AgentIdentity::create();

vouch::RuleOptions not_pay;
not_pay.except = {"reports/pay/**"};
vouch::Policy policy =
    vouch::Rules::from_json(
        R"({"version":1,"target":"crm","credential":{"maxGrantLifetime":"30d"},"rules":[]})")
        .trusted_root(boss.did())
        .trust_key(boss)
        .allow("read", "reports/**", not_pay)
        .policy();

// The "except" list, asked of the rules alone.
std::cout << policy.check(boss.did(), "read", "crm", "reports/q1").allow << "\n";     // 1
std::cout << policy.check(boss.did(), "read", "crm", "reports/pay/7").allow << "\n";  // 0

// A grant for 90 days is longer than the limit, so the call is refused.
vouch::DelegateOptions long_grant;
long_grant.valid_seconds = 90 * 86400;
vouch::SignOptions under;
under.parent_credential = boss.delegate(helper.agent_line(), "read", "crm", "reports", long_grant);
std::string asked = helper.sign("read", "crm", "reports/q1", under);

vouch::Guard gate(policy);
vouch::Decision decision = gate.check(asked, vouch::Call("read", "reports/q1"));
std::cout << decision.allowed() << " " << decision.detail() << "\n";
```

### Gemini Robotics tool calls (new in 5.0.0)

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

Grants, the robot's calls, approvals and hand-overs carry two proofs, Ed25519 and ML-DSA-44, and both must hold.

```cpp
#include <iostream>
#include "vouch_robot_tools.hpp"

using vouch::Json;
namespace rb = vouch::robotics;

// A fresh key pair, for trying it out: seed_b64 and public_b64.
static Json new_keys() {
  char* err = nullptr;
  char* made = vouch_generate_ed25519(&err);
  Json keys = Json::parse(made);
  vouch_string_free(made);
  return keys;
}

// What another side trusts for a signer: both of its public keys.
static Json pin(const Json& keys, const Json& mldsa) {
  Json out = Json::object();
  out.set("ed25519", keys.at("public_b64"));
  out.set("mldsa", mldsa.at("multikey"));
  return out;
}

int main() {
  const Json operator_keys = new_keys();
  const Json operator_mldsa = Json::parse(vouch::generate_mldsa());
  const Json robot_keys = new_keys();
  const Json robot_mldsa = Json::parse(vouch::generate_mldsa());
  const std::string operator_did = "did:web:operator.example";
  const std::string robot_did = "did:web:robot.example";

  // The operator signs what this robot may do, once.
  rb::RobotGrantOptions grant_options;
  grant_options.robot = robot_did;
  grant_options.tools = {"move_arm"};
  grant_options.area = Json::parse(R"({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]})");
  grant_options.limits = Json::parse(R"({"maxForceN": 20, "maxSpeedMps": 0.5})");
  grant_options.valid = std::chrono::hours(1);
  grant_options.mldsa_secret_b64 = operator_mldsa.at("secret_b64").as_text();
  grant_options.mldsa_public_b64 = operator_mldsa.at("public_b64").as_text();
  const Json grant = rb::issue_robot_grant(operator_did, operator_keys.at("seed_b64").as_text(), grant_options);

  const rb::RobotTool move_arm{
      Json::parse(R"({"name": "move_arm",
                      "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
                      "robotTool": {"force": 0}})"),
      [](const rb::RobotCall&) { return Json::text("moved"); }};

  Json trust = Json::object();
  trust.set(operator_did, pin(operator_keys, operator_mldsa));

  rb::RobotToolsOptions options;
  options.mldsa_secret_b64 = robot_mldsa.at("secret_b64").as_text();
  options.mldsa_public_b64 = robot_mldsa.at("public_b64").as_text();
  options.near_humans = [] { return std::optional<bool>(false); };
  // The record sink: each decision line, before the tool runs.
  options.on_record = [](const std::string& line) { std::cout << line << "\n"; };

  rb::RobotTools tools({move_arm}, robot_did, robot_keys.at("seed_b64").as_text(), grant, trust, options);

  const Json arguments = Json::parse(R"({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2})");
  std::cout << tools.call("move_arm", arguments).dump() << "\n";  // {"output":"moved"}
}
```

- The record sink is `on_record`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- `trust`, `approvers`, `stop_authorities` and `peers` map each DID to a pin with both public keys: `{"ed25519": key, "mldsa": Multikey}`.
- `post_quantum = false` in `RobotToolsOptions`, `RobotGrantOptions` or `MotorCommand` is the opt-out: Ed25519 alone. The guard and the motor check log it. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `robot_peer_message` takes the sender's ML-DSA key pair beside its seed.
- The guard's copy of the robot's seed and ML-DSA secret key is wiped when the guard is destroyed.
- Give `check_motor_command` the robot's pin in `MotorCommand::robot_key`. A did:key robot needs it too, because its ML-DSA key is not in its DID.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).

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
`.dll`. The Linux library attached to a `c-v*` release needs glibc 2.17 or newer.

## Interop

The example reads the shared vector at `test-vectors/` and confirms it verifies
the shared signed credential and reproduces the identical proofValue, so a proof
built here matches every other Vouch SDK.

## Budgets, pacing, reputation and task limits

New in 5.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `vouch::BudgetVerifier`, `vouch::FileLimitStore` (`vouch_limits.hpp`), `vouch::pacing::PaceKeeper` (`vouch_pacing.hpp`), `vouch::reputation::ReputationEngine` (`vouch_reputation.hpp`), `vouch::governor::TaskGrantGuard` (`vouch_governor.hpp`). The guide is at https://vouch-protocol.org/help/#limits-every-language

`vouch::FileLimitStore` keeps totals over a restart on Linux, macOS and Windows. The file and its folder have to be yours alone. On Windows the store reads who owns them and who may change them, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in 5.0.0: a signed list of an operator's devices. Start with `vouch::pacing::enroll_census_device` and `vouch::pacing::build_census`.

The rest of the pacing profile is there too (new in 5.0.0): proven ordering, the pipeline bound, sequential delays, sealed concerns, registered steps, redlines, disclosure rounds, oversight, compute custody and proof of restraint. There is one function for each rule in `vouch::pacing`, in the `vouch_pacing_<part>.hpp` headers that `vouch_pacing.hpp` includes. Start with `vouch::pacing::prove_position` or `vouch::pacing::register_concern`.

## Job cards

One signed card for a whole job. It says what your agent, and every helper it makes, may do freely, only so many times, or only after asking you. The guard counts every call in one place, so the whole family shares one set of limits. Include `vouch_job.hpp`.

```cpp
auto store = std::make_shared<vouch::job::MemoryJobStore>();  // or vouch::job::FileJobStore(id, "", true)
vouch::JobCardOptions options;
options.to = agent.did();
options.tools_json = R"([{"name": "crm_lookup", "arguments": ["customer_id"]}])";
options.target = "acme-dev";
options.store = store;
options.approve = [](const std::string& screen, const std::string&) { std::cout << screen; return true; };
const std::string card = owner.job_card("Look up 20 customers", options);

vouch::GuardOptions guard_options;
guard_options.job_store = store;
vouch::Guard guard(vouch::Policy::load("vouch-policy.json"), guard_options);
```

Helpers and calls take one line each. The agent makes a helper for exactly the tools it needs, the helper signs a call, and the tool's server checks it:

```cpp
vouch::HelperOptions under;
under.parent_credential = card;  // only once, and only when VOUCH_GRANT does not name the card
vouch::AgentIdentity helper = agent.helper({"crm_lookup"}, under);
std::string request = helper.sign_call("crm_lookup", R"({"customer_id": "C1"})");

vouch::Decision decision = guard.check_call(request);  // never throws
// On a yes, run the tool with exactly the request's "arguments".
```

A helper's grant and its calls carry both signatures, Ed25519 and ML-DSA. A helper gets both keys when it is made, and its grant names them. The job card names the lead's keys when you make it for `agent.agent_line()`. So a guard has to know one thing: the owner's two keys, in `trust.keys`. A card for a DID alone, or a helper made with 5.0.0, names no second key: when the guard pins the owner with both keys, it checks that agent's Ed25519 signature, and the log names the agent. When the owner is not pinned this way, the guard refuses the call. To take one signature for every call, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and set `post_quantum = false` in `HelperOptions` and `SignCallOptions`.

Give the card once: after `helper` or `sign_call` worked with `parent_credential`, the agent keeps the card, and later calls need none. A helper is made only under a job card. When the server needs a live session, pass the live pass with the call: `vouch::CheckCallOptions with; with.live_pass = pass_json; guard.check_call(request, with);`. For a card counted at a vitals service, that is the job pass, with the session proof in `with.session_proof`.

A helper remembers its whole chain, so its own `sign`, `sign_call` and `helper` need no parent credential, and a helper of a helper counts against the same card. A helper may do only what its maker may. A call that is off the card, or outside the helper's grant, is not signed: the error says which tools it may use. A copy of an agent (`issue_replica`) gives back the copy as a `vouch::AgentIdentity` with its grant, `auto [copy, grant] = agent.issue_replica("read", "crm", "customers");`, and the copy remembers its grant too.

You can also sign each call yourself under the card, for the resource `vouch::job::call_resource(card_id, arguments_json)`, and give the guard the arguments as `Call::arguments`. A call that needs your yes waits as a request: sign it with `owner.sign_job_approval(card, request)` and hand it to `store->approve`. `owner.sign_job_stop(card)` signs a stop of that card, for `store->stop`. With no `options.store`, `job_card` counts in a new folder under `~/.vouch/jobs` and keeps the card there, and a guard with no job store counts in the folder the card names. Without that folder, every call under the card is refused.

A card counted at a vitals service needs two things with each call: that card's job pass (`Call::live_pass`) and a session proof (`Call::session_proof`), made with `vouch::job::session_proof(signed_call, session_seed, "", mldsa_secret_b64, mldsa_public_b64)` by the session keys the pass names. It has two signatures (new in 5.1.0). Make the ML-DSA pair with `vouch::generate_mldsa()` for each session, keep it in memory, and name its public key to the vitals service as `sessionMldsaKey`. A guard checks the second signature against that name. In MCP they go in `_meta`, the proof under `vouch::job::SESSION_PROOF_META_KEY`. `session_key_of`, `session_proof_problem` and `job_pass_context`, all in `vouch::job`, help the service and the caller check them.

Guards on several servers count one card at the vitals service it names (`vouch vitals --counter`). Include `vouch_job_vitals.hpp` and give each guard the counter there: `guard_options.job_store = std::make_shared<vouch::job::VitalsJobStore>("http://127.0.0.1:8088", vitals_did, store_id)`, where `store_id` is the card's `countedAt.store`, or the vitals DID when the card names `countedAt.vitals`. The guard sends each signed call to the vitals service, which checks it again, counts it and signs its answer. The guard believes only that service's answer to that very call, and asks once more, right before it allows the call, whether the job was stopped. Plain http goes only to this machine; use https for any other. The counter's answers carry two signatures (new in 5.1.0). The guard takes the service's ML-DSA key from the store (`mldsa_key`, what `vouch vitals` prints when it starts), from the policy's `trust.keys`, or from a card whose owner the policy pins. For an older service, set the store's `require_post_quantum` to false. A guard that reports tries signs its reports with both keys, so its identity needs an ML-DSA key, unless the policy sets `"signing": {"hybrid": false}`. When the counter cannot be reached, every call under the card is refused. A call can use a slot and still be refused, when its answer comes too late or the job was stopped in between, so a limit is never passed.

When the owner's key has an ML-DSA part, as `AgentIdentity::create` makes it, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44. The guard checks both.

### A helper with wrapped tools (new in 5.1.0)

Wrap your own functions once with `vouch::sign_tools`, and give it the helper. Each call is signed under the card the helper holds, and says exactly which arguments it is for. Include `vouch_call.hpp`.

```cpp
auto tools = vouch::sign_tools(helper, {
    {"crm_lookup", [&](const std::string& arguments, const std::string& credential) {
       return look_up(arguments, credential);  // your function: send both to the tool's server
     }},
});
std::string customer = tools.at("crm_lookup")(R"({"customer_id": "C1"})");
```

`helper.call(session, "crm_lookup", arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `post_quantum = false` signs with Ed25519 alone. A grant you pass in (`parent_credential`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. The server gives its guard the name, the arguments and the credential as one request, as `check_call` above takes it.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself (include `vouch_job_vitals.hpp`): `helper.start_heartbeats_at("http://127.0.0.1:8088")`. `job_pass` and `session_proof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A lead keeps the job card it made a helper under, and its wrapped tools and MCP calls sign the calls the card names under it. Its other tool calls are signed as before, as ordinary calls. `sign` and `delegate` stay under the card. A replica of a helper signs under the card too. The tools of a replica with no card sign ordinary calls: pass its grant as `parent_credential` to sign them under it. Handing on a part of the card (`delegate`) gives back the whole chain, for the other agent to sign with.
