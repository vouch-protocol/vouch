# Python SDK Reference

The Python SDK (`vouch-protocol` on PyPI) is the reference implementation.
Most complete surface; other languages mirror its API.

`import vouch` gives you the 42 names most programs need (`Agent`, `Signer`,
`Verifier`, `sign`, `verify`, `sign_tools`, `delegate`, `grant_chain`, `Guard`,
`Call`, `Decision`, `Policy`, `load_policy`, `StatusList`, `RevocationRegistry`,
`HeartbeatSession`, `AuditTrail` and a few more). Everything else is imported
from its module. The code is laid out by job:

| Folder | What is in it |
|---|---|
| `vouch.crypto` | `jcs`, `multikey`, `data_integrity`, `data_integrity_hybrid`, `merkle` |
| `vouch.did` | `web`, `webvh`, `key` |
| `vouch.keys` | `store`, `kms`, `keyfile`, `source` |
| `vouch.identity` | `root_of_trust`, `recovery`, `fleet`, `threshold` |
| `vouch.delegation` | `grants`, `attenuation`, `replica` |
| `vouch.status` | `list`, `registry`, `authority` |
| `vouch.heartbeat` | `session`, `scheduler`, `validator`, `trust`, `voucher`, `canary`, `quorum`, `behavioral`, `conformance`, `intent`, `lineage` |
| `vouch.accountability` | `outcomes`, `audit_trail`, `transparency`, `flight_recorder` |
| `vouch.guard` | the guard engine and its adapters (`mcp`, `fastapi`, `hasura`, `openai`, `a2a`) |
| `vouch.policy` | the policy file reader and the rule matcher |
| `vouch.profiles` | `robotics`, `pacing`, `budgets`, `reasoning`, `reputation`, `media`, `transport` |
| `vouch.servers` | `mcp_signer`, `media`, `validator`, `sidecar` (the client) |
| `vouch.tools` | `fence`, `scan`, `trifecta`, `onboard`, `conformance`, `cache`, `ratelimit`, `metrics` and more |
| `vouch.integrations` | the framework wrappers |

## Install

```bash
pip install vouch-protocol                # core: signing, verifying, delegation, revocation, the guard engine, heartbeat
pip install "vouch-protocol[mcp]"         # + the MCP guard (vouch.guard.mcp)
pip install "vouch-protocol[fastapi]"     # + FastAPI route guard
pip install "vouch-protocol[mcp-signer]"  # + the MCP signer server (vouch-mcp-signer)
pip install "vouch-protocol[langchain]"   # + a framework integration (one extra per framework)
pip install "vouch-protocol[all]"         # everything
```

Each profile, server, guard adapter and framework integration has an extra of
the same name: `robotics pacing budgets reasoning reputation media transport mcp
fastapi hasura mcp-signer validator media-server yaml redis metrics langchain
langgraph crewai autogen openai a2a goose mlflow safetensors n8n adk vertex
streamlit aws gcp all`. The post-quantum profile is part of the core install.

## Identity

```python
from vouch import generate_identity, Signer

# Generate a new agent identity
keys = generate_identity("agent.example.com")  # returns KeyPair (add post_quantum=True for the ML-DSA-44 key)
# keys.did                = "did:web:agent.example.com"
# keys.private_key_jwk    = JWK JSON string (store securely)
# keys.public_key_jwk     = JWK JSON string (publish in DID Doc)

# Create a signer (constructor takes the private key JWK and the DID)
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

# Reload an existing identity from your own key store the same way:
# read the stored private_key_jwk and did, then construct a Signer.
signer = Signer(private_key=stored_private_key_jwk, did="did:web:agent.example.com")
```

For everyday use, `Agent` keeps the identity for you: `Agent()` makes an
identity and saves it to the most secure store available (`Agent(persist=False)`
keeps it in memory), `Agent.load(private_key_jwk, did)` rehydrates one, and
`agent.sign(action=..., target=..., resource=...)` signs. `vouch.open_keystore()` opens the keystore at
`~/.vouch/keys` (`$VOUCH_DIR/keys`), and `vouch.resolve_did(did)` fetches a DID
document (a `did:key` offline; `did:web` and `did:webvh` over the network).

The one environment variable that names a signing key is `VOUCH_KEY`: a path to
a key file, `keyring:<did>`, `kms:aws:<key>` or `kms:gcp:<key version>`, the key
itself, or `ephemeral` for a throwaway key. `VOUCH_DID` names the identity, and
`VOUCH_KEY_PASSPHRASE` unlocks a locked key. `vouch init --env` prints the
`export` lines.

## Credential issuance

```python
# sign() builds and signs in one step. The issuer DID comes from the signer.
signed = signer.sign(
    intent={
        "action": "submit_claim",     # required
        "target": "claim:HC-001",      # required
        "resource": "https://insurance.example.com/claims/HC-001",  # required
    },
    valid_seconds=300,                 # default 300 (5 minutes); a whole number above zero
    reputation_score=90,               # optional, issuer's reputation assertion
    delegation_chain=[...],            # optional, list of prior links
    credential_status={                # optional, BitstringStatusList entry
        "id": "...#42",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "42",
        "statusListCredential": "https://issuer.example/status/1",
    },
)
# signed is a dict ready to JSON-serialize and send
```

## Post-quantum issuance

```python
keys_pq = generate_identity("agent.example.com", post_quantum=True)
signer_pq = Signer(private_key=keys_pq.private_key_jwk, did=keys_pq.did)
signed_pq = signer_pq.sign_hybrid(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
# signed_pq["proof"] is an array of two proofs, one "eddsa-jcs-2022"
# and one "mldsa44-jcs-2024", over the same document

# The post-quantum library is bundled with pip install vouch-protocol. The
# verifier needs the ML-DSA-44 key as well as the Ed25519 key. A did:web DID
# lists it in its DID document; for a local check, pass it.
import vouch
ok, passport = vouch.verify(
    signed_pq,
    public_key=keys_pq.public_key_jwk,
    mldsa44_public_key=signer_pq.public_key_mldsa44(),
)
```

## Verification

```python
from vouch import Verifier

# verify returns a (is_valid, passport) tuple
outcome = Verifier.verify(signed, public_key=keys.public_key_jwk)
is_valid, passport = outcome

if is_valid:
    p = passport
    print(f"Agent {p.sub} did {p.intent['action']} on {p.intent['resource']}")
else:
    print("Rejected:", outcome.reason)
```

What a "valid" answer means:

- The proof was checked. With no `public_key`, the verifier finds the key from
  the issuer's did:key, did:web or did:webvh. With no key at all, it refuses:
  "no key to check the signature with".
- Every proof is made for `assertionMethod` by a verification method of the
  issuer's own DID, `vouchVersion` is supported, `intent.resource` is a
  non-empty string, and the validity window holds (clock skew 0 to 120
  seconds, 30 by default).
- `credentialStatus` was checked, unless you pass `check_status=False`.
- A delegation chain starts at one of the trusted roots (`trusted_roots=`, or
  the `trust.roots` of a policy you pass as `policy=`). A library verifier reads
  only what it is given. `vouch trust` writes `trust.roots` in
  `$VOUCH_DIR/policy.json`, which only the command-line tools read.
- The credential had not been accepted before. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. Turn it
  off for one check with `replay_store=False`, or share it across servers with
  `replay_store=RedisNonceTracker(redis.Redis.from_url("redis://cache:6379"))`.
  Single use covers credentials valid for 12 hours or less; a longer-lived
  one, such as a badge, is meant to be shown many times and is not remembered
  (`max_replay_window=` moves that line).

The answer also carries `.reason`, a short fixed explanation when it is not
valid. To check only a credential's shape and dates, with no signature check,
call `Verifier.check_structure_only(credential)`. It never says who made the
credential, so use it to reject junk early, never to trust one.

To apply a policy file's `trust`, `credential`, `checks` and `network` sections,
pass `policy=`: `vouch.verify(credential, policy=load_policy())`. A credential
from an issuer the policy does not trust comes back not valid.

The async form resolves DIDs concurrently and caches them. It takes the same
arguments and returns the same answer:

```python
from vouch import Verifier

async def main():
    is_valid, passport = await Verifier.averify(signed, public_key=keys.public_key_jwk)
```

On an instance, `await Verifier(...).acheck_vouch_credential(...)` is the async
twin of `check_vouch_credential`.

## Guards

To decide whether a call may run, use a guard. `Guard(load_policy())` reads the
policy file `vouch-policy.json` and `guard.check(credential, Call(action=...,
resource=...))` returns a `Decision` (`.allowed`, `.reason`, `.detail`,
`.passport`, `.rule_id`). The same engine sits behind `vouch.guard.require` for
functions, `vouch.guard.mcp`, `vouch.guard.fastapi`, `vouch.guard.hasura`,
`vouch.guard.openai` and `vouch.guard.a2a`. Every guard keeps a credential to
one hour by default, binds it to the exact call, accepts it once, and always
applies the rules. See `reference/integrations.md` for the code.

To sign a list of tools in one line, use `vouch.sign_tools([...])`.

## Session Vouchers (Heartbeat Protocol)

```python
from vouch.credential import build_session_voucher

voucher = build_session_voucher(
    subject_did="did:web:agent.example.com",
    validator_dids=["did:web:validator.example.com"],
    decay_lambda=0.01,          # trust decay rate per second
    initial_trust=1.0,          # starting trust
    max_ttl_seconds=3600,       # hard expiry
    scope=["read", "write"],
    valid_seconds=120,
)
```

Then orchestrate with `HeartbeatSession(subject_did=..., signer=..., audience=<validator DID>)` (the agent signs every heartbeat request) and validate with `HeartbeatValidator`. A validator signs the voucher it issues with `vouch.credential.sign_session_voucher`, and a verifier checks it with `verify_session_voucher(voucher, validator_public_key)`. The pieces live in `vouch.heartbeat.session`, `.scheduler`, `.validator`, `.voucher` and `.trust`. Each new session names the one it follows, and two sessions opened after the same one by the same key prove a copied key (`vouch.heartbeat.lineage`).
See `reference/state-verifiability.md`. For budgets, rate limits and audit trails, see `reference/budgets-limits-audit.md`.

## Trust Entropy decay

Verifiers consume the SessionVoucher's `decayLambda` to compute current trust:

```python
from vouch.heartbeat.trust import compute_trust_at, check_trust_threshold
from datetime import datetime, timezone

trust = compute_trust_at(session_voucher, at_time=datetime.now(timezone.utc))
# trust = initialTrust * exp(-decayLambda * elapsed_seconds)

if check_trust_threshold(session_voucher, threshold=0.9):
    allow_high_stakes_operation()
```

## Reputation engine

```python
import redis.asyncio as redis
from vouch.profiles.reputation.engine import ReputationEngine, RedisReputationStore

engine = ReputationEngine(store=RedisReputationStore(redis.Redis(host="localhost", port=6379)))

# Record outcomes (each returns the new score)
await engine.record_success("did:web:agent.example.com", "claim_submitted_successfully")
await engine.record_failure("did:web:agent.example.com", "did_not_respond")

# Read score and tier
score = await engine.get_score("did:web:agent.example.com")
print(score.score, score.tier)  # e.g., 85, "trusted"
```

Backends: `MemoryReputationStore`, `RedisReputationStore`, `KafkaReputationStore`.

## DID-level revocation

```python
import redis.asyncio as redis
from vouch import RevocationRegistry
from vouch.status.registry import RedisRevocationStore

registry = RevocationRegistry(
    local_store=RedisRevocationStore(redis.from_url("redis://localhost:6379")),
)

await registry.revoke(
    did="did:web:compromised-agent.example.com",
    reason="key_compromised",
)

# A guard checks it on every call when you hand it the registry:
# Guard(policy, revocation_registry=registry). It refuses with
# "credential revoked", or "revocation status unavailable" when it cannot answer.
```

## BitstringStatusList (credential-level revocation)

```python
import vouch
from vouch import StatusList
from vouch.status.list import build_status_list_entry, FilesystemStatusListStore

# Issuer side
store = FilesystemStatusListStore("status-1.json")  # any folder your service can write to
try:
    status_list = store.load()
except FileNotFoundError:
    status_list = StatusList(status_list_id="https://issuer.example/status/1")

# Issue new credential with status entry
index = status_list.allocate_index()
store.save(status_list)  # persist cursor

entry = build_status_list_entry(
    status_list_credential="https://issuer.example/status/1",
    status_list_index=index,
)
# attach `entry` as credential_status when signing

# Revoke later
status_list.revoke(index)
store.save(status_list)
published = signer.sign_status_list(status_list)   # valid_seconds=; post_quantum=True only if every credential carries both proofs
# publish the signed list at the stable URL. With post_quantum=True, a did:key
# issuer's credentials that carry a single classical proof read status_unavailable.

# Verifier side: credentialStatus is checked by default
ok, passport = vouch.verify(signed)   # refused with "revoked" once the bit is set
```

## CLI

`pip install vouch-protocol` installs the `vouch` command:

```
vouch init [--domain DOMAIN]            Generate keypair + DID (did:key, or did:web with --domain); --env prints the VOUCH_DID and VOUCH_KEY exports
vouch whoami                            Print the saved identity's DID
vouch did-document [--out did.json]     Print the DID document a did:web identity hosts
vouch sign MESSAGE                      Sign a message or payload
vouch verify credential.json            Verify a Vouch Credential (--key, --trust, --policy)
vouch delegate --to DID ...             Grant a narrow part of what you may do (--parent passes on a grant you hold)
vouch trust DID                         Trust a starting point for delegation chains
vouch untrust DID                       Stop trusting it (vouch trust alone lists them)
vouch policy init | check               Write a starter vouch-policy.json, or check one
vouch keys convert                      Convert an older key into the one Multikey key file format
vouch git init                          One-command Git workflow setup
vouch sidecar                           Run the signing sidecar (starts the Go vouch-sidecar binary)
vouch mcp-signer                        Run the MCP signer server
vouch media sign | verify | serve       Sign and verify images, or run the media server
vouch validator                         Run a heartbeat validator
vouch onboard                           Guided adoption wizard (writes vouch-policy.json)
```

## Modules quick-map

| Module | Purpose |
|---|---|
| `vouch.signer` | Credential signing |
| `vouch.verifier` | Verification with structured reasons (`VerifyOutcome.reason`), sync and `averify` |
| `vouch.credential` | Credential and SessionVoucher builders |
| `vouch.crypto.data_integrity` | eddsa-jcs-2022 proof construction |
| `vouch.crypto.data_integrity_hybrid` | the post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024) |
| `vouch.crypto.multikey`, `.jcs`, `.merkle` | Multikey encode / decode, RFC 8785 canonicalization, Merkle trees |
| `vouch.did.web`, `.webvh`, `.key` | DID resolvers and DID Document builders |
| `vouch.keys` | Local keypair generation; `.store`, `.kms` (AWS KMS, Google Cloud KMS), `.keyfile`, `.source` |
| `vouch.delegation` | `grants`, `attenuation`, `replica` |
| `vouch.status.list` | BitstringStatusList primitives |
| `vouch.status.registry` | DID-level revocation registry |
| `vouch.status.authority` | Authority state |
| `vouch.replay` | Replay store: atomic `check_and_mark` (memory or Redis), fails closed |
| `vouch.guard` | The guard engine and its adapters |
| `vouch.policy` | The policy file reader (`load_policy`) and rule matcher |
| `vouch.profiles.reputation` | Reputation engine and storage |
| `vouch.profiles.budgets` | Budget credentials and the payment verifier (`check_and_record`) |
| `vouch.accountability.audit_trail` | Hash-chained audit trail, signed exports and signed heads |
| `vouch.heartbeat` | Heartbeat Protocol: `session`, `scheduler`, `validator`, `trust`, `voucher`, `canary`, `quorum`, `behavioral`, `lineage` |
| `vouch.tools.cache`, `.ratelimit`, `.metrics` | DID Doc cache, sliding-window rate limiting, Prometheus metrics |
| `vouch.net.fetch`, `.ssrf` | The guarded fetcher (HTTPS, address checks) |
| `vouch.servers` | `mcp_signer`, `media`, `validator`, `sidecar` (`SidecarClient`) |
| `vouch.cli` | Command-line interface |
| `vouch.integrations.*` | Framework wrappers |
