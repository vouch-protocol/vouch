# Python SDK Reference

The Python SDK (`vouch-protocol` on PyPI) is the reference implementation.
Most complete surface; other languages mirror its API.

## Install

```bash
pip install vouch-protocol            # core, with the post-quantum profile bundled
pip install 'vouch-protocol[mcp]'     # + the MCP server (vouch-mcp)
pip install 'vouch-protocol[server]'  # + FastAPI bridge server
pip install 'vouch-protocol[all]'     # everything
```

## Identity

```python
from vouch import generate_identity, Signer

# Generate a new agent identity
keys = generate_identity("agent.example.com")  # returns KeyPair
# keys.did                = "did:web:agent.example.com"
# keys.private_key_jwk    = JWK JSON string (store securely)
# keys.public_key_jwk     = JWK JSON string (publish in DID Doc)

# Create a signer (constructor takes the private key JWK and the DID)
signer = Signer(private_key=keys.private_key_jwk, did=keys.did)

# Reload an existing identity from your own key store the same way:
# read the stored private_key_jwk and did, then construct a Signer.
signer = Signer(private_key=stored_private_key_jwk, did="did:web:agent.example.com")
```

## Credential issuance

```python
# sign() builds and signs in one step. The issuer DID comes from the signer.
signed = signer.sign(
    intent={
        "action": "submit_claim",     # required
        "target": "claim:HC-001",      # required
        "resource": "https://insurance.example.com/claims/HC-001",  # required
    },
    valid_seconds=300,                 # default 300 (5 minutes)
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
signer_pq = Signer(private_key=keys.private_key_jwk, did=keys.did)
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
    public_key=keys.public_key_jwk,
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
  the list saved with `vouch trust`).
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

The async verifier resolves DIDs concurrently and caches them. It returns the
same answer:

```python
from vouch import AsyncVerifier

async def main():
    verifier = AsyncVerifier()   # remembers what it accepts; nonce_tracker= shares a store
    is_valid, passport = await verifier.verify(signed, keys.public_key_jwk)
```

## Session Vouchers (Heartbeat Protocol)

```python
from vouch import build_session_voucher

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

Then orchestrate with `HeartbeatSession(subject_did=..., signer=...)` (the agent signs every heartbeat request) and validate with `HeartbeatValidator`.
See `reference/state-verifiability.md`.

## Trust Entropy decay

Verifiers consume the SessionVoucher's `decayLambda` to compute current trust:

```python
from vouch import compute_trust_at, check_trust_threshold
from datetime import datetime, timezone

trust = compute_trust_at(session_voucher, at_time=datetime.now(timezone.utc))
# trust = initialTrust * exp(-decayLambda * elapsed_seconds)

if check_trust_threshold(session_voucher, threshold=0.9):
    allow_high_stakes_operation()
```

## Reputation engine

```python
from vouch import ReputationEngine, RedisReputationStore, ReputationEvent

engine = ReputationEngine(store=RedisReputationStore(url="redis://localhost:6379"))

# Record events
await engine.record_event(ReputationEvent(
    did="did:web:agent.example.com",
    action_type="success",
    delta=1,
    reason="claim_submitted_successfully",
))

# Read score and tier
score = await engine.get_score("did:web:agent.example.com")
print(score.score, score.tier)  # e.g., 85, "trusted"
```

Backends: `MemoryReputationStore`, `RedisReputationStore`, `KafkaReputationStore`.

## DID-level revocation

```python
import redis.asyncio as redis
from vouch import RevocationRegistry, RedisRevocationStore

registry = RevocationRegistry(
    local_store=RedisRevocationStore(redis.from_url("redis://localhost:6379")),
)

await registry.revoke(
    did="did:web:compromised-agent.example.com",
    reason="key_compromised",
)

# verify_agent_call_async(credential, revocation=registry, ...) checks it and
# refuses with issuer_revoked, or revocation_unavailable when it cannot answer.
```

## BitstringStatusList (credential-level revocation)

```python
import vouch
from vouch import (
    StatusList,
    build_status_list_entry,
    FilesystemStatusListStore,
)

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
vouch init [--domain DOMAIN]            Generate keypair + DID (did:key, or did:web with --domain)
vouch whoami                            Print the saved identity's DID
vouch did-document [--out did.json]     Print the DID document a did:web identity hosts
vouch sign MESSAGE                      Sign a message or payload
vouch verify credential.json            Verify a Vouch Credential (--key, --trust)
vouch delegate --to DID ...             Grant a narrow part of what you may do (--parent passes on a grant you hold)
vouch trust DID                         Trust a starting point for delegation chains
vouch untrust DID                       Stop trusting it (vouch trust alone lists them)
vouch git init                          One-command Git workflow setup
vouch sidecar                           Run the signing sidecar
vouch validator                         Run a heartbeat validator
vouch onboard                           Guided adoption wizard
```

## Modules quick-map

| Module | Purpose |
|---|---|
| `vouch.signer` | Credential signing (legacy JWS + modern VC) |
| `vouch.verifier` | Verification with structured reasons (`VerifyOutcome.reason`) |
| `vouch.async_verifier` | High-throughput async verification |
| `vouch.vc` | VC envelope builders |
| `vouch.data_integrity` | eddsa-jcs-2022 proof construction |
| `vouch.data_integrity_hybrid` | the post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024) |
| `vouch.multikey` | Multikey encode / decode |
| `vouch.did_web` | did:web resolver and DID Document builder |
| `vouch.kms` | Cloud key abstraction (AWS KMS, Google Cloud KMS, local identity file) |
| `vouch.keys` | Local keypair generation |
| `vouch.jcs` | RFC 8785 canonicalization |
| `vouch.status_list` | BitstringStatusList primitives |
| `vouch.status_list_fetcher` | HTTPS fetcher with cache |
| `vouch.revocation` | DID-level revocation registry |
| `vouch.reputation` | Reputation engine and storage |
| `vouch.cache` | DID Doc cache (Memory, Redis, Tiered) |
| `vouch.nonce` | Replay store: atomic `check_and_mark` (memory or Redis), fails closed |
| `vouch.ratelimit` | Token-bucket rate limiting |
| `vouch.metrics` | Prometheus metrics |
| `vouch.canary` | Heartbeat canary commit/reveal chain |
| `vouch.behavioral_attestation` | Behavioral digest builder |
| `vouch.merkle` | Merkle tree primitives |
| `vouch.heartbeat` | Heartbeat Protocol orchestration |
| `vouch.quorum` | Validator quorum coordination |
| `vouch.trust_entropy` | Trust decay computation |
| `vouch.cli` | Command-line interface |
| `vouch.integrations.*` | Framework wrappers |
