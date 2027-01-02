# Vouch Protocol from Python: feature by feature

The [README](../../README.md) shows how to sign, verify, hand on a permission and guard a call. This page shows the rest, one short example each. Every block runs on its own, except the did:webvh one, which reads your own files.

```bash
pip install vouch-protocol
```

Most blocks use `AgentIdentity`, which is new in 5.0.0. On 4.4.1 it is called `Agent`. Other names that 4.4.1 does not have are marked (new in 5.0.0).

## Keys

`load_private_key` reads the key that `VOUCH_KEY` names: a key file, a saved identity or the key itself. `Signer.from_backend` signs with a key that stays in a key service (giving it the raw public key bytes is new in 5.0.0). A did:key holds its own public key.

```python
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.did.key import did_key_from_ed25519_public
from vouch.keys.source import load_private_key, parse_key_spec

# The value can be a key file's path or the key itself.
value = os.environ.get("VOUCH_KEY") or generate_identity("agent.example").private_key_jwk
private_jwk, did = load_private_key(parse_key_spec(value))
print("d" in private_jwk)                           # True

key = Ed25519PrivateKey.generate()                 # stands in for your key service
public = key.public_key().public_bytes_raw()
did = did_key_from_ed25519_public(public)
signer = Signer.from_backend(did, public, key.sign)
# A key held elsewhere signs with Ed25519 alone, so say so.
credential = signer.sign(action="read", target="reports-api", resource="reports/q3", post_quantum=False)
print(credential["issuer"] == did)
print(multikey.encode_ed25519_public(public) == did.split(":")[2])
```

## Documents, canonical JSON and times

`build_proof` puts a signature on any JSON document. `canonicalize` writes JSON one fixed way, so every language signs the same bytes. `parse_protocol_time` reads a time the one way Vouch Protocol reads it.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch import AgentIdentity
from vouch.crypto.data_integrity import build_proof
from vouch.crypto.jcs import canonicalize
from vouch.timefmt import parse_protocol_time

me = AgentIdentity(persist=False)
document = {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1", "note": "hello"}
key = Ed25519PrivateKey.generate()
proof = build_proof(document, key, f"{me.did}#key-1")
print(proof["cryptosuite"])                  # eddsa-jcs-2022
print(canonicalize({"b": 1, "a": 2}))        # b'{"a":2,"b":1}'
print(parse_protocol_time("2026-01-02T03:04:05Z").hour)  # 3
```

## Reading and looking at a credential

`Credential` reads what a credential says. `check_structure_only` checks its shape without trusting it. When a check says no, `help` says what to do next (new in 5.0.0).

```python
from vouch import AgentIdentity
from vouch.credential import Credential
from vouch.verifier import Verifier, verify

me = AgentIdentity(persist=False)
credential = me.sign(action="pay", target="payments", resource="invoice/42")
read = Credential(credential)
print(read.action, read.target, read.resource)
print(Verifier.check_structure_only(credential).valid)        # True, and nothing is trusted

print(verify(credential, replay_store=False)[0])              # False: nobody told us to trust this DID
print(Verifier.check_structure_only("not a credential").help)
```

## Used credentials

A verifier accepts each credential once. `MemoryReplayStore` remembers them in one process. `RedisReplayStore` shares them between servers.

```python
import asyncio
from vouch.replay import MemoryReplayStore, RedisReplayStore

async def main():
    seen = MemoryReplayStore()
    print(await seen.is_used("abc"))     # False
    await seen.mark_used("abc", 9999999999.0)
    print(await seen.is_used("abc"))     # True

asyncio.run(main())
# With Redis: RedisReplayStore(redis.asyncio.Redis(), key_prefix="vouch:nonce:")
```

## More checks a guard can make

A guard can refuse a DID that a revocation registry lists, check the workload a call comes from, check that an authority still stands, and tie a grant to a moment (an epoch) so older grants stop. (`LIVE_PASS_META_KEY` is new in 5.0.0.)

```python
from vouch import AgentIdentity
from vouch.guard import Guard, LIVE_PASS_META_KEY, REASONS, AuthorityFacts, call_resource
from vouch.identity.spiffe import SpiffeBindings
from vouch.policy import Rules, load_policy
from vouch.status.authority import AuthorityEpochs
from vouch.status.registry import RevocationRegistry

agent = AgentIdentity(persist=False)
authority = AgentIdentity(persist=False)

registry = RevocationRegistry(check_remote=False)
both_keys = {"ed25519": authority.public_key_jwk, "mldsa": authority.signer.public_key_mldsa_multikey()}
epochs = AuthorityEpochs({authority.did: both_keys})
workloads = SpiffeBindings(trust_domains=["example.org"])
rules = Rules(target="crm", issuers=[agent.did]).allow("read", resource="customers/**")
gate = Guard(rules, revocation_registry=registry, authority_source=epochs, spiffe=workloads)

print(call_resource({"number": "42"}, "invoice/{number}"))     # invoice/42
print("no matching rule" in REASONS)                           # True
print(LIVE_PASS_META_KEY)                                      # where MCP calls carry a live pass
print(AuthorityFacts(last_seen_epoch=2).last_seen_epoch)       # 2
```

`load_policy()` reads `vouch-policy.json`, or the file `VOUCH_POLICY` names, and lists every mistake in it at once. Ask the rules alone when you have already verified the caller:

```python
import json
from vouch.policy import load_policy

with open("vouch-policy.json", "w") as handle:
    json.dump({"version": 1, "target": "crm", "trust": {"issuers": ["did:key:z6MkExample"]},
               "rules": [{"did": "did:key:z6MkExample", "allow": [{"action": "read", "resource": "customers/**"}]}]}, handle)

policy = load_policy("vouch-policy.json")
decision = policy.rules.check("did:key:z6MkExample", "read", "crm", "customers/7")
print(decision.allow)      # True
```

## Why a check said no, how long a grant may last, and rules with exceptions

A refusal says which check failed. `reason` is the fixed reason, and a guard's `detail` names the exact check. When a credential is checked outside its time, `window_time` is the time it was signed with. `cause` and `revoked_entry` say more when a grant, a status list or the policy's own revoked list said no.

`credential.maxGrantLifetime` in the policy is the longest any grant in a chain may last. A rule's `except` list leaves part of what it allows out. All of these are new in 5.0.0.

```python
from datetime import datetime, timedelta, timezone

import vouch
from vouch import AgentIdentity
from vouch.guard import Call, Guard
from vouch.policy import Rules

boss = AgentIdentity(persist=False)
helper = AgentIdentity(persist=False)

# Why a check said no. For a credential checked after it ran out, window_time
# is the end time it was signed with.
credential = boss.sign(action="read", target="crm", resource="customers/7")
later = datetime.now(timezone.utc) + timedelta(hours=1)
outcome = vouch.verify(credential, boss.public_key_jwk,
                       mldsa_public_key=boss.signer.public_key_mldsa(), now=later)
print(outcome.reason, outcome.window_time)

# Grants may last one day at most here, and the rule leaves the VIP customers out.
# trust_key pins both of the boss's keys. The boss's grant names the helper's keys.
rules = Rules(target="crm", roots=[boss.did], credential={"maxGrantLifetime": "1d"})
rules = rules.trust_key(boss).allow("read", resource="customers/**", **{"except": ["customers/vip/**"]})
gate = Guard(rules)

week = boss.delegate(to=helper, action="read", target="crm", resource="customers",
                     valid_seconds=7 * 86400)
credential = helper.sign(action="read", target="crm", resource="customers/7", parent_credential=week)
no = gate.check(credential, Call(action="read", resource="customers/7"))
print(no.allowed, no.reason, "/", no.detail)

hour = boss.delegate(to=helper, action="read", target="crm", resource="customers",
                     valid_seconds=3600)
credential = helper.sign(action="read", target="crm", resource="customers/7", parent_credential=hour)
print(gate.check(credential, Call(action="read", resource="customers/7")).allowed)
vip = helper.sign(action="read", target="crm", resource="customers/vip/1", parent_credential=hour)
no = gate.check(vip, Call(action="read", resource="customers/vip/1"))
print(no.allowed, no.reason)
```

## MCP servers

`MCPServer` is a server class that checks every tool call by itself. It needs the MCP extra: `pip install "vouch-protocol[mcp]"`.

```python
from vouch.guard.mcp import MCPServer
from vouch.policy import Rules

# A did:key caller also needs its two keys pinned: rules.trust_key(did, ed25519, mldsa).
server = MCPServer("crm", policy=Rules(target="crm", issuers=["did:key:z6MkExample"]).allow("read_customer", resource="customers/**"))

@server.tool(resource="customers/{id}")
def read_customer(id: str) -> str:
    return "customer " + id
```

## Looking at a grant before you use it

Signing checks the grant chain by itself. `check_parent_grants` lets you look at a grant first. Nothing is fetched.

```python
import vouch
from vouch import AgentIdentity
from vouch.delegation.grants import check_parent_grants

boss = AgentIdentity(persist=False)
helper = AgentIdentity(persist=False)
grant = boss.delegate(to=helper, action="pay", target="payments", resource="invoice")
report = check_parent_grants(grant)
print(sorted(report))
```

## Cancelled credentials, fleets and narrowing

A `StatusList` holds one bit per credential. Publish it signed. `validate_chain` checks that each permission in a chain is no wider than the one before. A `DeviceRegistry` keeps the devices you enrolled.

```python
from vouch.delegation.attenuation import validate_chain
from vouch.identity.fleet import DeviceRegistry
from vouch.status.list import StatusList, check_credential_status

revoked = StatusList("https://status.example.com/lists/1")
index = revoked.allocate_index()
revoked.revoke(index)
print(revoked.is_set(index))                          # True
print(check_credential_status({"id": "urn:uuid:1"}))  # no status list named, so nothing to check

fleet = DeviceRegistry()
fleet.enroll("did:web:sensor-1.example")
fleet.revoke("did:web:sensor-1.example")
print(fleet.active_devices())                         # []

print(validate_chain([], now_iso="2026-01-01T00:00:00Z")["valid"])
```

## Live passes and authority

A vitals service answers a heartbeat with a short-lived live pass. Check it with the vitals service's key. An authority can sign a statement saying whether it still stands. (`vouch.heartbeat.live_pass` is new in 5.0.0.)

```python
from datetime import datetime, timezone
from vouch import AgentIdentity
from vouch.heartbeat.live_pass import verify_live_pass
from vouch.status.authority import build_authority_state, sign_authority_state, verify_authority_state

authority = AgentIdentity(persist=False)
state = sign_authority_state(
    authority.signer,
    authority_epoch=2,
    credential_id="urn:uuid:state-1",
)
ok, passport = verify_authority_state(
    state, authority.public_key_jwk, mldsa_public_key=authority.signer.public_key_mldsa_multikey()
)
print(ok, passport.authority_epoch)                   # True 2

ok, reason = verify_live_pass({}, authority.public_key_jwk)
print(ok, reason)                                     # False, and why
```

A vitals service also gives you a proof when one key signed two different versions of a session. `verify_equivocation_proof(proof, public_key, mldsa_public_key=second_key)` returns `(True, "equivocation_proven")` for a good one.

## Records, outcomes and waiting

An audit trail shows a changed or missing line. Say what you expect before an action, and sign what came of it after. A reasoned action seals the reason. A big action can wait, so a person can stop it.

```python
from vouch import AgentIdentity
from vouch.accountability.audit_trail import AuditTrail
from vouch.accountability.outcomes import commit_outcome
from vouch.profiles.reasoning import sign_reasoned_action
from vouch.profiles.reasoning.deliberation import commit_intent

me = AgentIdentity(persist=False)

trail = AuditTrail("audit.jsonl")
trail.append("pay", me.did, "invoice-7")
print(trail.verify()[0])                              # True

commit, salt = commit_outcome(me.signer, claim={"price": 10},
                        settlement={"method": "oracle", "resolutionCriteria": "close"})
print(sorted(commit.keys())[:2])

intent = {"action": "pay", "target": "account:9911", "resource": "account:9911"}
reasoned = sign_reasoned_action(me.signer, intent=intent,
                                justification={"intent": intent, "evidenceAnchors": [], "commitmentLevel": 1})
print(reasoned["issuer"] == me.did)

waiting = commit_intent(me.signer, intent=intent, reversibility_class="irreversible-financial", min_seconds=3600)
print(sorted(waiting.keys())[:2])
```

## Recovery and group signing

`split_identity` cuts an identity into shares, and enough of them bring it back. With threshold signing, two of three members together make one normal Ed25519 signature.

```python
from vouch import generate_identity
from vouch.identity.recovery import recover_identity, split_identity
from vouch.identity.threshold import aggregate, commit, generate_key, sign_share

keys = generate_identity("agent.example")
shares = split_identity(keys, threshold=2, shares=3)
print(recover_identity(shares[:2]).did == keys.did)   # True

group = generate_key(2, 3)
members = group.shares[:2]
message = b"release the build"
rounds = {m.identifier: commit(m) for m in members}
commitments = {i: r.commitments for i, r in rounds.items()}
parts = {m.identifier: sign_share(message, m, rounds[m.identifier].nonces, commitments) for m in members}
print(len(aggregate(message, commitments, parts, group.group_public_key)))   # 64
```

## Post-quantum signatures

`sign` already adds an ML-DSA-44 signature next to the Ed25519 one. `sign_dual` does the same to any JSON document. SLH-DSA is a second kind built to hold up against quantum computers.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch.crypto.data_integrity_hybrid import (
    generate_mldsa_keypair, generate_slhdsa128_keypair, sign_dual, slhdsa128_sign, slhdsa128_verify,
    verify_dual,
)

key = Ed25519PrivateKey.generate()
mldsa_public, mldsa_secret = generate_mldsa_keypair()
signed = sign_dual({"id": "urn:uuid:2", "issuer": "did:web:a.example", "note": "hello"}, ed25519_private_key=key,
                   mldsa_secret_key=mldsa_secret, ed25519_verification_method="did:web:a.example#key-1",
                   mldsa_verification_method="did:web:a.example#key-2")
print(verify_dual(signed, ed25519_public_key=key.public_key(), mldsa_public_key=mldsa_public))     # True

slh_public, slh_secret = generate_slhdsa128_keypair()
signature = slhdsa128_sign(slh_secret, b"hello")
print(slhdsa128_verify(slh_public, b"hello", signature))          # True
```

Audit exports, budgets, receipts and the other records carry two signatures as well, and a check needs both. Give it the signer, its identity or its DID document, and it finds both keys there. Or give it the two public keys.

```python
from vouch import Signer, generate_identity
from vouch.accountability.audit_trail import AuditTrail, signed_export, verify_export

signer = Signer.from_keypair(generate_identity(domain="agent.example.com"))
trail = AuditTrail()
trail.append("read", actor=signer.get_did(), resource="customers/7", decision="allow")

export = signed_export(trail, signer)
print(verify_export(export, signer)[0])                                 # True
ed_key, ml_key = signer.get_public_key_multikey(), signer.public_key_mldsa_multikey()
print(verify_export(export, ed_key, mldsa_public_key=ml_key)[0])        # True

# A record made with an older version has one signature. Say that you accept that.
older = signed_export(trail, signer, post_quantum=False)
print(verify_export(older, signer))                                     # (False, ['post_quantum_required'])
print(verify_export(older, signer, require_post_quantum=False)[0])      # True
```

## Where an identity comes from

`verify_identity_chain` follows an identity back to the organization behind it. It needs the identity credential, the issuer's credential and the root you trust. `verify_did_webvh_log` checks every entry of a did:webvh history.

```python
from vouch import AgentIdentity
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY, build_agent_identity_credential, build_recognized_issuer, verify_identity_chain,
)

root, issuer = (AgentIdentity(persist=False) for _ in range(2))
recognized = build_recognized_issuer(root.signer, issuer_did=issuer.did,
                                     recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY])
identity = build_agent_identity_credential(issuer.signer, subject_did="did:web:agent.example",
                                attributes={"owner": "Acme", "model": "m1", "capabilityClass": "shopping"})
# A did:key names one of its two public keys, so pass the second one for each.
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (root, issuer)}
result = verify_identity_chain(identity, recognized, trusted_root=root.did, mldsa_keys=mldsa_keys)
print(result.ok, result.reason)
```

For did:webvh, hand the verifier the DID and the bytes of its log:

```python
from pathlib import Path
from vouch.did.webvh import verify_did_webvh_log

did = Path("did.txt").read_text().strip()
resolution = verify_did_webvh_log(did, Path("did.jsonl").read_bytes())
print(resolution.document.id == did)
```

## Robots, media and messages

```python
import asyncio
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch import AgentIdentity
from vouch.profiles.media.native import sign_image_native, verify_image_native
from vouch.profiles.robotics.identity import SoftwareRootOfTrust, mint_robot_identity
from vouch.profiles.transport.base import PeerAddress, Transport
from vouch.profiles.transport.envelope import build_envelope
from vouch.profiles.transport.manager import TransportManager

robot = AgentIdentity(persist=False)
identity = mint_robot_identity(robot.signer, SoftwareRootOfTrust(), make="Acme", model="Arm-7", serial="SN-1")
print("type" in identity)

folder = Path(tempfile.mkdtemp())
photo = folder / "photo.png"
photo.write_bytes(b"pretend these are image bytes")
sign_image_native(photo, Ed25519PrivateKey.generate(), "did:web:camera.example", "Camera")
print(sorted(p.name for p in folder.iterdir()))

envelope = build_envelope(from_did=robot.did, to_did="did:web:b.example", payload={"hello": 1})


class Mailbox(Transport):
    name = "mailbox"

    async def can_route(self, did):
        return True

    async def resolve(self, did):
        return PeerAddress(transport="mailbox", did=did, locator="memory")

    async def send(self, envelope, peer):
        return {"ok": True}


delivered = asyncio.run(TransportManager([Mailbox()]).dispatch(envelope))
print(delivered.transport)
```

## Tracing and the sidecar

`vouch.telemetry.enable()` sends one span for each signature and each decision to OpenTelemetry (`pip install "vouch-protocol[otel]"`). `SidecarClient` asks the signing sidecar to sign, so the key stays out of your program; the [README](../../README.md#the-signing-sidecar) shows it.

## Profiles that only Python has

A budget holds an agent to a spending limit. Reputation scores an agent from what it did. The pacing profile and the governor are covered in the [pacing guide](pacing-profile-guide.md).

```python
import asyncio
from vouch import AgentIdentity
from vouch.profiles.budgets import BudgetVerifier, build_budget_credential
from vouch.profiles.reputation.engine import ReputationEngine

async def main():
    reputation = ReputationEngine()
    await reputation.record_success("did:web:agent.example", "paid an invoice")
    print((await reputation.get_score("did:web:agent.example")).score > 0)

asyncio.run(main())
owner = AgentIdentity(persist=False)
agent = AgentIdentity(persist=False)
budget = build_budget_credential(owner.signer, subject_did=agent.did, currency="USD", per_transaction=100)
spending = BudgetVerifier(
    budget,
    public_key=owner.public_key_jwk,
    mldsa_public_key=owner.signer.public_key_mldsa_multikey(),
    agent_did=agent.did,
)
print(type(spending).__name__)
```

```python
from vouch.profiles.pacing.pace import pace_epoch

epoch = pace_epoch(epoch=1, pace_lambda=0.5, statement="slow down for one week")
print(epoch["epoch"])
```
