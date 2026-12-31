#!/usr/bin/env python3
"""
Delegation that can only narrow.

Alice grants her AI assistant read and update on her calendar, with a spend cap of
$50. The AI assistant re-delegates to a sub-agent: read only, cap $20. Every case
below is decided by the verifier from the credential alone: the signed grants
travel inside the delegation chain, so no policy server is consulted. Under
a spend cap every action states what it spends (``amount``), zero for a read.

Where a case is DENIED, two things are shown: the honest signer refuses to
issue the wider credential, and a credential built by hand to get around the
signer is still refused by the verifier.

Run: python3 examples/ccg_demo/01_delegation.py
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity, grant_chain
from vouch import credential as vc
from vouch.crypto import data_integrity_hybrid, multikey
from vouch.policy import PinnedKey
from vouch.verifier import Verifier, verify_delegation_chain

CALENDAR = "https://calendar.example.com/alice"
T0 = datetime(2026, 11, 10, 17, 0, 0, tzinfo=timezone.utc)  # fake clock
NOW = T0 + timedelta(minutes=1)

results = []
keypairs = {}  # label -> generated keypair, held in memory only, never printed
mldsa_keys = {}  # did -> ML-DSA public key, as a verifier would have it pinned


def identity(label: str) -> Signer:
    """A did:key identity: self-certifying, so it resolves with no network.
    It also holds an ML-DSA key, so everything it signs carries both proofs."""
    kp = generate_identity(post_quantum=True)
    keypairs[label] = kp
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    signer = Signer(
        private_key=kp.private_key_jwk,
        did="did:key:" + multikey.encode_ed25519_public(raw),
        mldsa_keypair=kp.mldsa_keypair(),
    )
    # A did:key names its Ed25519 key alone. The ML-DSA key comes from the
    # verifier's own list of pinned keys.
    mldsa_keys[signer.did] = signer.public_key_mldsa_multikey()
    return signer


alice = identity("alice")
assistant = identity("assistant")
sub_agent = identity("sub-agent")
grandchild = identity("grandchild")
mallory = identity("mallory")


def pinned(did: str) -> PinnedKey:
    """Both keys of a DID, so a signer checks both proofs of the grant it
    signs under."""
    return PinnedKey(ed25519=did[len("did:key:") :], mldsa=mldsa_keys[did])


def ed25519_proof(credential):
    """The Ed25519 member of a credential's proof set. A delegation link binds
    to its value, and names its verification method."""
    return next(p for p in credential["proof"] if p["cryptosuite"] == "eddsa-jcs-2022")


def report(case: str, expected: str, actual: str, detail: str) -> None:
    mark = "ok" if expected == actual else "UNEXPECTED"
    results.append(expected == actual)
    print(f"  {case:<52} {actual:<8} {detail}  [{mark}]")


def verdict(credential, holder: Signer):
    """Verify the way a calendar API would: the holder's signature, its chain,
    and that the chain roots at Alice."""
    outcome = Verifier.verify(
        credential,
        public_key=holder.get_public_key_multikey(),
        trusted_root=[alice.did],
        now=NOW,
        mldsa_key_resolver=mldsa_keys.get,
    )
    ok = outcome.valid
    chain_reason = verify_delegation_chain(
        credential, trusted_root=[alice.did], now=NOW, mldsa_key_resolver=mldsa_keys.get
    )
    # A refused chain is never allowed, and a refusal always has a reason:
    # the chain's own, or the verifier's when the chain itself was fine.
    assert chain_reason is None or not ok, f"allowed a chain refused for {chain_reason}"
    reason = chain_reason or (None if ok else outcome.reason or "the credential did not verify")
    assert ok == (reason is None), "the verdict and its reason disagree"
    return ("ALLOWED" if ok else "DENIED"), (reason or "chain verified to alice")


def try_sign(signer: Signer, intent, parent):
    try:
        signer.sign(intent=intent, parent_credential=parent, valid_from=NOW, key_resolver=pinned)
        return "signer issued it"
    except ValueError as exc:
        said = str(exc).replace("Delegation refused: ", "").replace("Delegation ", "")
        return "signer refused (" + said.split(":")[0].split(" (")[0] + ")"


def hand_built(signer: Signer, intent, chain, *, mutate=None):
    """What a dishonest holder could send: its own signature over a chain it
    copied (and possibly edited), skipping its signer's checks."""
    links = copy.deepcopy(chain)
    if mutate:
        mutate(links)
    return signer.sign(intent=intent, delegation_chain=links, valid_from=NOW)


print("Grants")
root_grant = alice.sign(
    intent={
        "action": ["read", "update"],
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": assistant.did,
        "policy": {"maxSpend": 50},
    },
    valid_from=T0,
    valid_seconds=3600,
)
print("  alice -> AI assistant   read + update, maxSpend $50")
sub_grant = assistant.sign(
    intent={
        "action": "read",
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": sub_agent.did,
        "policy": {"maxSpend": 20},
    },
    parent_credential=root_grant,
    key_resolver=pinned,
    valid_from=T0,
    valid_seconds=3600,
)
print("  AI assistant -> sub-agent   read only, maxSpend $20")
# The sub-agent is handed the grant chain: Alice's grant, then the AI assistant's.
sub_chain = grant_chain(root_grant, sub_grant)
chain = sub_agent.sign(
    intent={"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0},
    parent_credential=sub_chain,
    key_resolver=pinned,
    valid_from=NOW,
)["credentialSubject"]["delegationChain"]

print("\nSub-agent actions")

# a) read
leaf = sub_agent.sign(
    intent={"action": "read", "target": "calendar", "resource": CALENDAR + "/events", "amount": 0},
    parent_credential=sub_chain,
    key_resolver=pinned,
    valid_from=NOW,
)
actual, why = verdict(leaf, sub_agent)
report("a) read the calendar", "ALLOWED", actual, why)

# b) spend $15 under the $20 cap
leaf = sub_agent.sign(
    intent={"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 15},
    parent_credential=sub_chain,
    key_resolver=pinned,
    valid_from=NOW,
)
actual, why = verdict(leaf, sub_agent)
report("b) spend $15 (cap $20)", "ALLOWED", actual, why)

# c) update: outside the sub-agent's grant
update = {"action": "update", "target": "calendar", "resource": CALENDAR, "amount": 0}
refused = try_sign(sub_agent, update, sub_chain)
actual, why = verdict(hand_built(sub_agent, update, chain), sub_agent)
report(
    "c) update the calendar (granted read only)", "DENIED", actual, f"{refused}; verifier: {why}"
)

# d) spend $30 over the $20 cap
over = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 30}
refused = try_sign(sub_agent, over, sub_chain)
actual, why = verdict(hand_built(sub_agent, over, chain), sub_agent)
report("d) spend $30 (cap $20)", "DENIED", actual, f"{refused}; verifier: {why}")

print("\nRe-delegation by the sub-agent")


def regrant(intent_extra):
    intent = {
        "action": "read",
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": grandchild.did,
        "policy": {"maxSpend": 20},
    }
    intent.update(intent_extra)
    return intent


for case, extra, act in (
    ("e1) grandchild granted update", {"action": "update"}, {"action": "update"}),
    ("e2) grandchild granted a $100 cap", {"policy": {"maxSpend": 100}}, {"amount": 100}),
):
    wide = regrant(extra)
    refused = try_sign(sub_agent, wide, sub_chain)
    # The dishonest path: sub-agent signs the wider grant anyway, and the
    # grandchild acts under it.
    links = copy.deepcopy(chain)
    wide_grant = sub_agent.sign(intent=wide, delegation_chain=links, valid_from=NOW)
    g_intent = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0}
    g_intent.update(act)
    link = {
        "issuer": sub_agent.did,
        "subject": grandchild.did,
        "intent": g_intent,
        "validFrom": wide_grant["validFrom"],
        "validUntil": wide_grant["validUntil"],
        "parentProofValue": ed25519_proof(wide_grant)["proofValue"][:64],
        "parentCredential": wide_grant,
    }
    g_leaf = grandchild.sign(intent=g_intent, delegation_chain=links + [link], valid_from=NOW)
    actual, why = verdict(g_leaf, grandchild)
    report(case, "DENIED", actual, f"{refused}; verifier: {why}")

print("\nChanges to the chain itself")


def tamper(links):
    # Rewrite Alice's grant after she signed it.
    links[0]["parentCredential"]["credentialSubject"]["intent"]["action"] = [
        "read",
        "update",
        "delete",
    ]


read_intent = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0}
actual, why = verdict(hand_built(sub_agent, read_intent, chain, mutate=tamper), sub_agent)
report("f) tampered parent (alice's grant edited)", "DENIED", actual, why)

# g) a grant that claims to be from Alice but was signed with Mallory's key.
#    A Signer refuses to sign as a did:key with another key, so Mallory builds
#    the grant in Alice's name and signs it with her own key.
forged_root = vc.build_vouch_credential(
    issuer_did=alice.did,
    intent={
        "action": ["read", "update", "delete"],
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": mallory.did,
        "policy": {"maxSpend": 1000},
    },
    valid_seconds=3600,
    valid_from=T0,
)
# Both proofs name Alice's keys and are made with Mallory's.
forged_root["proof"] = data_integrity_hybrid.build_proof_set(
    forged_root,
    ed25519_private_key=mallory._raw_priv,
    ed25519_verification_method=ed25519_proof(root_grant)["verificationMethod"],
    mldsa_secret_key=keypairs["mallory"].mldsa_keypair()[1],
    mldsa_verification_method=alice.mldsa_verification_method_id(),
)
delete = {"action": "delete", "target": "calendar", "resource": CALENDAR, "amount": 0}
refused = try_sign(mallory, delete, forged_root)
# The dishonest path: Mallory writes the link to the forged grant by hand.
forged_link = {
    "issuer": alice.did,
    "subject": mallory.did,
    "intent": forged_root["credentialSubject"]["intent"],
    "validFrom": forged_root["validFrom"],
    "validUntil": forged_root["validUntil"],
    "parentProofValue": ed25519_proof(forged_root)["proofValue"][:64],
    "parentCredential": forged_root,
}
actual, why = verdict(hand_built(mallory, delete, [forged_link]), mallory)
report("g) forged parent (not signed by alice)", "DENIED", actual, f"{refused}; verifier: {why}")

passed = sum(results)
print(f"\n{passed}/{len(results)} cases matched the expected outcome")
sys.exit(0 if passed == len(results) else 1)
