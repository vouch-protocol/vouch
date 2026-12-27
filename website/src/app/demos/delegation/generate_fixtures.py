#!/usr/bin/env python3
"""
Generate fixtures.json for the delegation chain demo.

The story is the one in examples/ccg_demo/01_delegation.py. Under a spend cap
every action states what it spends (``amount``), zero for a read. Every key is
generated fresh by this script and held in memory only (never printed or
written out). The output holds only public data: DIDs and signed credentials.
The browser verifies all of it live with the WASM core, so nothing in the
JSON is trusted by the page.

Run from the repository root:
    PYTHONPATH=. python3 website/src/app/demos/delegation/generate_fixtures.py
"""

from __future__ import annotations

import base64
import copy
import json
import pathlib
from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity, grant_chain, grant_digest, credential as vc
from vouch.crypto import data_integrity, multikey

CALENDAR = "https://calendar.example.com/alice"
T0 = datetime(2026, 11, 10, 17, 0, 0, tzinfo=timezone.utc)  # fake clock
NOW = T0 + timedelta(minutes=1)
OUT = pathlib.Path(__file__).with_name("fixtures.json")

keypairs = {}


def identity(label: str) -> Signer:
    kp = generate_identity()
    keypairs[label] = kp
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


alice = identity("alice")
assistant = identity("assistant")
sub_agent = identity("sub-agent")
grandchild = identity("grandchild")
mallory = identity("mallory")


def try_sign(signer: Signer, intent, parent) -> str:
    """What the honest signer does when asked for a credential beyond its grant."""
    try:
        signer.sign(intent=intent, parent_credential=parent, valid_from=NOW)
        return "issued"
    except ValueError as exc:
        return str(exc)


def hand_built(signer: Signer, intent, chain):
    """A credential a dishonest holder signs itself, skipping the signer's checks
    (the builder's chain checks too: the chain goes in after it is built)."""
    credential = vc.build_vouch_credential(
        issuer_did=signer.did,
        intent=intent,
        valid_seconds=signer.default_expiry,
        valid_from=NOW,
    )
    credential["credentialSubject"]["delegationChain"] = copy.deepcopy(chain)
    credential["proof"] = data_integrity.build_proof(
        credential,
        private_key=signer._raw_priv,
        verification_method=signer.verification_method_id(),
    )
    return credential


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
sub_grant = assistant.sign(
    intent={
        "action": "read",
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": sub_agent.did,
        "policy": {"maxSpend": 20},
    },
    parent_credential=root_grant,
    valid_from=T0,
    valid_seconds=3600,
)
# The sub-agent is handed the grant chain: a list of grants, root first. The
# AI assistant's grant is bare and names Alice's grant by a digest.
grants = grant_chain(root_grant, sub_grant)
chain = sub_agent.sign(
    intent={"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0},
    parent_credential=grants,
    valid_from=NOW,
)["credentialSubject"]["delegationChain"]

cases = []


def add(case_id, label, holder, expected, credential, refusal=None, tamper=None):
    cases.append(
        {
            "id": case_id,
            "label": label,
            "holder": holder.did,
            "expected": expected,
            "refusal": refusal,
            "tamper": tamper,
            "credential": credential,
        }
    )


def sub_agent_leaf(extra):
    intent = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0}
    intent.update(extra)
    return sub_agent.sign(intent=intent, parent_credential=grants, valid_from=NOW)


add(
    "a",
    "Read the calendar",
    sub_agent,
    "ALLOWED",
    sub_agent_leaf({"resource": CALENDAR + "/events"}),
)
add("b", "Spend $15 (cap is $20)", sub_agent, "ALLOWED", sub_agent_leaf({"amount": 15}))

update = {"action": "update", "target": "calendar", "resource": CALENDAR, "amount": 0}
add(
    "c",
    "Update the calendar (granted read only)",
    sub_agent,
    "DENIED",
    hand_built(sub_agent, update, chain),
    refusal=try_sign(sub_agent, update, grants),
)

over = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 30}
add(
    "d",
    "Spend $30 (cap is $20)",
    sub_agent,
    "DENIED",
    hand_built(sub_agent, over, chain),
    refusal=try_sign(sub_agent, over, grants),
)


def regrant(extra):
    intent = {
        "action": "read",
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": grandchild.did,
        "policy": {"maxSpend": 20},
    }
    intent.update(extra)
    return intent


for case_id, label, extra, act in (
    ("e1", "Sub-agent grants a grandchild update", {"action": "update"}, {"action": "update"}),
    (
        "e2",
        "Sub-agent grants a grandchild a $100 cap",
        {"policy": {"maxSpend": 100}},
        {"amount": 100},
    ),
):
    wide = regrant(extra)
    refusal = try_sign(sub_agent, wide, grants)
    # A grant the sub-agent signs itself, skipping the signer's checks. It is
    # bare and names the AI assistant's grant by its digest, like any sub-grant.
    wide_grant = vc.build_vouch_credential(
        issuer_did=sub_agent.did,
        intent=wide,
        valid_seconds=sub_agent.default_expiry,
        valid_from=NOW,
        parent_grant_digest=grant_digest(sub_grant),
    )
    wide_grant["proof"] = data_integrity.build_proof(
        wide_grant,
        private_key=sub_agent._raw_priv,
        verification_method=sub_agent.verification_method_id(),
    )
    g_intent = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0}
    g_intent.update(act)
    link = {
        "issuer": sub_agent.did,
        "subject": grandchild.did,
        "intent": g_intent,
        "validFrom": wide_grant["validFrom"],
        "validUntil": wide_grant["validUntil"],
        "parentProofValue": wide_grant["proof"]["proofValue"][:64],
        "parentCredential": wide_grant,
    }
    leaf = grandchild.sign(
        intent=g_intent, delegation_chain=copy.deepcopy(chain) + [link], valid_from=NOW
    )
    add(case_id, label, grandchild, "DENIED", leaf, refusal=refusal)

# f) a valid credential; the page edits the AI assistant's grant (the last grant in
# the chain) after the fact.
add(
    "f",
    "The AI assistant's grant is edited after it was signed",
    sub_agent,
    "DENIED",
    sub_agent_leaf({}),
    tamper={"action": ["read", "update", "delete"]},
)

# g) a grant that claims to be Alice's but is signed with Mallory's key. A
# Signer refuses to sign as a did:key with another key, so Mallory builds the
# grant in Alice's name and signs it with her own key.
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
forged_root["proof"] = data_integrity.build_proof(
    forged_root,
    private_key=mallory._raw_priv,
    verification_method=root_grant["proof"]["verificationMethod"],
)
# A signer checks the signature of a grant it signs under when the issuer's key
# is at hand (a did:key always is), so Mallory builds the leaf herself, with the
# same one-link chain a signer would have made.
forged_intent = {"action": "delete", "target": "calendar", "resource": CALENDAR, "amount": 0}
forged_link = {
    "issuer": alice.did,
    "subject": mallory.did,
    "intent": forged_intent,
    "validFrom": forged_root["validFrom"],
    "validUntil": forged_root["validUntil"],
    "parentProofValue": forged_root["proof"]["proofValue"][:64],
    "parentCredential": forged_root,
}
forged_leaf = hand_built(mallory, forged_intent, [forged_link])
add(
    "g", "A grant that claims to be Alice's, signed by someone else", mallory, "DENIED", forged_leaf
)

# h) the AI assistant's grant is valid and signed, but it was made under a second,
# separate grant from Alice, so its digest names that grant and not the one above
# it in this chain. Every signature, window and scope checks out; only the
# binding to the grant above fails.
other_root = alice.sign(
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
other_sub = assistant.sign(
    intent={
        "action": "read",
        "target": "calendar",
        "resource": CALENDAR,
        "delegatee": sub_agent.did,
        "policy": {"maxSpend": 20},
    },
    parent_credential=other_root,
    valid_from=T0,
    valid_seconds=3600,
)
other_chain = sub_agent.sign(
    intent={"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0},
    parent_credential=grant_chain(other_root, other_sub),
    valid_from=NOW,
)["credentialSubject"]["delegationChain"]
moved = [chain[0], other_chain[1]]
read = {"action": "read", "target": "calendar", "resource": CALENDAR, "amount": 0}
add(
    "h",
    "A grant moved under another parent",
    sub_agent,
    "DENIED",
    hand_built(sub_agent, read, moved),
    refusal=try_sign(sub_agent, read, [root_grant, other_sub]),
)

# i) the sub-agent hands the authority back to the AI assistant, which already
# holds it higher up the chain. Every signature and scope checks out; the chain
# visits the AI assistant twice, so it is refused as delegation_cycle.
back = regrant({"delegatee": assistant.did})
back_refusal = try_sign(sub_agent, back, grants)
back_grant = vc.build_vouch_credential(
    issuer_did=sub_agent.did,
    intent=back,
    valid_seconds=sub_agent.default_expiry,
    valid_from=NOW,
    parent_grant_digest=grant_digest(sub_grant),
)
back_grant["proof"] = data_integrity.build_proof(
    back_grant,
    private_key=sub_agent._raw_priv,
    verification_method=sub_agent.verification_method_id(),
)
back_link = {
    "issuer": sub_agent.did,
    "subject": assistant.did,
    "intent": dict(read),
    "validFrom": back_grant["validFrom"],
    "validUntil": back_grant["validUntil"],
    "parentProofValue": back_grant["proof"]["proofValue"][:64],
    "parentCredential": back_grant,
}
add(
    "i",
    "The sub-agent hands the grant back to the AI assistant",
    assistant,
    "DENIED",
    hand_built(assistant, read, list(chain) + [back_link]),
    refusal=None if back_refusal == "issued" else back_refusal,
)

fixtures = {
    "now": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "root": alice.did,
    "parties": {
        "alice": alice.did,
        "assistant": assistant.did,
        "subAgent": sub_agent.did,
        "grandchild": grandchild.did,
        "mallory": mallory.did,
    },
    "rootGrant": root_grant,
    "subGrant": sub_grant,
    "cases": cases,
}
OUT.write_text(json.dumps(fixtures, indent=2) + "\n")
print(f"wrote {OUT} ({len(cases)} cases)")
