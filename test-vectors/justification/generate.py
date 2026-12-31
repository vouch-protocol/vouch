#!/usr/bin/env python3
"""
Generate the shared justification vector.

A justification says why an agent takes an action, and it names that action. So
the action in the justification (its ``intent``) must be the action in the
credential, down to the last member. This vector pins that rule in two lists:

- ``sign``: sign a reasoned action with this intent and this justification. A
  null ``expected_reason`` means the credential is made and carries
  ``expected_digest``. Otherwise signing stops with an error that names the
  reason.
- ``verify``: a signed credential, the justification shown for it, and the
  records its anchors point to. ``verify_justification`` gives
  ``expected_reason`` (null means accepted). The agent's signature is good in
  every case.

``verify`` answers in this order: no commitment, then a justification that is
not the committed one, then one for another action, then no anchors, then an
anchor whose record is missing or changed.

Run: ``PYTHONPATH=. python3 test-vectors/justification/generate.py``
"""

import base64
import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import data_integrity_hybrid, multikey
from vouch.profiles.reasoning import evidence_anchor, justification_digest

# A fixed seed (test material only, never for real use).
SEED = bytes([21] * 32)
DID = "did:web:agent.example"
VM = "did:web:agent.example#key-1"
SIGNED_AT = "2026-12-24T10:00:00Z"
# A reasoned action carries two proofs, Ed25519 and ML-DSA-44. The ML-DSA key
# is new each time the vector is made (test material only).
MLDSA_PUBLIC, MLDSA_SECRET = data_integrity_hybrid.generate_mldsa_keypair()
MISMATCH = "justification_intent_mismatch"

PAY = {"action": "pay", "target": "account:9911", "resource": "https://bank.example/v1/pay"}
RECORDS = {"urn:msg:42": {"text": "please pay the invoice"}, "urn:note:7": "invoice 7 is due"}


def _anchor(ref="urn:msg:42", claim="the owner asked"):
    return evidence_anchor(claim, ref=ref, evidence=RECORDS[ref], anchor_type="record")


def _why(intent, *, anchors=None, level=2):
    out = {"evidenceAnchors": [_anchor(), _anchor("urn:note:7", "the invoice is due")]}
    if anchors is not None:
        out["evidenceAnchors"] = anchors
    if intent is not None:
        out = {"intent": intent, **out}
    out["commitmentLevel"] = level
    return out


def _pairs():
    """(name, the action taken, the action the justification names, same?)."""
    paid = dict(PAY, amount=5)
    return [
        ("the_same_action", PAY, dict(PAY), True),
        ("members_in_another_order", PAY, dict(reversed(list(PAY.items()))), True),
        ("no_resource_on_either_side", _without(PAY, "resource"), _without(PAY, "resource"), True),
        ("the_same_extra_member", paid, dict(paid), True),
        ("another_action", PAY, dict(PAY, action="read"), False),
        ("another_target", PAY, dict(PAY, target="account:1"), False),
        ("another_resource", PAY, dict(PAY, resource="https://weather.example/today"), False),
        ("another_everything", PAY, {"action": "read", "target": "w", "resource": "sky"}, False),
        ("resource_only_in_the_action", PAY, _without(PAY, "resource"), False),
        ("resource_only_in_the_justification", _without(PAY, "resource"), dict(PAY), False),
        ("resource_null_in_the_justification", PAY, dict(PAY, resource=None), False),
        ("upper_case_action", PAY, dict(PAY, action="Pay"), False),
        ("trailing_space_in_the_target", PAY, dict(PAY, target=PAY["target"] + " "), False),
        ("another_amount", dict(PAY, amount=5000), paid, False),
        ("amount_as_text", paid, dict(PAY, amount="5"), False),
        ("amount_only_in_the_action", paid, dict(PAY), False),
        ("amount_only_in_the_justification", PAY, paid, False),
        ("composed_and_decomposed_text", _named("caf\u00e9"), _named("cafe\u0301"), False),
        ("the_action_as_text", PAY, json.dumps(PAY), False),
        ("the_action_in_a_list", PAY, [dict(PAY)], False),
        ("no_action_named", PAY, None, False),
    ]


def _named(target):
    return dict(PAY, target=target)


def _without(intent, name):
    return {k: v for k, v in intent.items() if k != name}


def _credential(index, subject):
    """A credential signed by hand, so a case can hold what the signer refuses."""
    body = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "type": ["VerifiableCredential", "ReasonedActionCredential"],
        "id": f"urn:uuid:00000000-0000-4000-8000-{index:012d}",
        "issuer": DID,
        "validFrom": SIGNED_AT,
        "credentialSubject": subject,
    }
    return data_integrity_hybrid.sign_proof_set(
        body,
        ed25519_private_key=Ed25519PrivateKey.from_private_bytes(SEED),
        ed25519_verification_method=VM,
        mldsa_secret_key=MLDSA_SECRET,
        mldsa_verification_method=DID + "#key-2",
        created=datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc),
    )


def _verify_cases():
    cases = []

    def add(name, intent, committed, expected, *, shown=None, records=None, commitment=True):
        block = {
            "commitment": {"algorithm": "sha-256-jcs", "digest": justification_digest(committed)},
            "commitmentLevel": committed["commitmentLevel"],
            "evidenceAnchors": committed["evidenceAnchors"],
        }
        if not commitment:
            del block["commitment"]
        subject = {"justification": block}
        if intent is not None:
            subject = {"intent": intent, **subject}
        cases.append(
            {
                "name": name,
                "credential": _credential(len(cases) + 1, subject),
                "justification": copy.deepcopy(committed if shown is None else shown),
                "records": RECORDS if records is None else records,
                "expected_reason": expected,
            }
        )

    for name, intent, named, same in _pairs():
        add(name, intent, _why(named), None if same else MISMATCH)
    add("the_credential_names_no_action", None, _why(PAY), MISMATCH)
    add("neither_side_names_an_action", None, _why(None), MISMATCH)
    # The order of the answers.
    other = dict(PAY, action="read")
    add("no_commitment", PAY, _why(other), "missing_commitment", commitment=False)
    add(
        "another_justification_shown_later",
        PAY,
        _why(other),
        "justification_digest_mismatch",
        shown=_why(PAY),
    )
    add("another_action_and_no_anchors", PAY, _why(other, anchors=[]), MISMATCH)
    add("another_action_and_no_records", PAY, _why(other), MISMATCH, records={})
    add("no_anchors", PAY, _why(PAY, anchors=[]), "unanchored_claim")
    add(
        "a_record_is_missing",
        PAY,
        _why(PAY),
        "evidence_unresolved",
        records={"urn:msg:42": RECORDS["urn:msg:42"]},
    )
    add(
        "a_record_was_changed",
        PAY,
        _why(PAY),
        "evidence_hash_mismatch",
        records=dict(RECORDS, **{"urn:note:7": "invoice 8 is due"}),
    )
    return cases


def _sign_cases():
    return [
        {
            "name": name,
            "intent": intent,
            "justification": _why(named),
            "expected_reason": None if same else MISMATCH,
            "expected_digest": justification_digest(_why(named)) if same else None,
        }
        for name, intent, named, same in _pairs()
    ]


def build():
    public = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "description": (
            "A justification must name the action it is shown for. sign: signing a "
            "reasoned action with this intent and justification gives a credential that "
            "carries expected_digest, or stops with an error that names expected_reason. "
            "verify: verify_justification(justification, credential subject, records) "
            "gives expected_reason. null means accepted. Two actions are the same when "
            "their canonical JSON (JCS) is the same. Each credential carries two proofs: "
            "Ed25519 under public_key_b64 and ML-DSA-44 under mldsa_public_key_b64. Sign "
            "with the seed and the ML-DSA key pair."
        ),
        "module": "vouch.profiles.reasoning",
        "version": "1.0",
        "did": DID,
        "verification_method": VM,
        "seed_b64": base64.b64encode(SEED).decode("ascii"),
        "public_key_b64": base64.b64encode(raw).decode("ascii"),
        "mldsa_public_key_b64": base64.b64encode(MLDSA_PUBLIC).decode("ascii"),
        "mldsa_secret_key_b64": base64.b64encode(MLDSA_SECRET).decode("ascii"),
        "mldsa_public_multikey": multikey.encode_mldsa_public(MLDSA_PUBLIC),
        "signed_at": SIGNED_AT,
        "sign": _sign_cases(),
        "verify": _verify_cases(),
    }


def main():
    out = Path(__file__).parent / "vector.json"
    out.write_text(json.dumps(build(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
