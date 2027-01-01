#!/usr/bin/env python3
"""
Every signed record carries two signatures (test-vectors/record-proofs/vector.json).

A record is signed with an Ed25519 proof and an ML-DSA proof over the same
content, and a check needs both. This file has one record of each kind, its
proofs, some proofs that must not count, and one list of cases that every kind
goes through.

``records`` holds, for each kind:

- ``document``: the record without a ``proof``;
- ``proofs``: ``ed25519`` and ``mldsa`` are the signer's own.
  ``ed25519WrongKey`` and ``mldsaWrongKey`` name the signer's key but were made
  by a stranger's. ``mldsaStranger`` is the stranger's own proof and says so.
  ``ed25519OtherContent`` and ``mldsaOtherContent`` were made by the signer,
  for another record;
- ``check``: the core's rule that checks it. ``door`` is the entry point and
  ``request`` its request. In the request, ``$document`` is the record's JSON
  text, ``$key`` the signer's Ed25519 key (``$keyBase64`` the same key in
  base64), ``$mldsa`` its ML-DSA key (or null) and ``$both`` the value of
  ``requirePostQuantum``. ``yes`` is what the answer holds when the record is
  accepted. ``reasons`` is true for a rule whose answer names
  ``post_quantum_required`` and ``mldsa_key_missing``.

``cases`` holds, for each case:

- ``proof``: the names of the proofs to put in the record, in a list, or one
  name for a ``proof`` that is one object, as a record with one signature has;
- ``keys``: ``both`` gives the check the signer's two keys, ``ed25519`` its
  Ed25519 key alone, and ``wrongMldsa`` the stranger's ML-DSA key beside it;
- ``requirePostQuantum``: null is the default, which asks for both proofs, as
  true does. False checks the Ed25519 proof alone, for a record made with 5.0.0;
- ``ok`` and ``reason``: whether the record is accepted, and the word a rule
  with ``reasons`` gives when it is not (null: any reason).

ML-DSA signatures are randomized, so each run writes new keys and proofs, and
each run's output is an equally good vector.

    PYTHONPATH=. python test-vectors/record-proofs/generate.py
"""

import base64
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from vouch import Signer  # noqa: E402
from vouch.accountability import audit_trail as at  # noqa: E402
from vouch.accountability import outcomes as oc  # noqa: E402
from vouch.accountability import transparency as tl  # noqa: E402
from vouch.crypto import data_integrity, multikey  # noqa: E402
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair, sign_proof_set  # noqa: E402
from vouch.heartbeat import conformance as cr  # noqa: E402
from vouch.keys import _did_key_of_public_jwk, _ed25519_jwk_pair  # noqa: E402
from vouch.profiles import budgets  # noqa: E402
from vouch.profiles.media import attribution, provenance  # noqa: E402
from vouch.profiles.reasoning import caveats, deliberation  # noqa: E402
from vouch.profiles.reputation import disputes, ledger, portability, receipts  # noqa: E402
from vouch.status import authority  # noqa: E402
from vouch.tools import proof_of_integration, tool_registry  # noqa: E402

OUT = Path(__file__).with_name("vector.json")
AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
NOW = "2026-12-01T09:05:00Z"
END = "2026-12-02T09:00:00Z"
AGENT = "did:web:agent.example.com"


def party(seed_byte: int, did: Optional[str] = None) -> Signer:
    private, public = _ed25519_jwk_pair(bytes([seed_byte]) * 32)
    return Signer(
        private_key=private,
        did=did or _did_key_of_public_jwk(public),
        mldsa_keypair=generate_mldsa_keypair(),
    )


SIGNER = party(0x61, "did:web:signer.example.com")
STRANGER = party(0x62, "did:web:stranger.example.com")
PERSON = party(0x63)


def unsigned(record: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    """The record as it is signed here: no proof, and fixed times."""
    record = {k: v for k, v in record.items() if k != "proof"}
    record.update({k: v for k, v in fields.items() if v is not None})
    return record


def pair(record: Dict[str, Any], by: Signer, method: Optional[Signer] = None) -> List[Any]:
    """The two proofs ``by`` makes, naming the keys of ``method``."""
    names = method or by
    return sign_proof_set(
        record,
        ed25519_private_key=by._raw_priv,
        ed25519_verification_method=names.verification_method_id(),
        mldsa_secret_key=by._mldsa_secret,
        mldsa_verification_method=names.mldsa_verification_method_id(),
        created=AT,
    )["proof"]


def proofs_of(record: Dict[str, Any]) -> Dict[str, Any]:
    ed25519, mldsa = pair(record, SIGNER)
    alone = data_integrity.build_proof(
        record, SIGNER._raw_priv, SIGNER.verification_method_id(), created=AT
    )
    assert alone == ed25519, "the Ed25519 proof is the one a record with one signature has"
    wrong_ed25519, wrong_mldsa = pair(record, STRANGER, method=SIGNER)
    other_ed25519, other_mldsa = pair(dict(record, note="another record"), SIGNER)
    return {
        "ed25519": ed25519,
        "mldsa": mldsa,
        "ed25519WrongKey": wrong_ed25519,
        "mldsaWrongKey": wrong_mldsa,
        "mldsaStranger": pair(record, STRANGER)[1],
        "ed25519OtherContent": other_ed25519,
        "mldsaOtherContent": other_mldsa,
    }


KEY, MLDSA, BOTH, DOCUMENT = "$key", "$mldsa", "$both", "$document"
KEYS = {"publicKey": KEY, "mldsaPublicKey": MLDSA, "requirePostQuantum": BOTH}
SECOND = "2026-12-01T09:00:00Z"


def _case(
    proof: Any, keys: str, both: Any, ok: bool, reason: Optional[str] = None
) -> Dict[str, Any]:
    return {
        "proof": proof,
        "keys": keys,
        "requirePostQuantum": both,
        "ok": ok,
        "reason": reason,
    }


REQUIRED, MISSING = "post_quantum_required", "mldsa_key_missing"
TWO = ["ed25519", "mldsa"]
CASES = {
    # The default: both proofs.
    "one signature": _case("ed25519", "ed25519", None, False, REQUIRED),
    "one signature, with an ML-DSA key": _case("ed25519", "both", None, False, REQUIRED),
    "one signature by another key": _case("ed25519WrongKey", "ed25519", None, False),
    "one signature for another record": _case("ed25519OtherContent", "ed25519", None, False),
    "two signatures, both keys": _case(TWO, "both", None, True),
    "two signatures in the other order": _case(["mldsa", "ed25519"], "both", None, True),
    "two signatures, no ML-DSA key": _case(TWO, "ed25519", None, False, MISSING),
    "two signatures, another ML-DSA key": _case(TWO, "wrongMldsa", None, False),
    "the ML-DSA proof is missing": _case(["ed25519"], "both", None, False),
    "the ML-DSA proof is missing, no ML-DSA key": _case(["ed25519"], "ed25519", None, False),
    "the Ed25519 proof is missing": _case(["mldsa"], "both", None, False),
    "the ML-DSA proof alone, as one object": _case("mldsa", "both", None, False),
    "the ML-DSA proof alone, no ML-DSA key": _case("mldsa", "ed25519", None, False),
    "the Ed25519 proof was made by another key": _case(
        ["ed25519WrongKey", "mldsa"], "both", None, False
    ),
    "the ML-DSA proof was made by another key": _case(
        ["ed25519", "mldsaWrongKey"], "both", None, False
    ),
    "the ML-DSA proof is a stranger's": _case(["ed25519", "mldsaStranger"], "both", None, False),
    "the ML-DSA proof is a stranger's, under the stranger's key": _case(
        ["ed25519", "mldsaStranger"], "wrongMldsa", None, False
    ),
    "the Ed25519 proof is for another record": _case(
        ["ed25519OtherContent", "mldsa"], "both", None, False
    ),
    "the ML-DSA proof is for another record": _case(
        ["ed25519", "mldsaOtherContent"], "both", None, False
    ),
    "the Ed25519 proof twice": _case(["ed25519", "ed25519"], "both", None, False),
    "the ML-DSA proof twice": _case(["ed25519", "mldsa", "mldsa"], "both", None, False),
    "no proof in the list": _case([], "both", None, False),
    # True: both, whatever keys are given.
    "both asked for: two signatures": _case(TWO, "both", True, True),
    "both asked for: one signature": _case("ed25519", "ed25519", True, False, REQUIRED),
    "both asked for: one signature, with an ML-DSA key": _case(
        "ed25519", "both", True, False, REQUIRED
    ),
    "both asked for: no ML-DSA key": _case(TWO, "ed25519", True, False, MISSING),
    "both asked for: the ML-DSA proof was made by another key": _case(
        ["ed25519", "mldsaWrongKey"], "both", True, False
    ),
    # False: the Ed25519 proof alone. An ML-DSA proof that is there must
    # still hold under the ML-DSA key given.
    "Ed25519 asked for: one signature": _case("ed25519", "ed25519", False, True),
    "Ed25519 asked for: one signature, with an ML-DSA key": _case("ed25519", "both", False, True),
    "Ed25519 asked for: two signatures, no ML-DSA key": _case(TWO, "ed25519", False, True),
    "Ed25519 asked for: one signature by another key": _case(
        "ed25519WrongKey", "ed25519", False, False
    ),
    "Ed25519 asked for: two signatures, the Ed25519 one by another key": _case(
        ["ed25519WrongKey", "mldsa"], "both", False, False
    ),
    "Ed25519 asked for: one signature for another record": _case(
        "ed25519OtherContent", "ed25519", False, False
    ),
    "Ed25519 asked for: the ML-DSA proof was made by another key": _case(
        ["ed25519", "mldsaWrongKey"], "both", False, False
    ),
    "Ed25519 asked for: a list of one signature": _case(["ed25519"], "ed25519", False, False),
    "Ed25519 asked for: the ML-DSA proof alone": _case(["mldsa"], "both", False, False),
}


def records() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}

    def add(
        kind: str,
        record: Dict[str, Any],
        door: Optional[str],
        request: Dict[str, Any],
        yes: Dict[str, Any],
        reasons: bool = True,
    ) -> None:
        check = {"door": door, "request": request, "yes": yes, "reasons": reasons}
        out[kind] = {"document": record, "proofs": proofs_of(record), "check": check}

    one = {"post_quantum": False}
    trail = at.AuditTrail()
    for n in range(2):
        trail.append("read", actor=AGENT, resource=f"doc-{n}", decision="allow")
    accountability = "accountability_rules"
    limits = "limits_rules"
    reasoning = "reasoning_rules"

    export = at.signed_export(trail, SIGNER, **one)
    add(
        "auditExport",
        unsigned(export, exportedAt=SECOND),
        accountability,
        {"fn": "verifyExport", "document": DOCUMENT, **KEYS},
        {"ok": True},
    )
    text = "".join(json.dumps(e.to_dict()) + "\n" for e in trail.entries)
    add(
        "auditHead",
        unsigned(at.signed_head(trail, SIGNER, **one), signedAt=SECOND),
        accountability,
        {"fn": "trailRead", "text": text, "signedHead": DOCUMENT, **KEYS},
        {"ok": True},
    )
    oversight = at.build_human_oversight_attestation(
        SIGNER, reviewer="Ana", action_ref="urn:uuid:action-1", decision="approved", **one
    )
    add(
        "humanOversight",
        unsigned(oversight, reviewedAt=SECOND),
        accountability,
        {"fn": "verifyOversight", "document": DOCUMENT, **KEYS},
        {"ok": True},
    )

    terms = {"method": "market-settlement", "resolutionCriteria": "price at expiry"}
    commitment, secret = oc.commit_outcome(
        SIGNER, claim={"dir": "up"}, settlement=terms, private=True, valid_from=AT, **one
    )
    add(
        "outcomeCommitment",
        unsigned(commitment),
        accountability,
        {"fn": "verifyCommitment", "commitment": DOCUMENT, **KEYS},
        {"ok": True},
    )
    attestation = oc.attest_outcome(
        SIGNER,
        commitment=commitment,
        outcome={"result": "up"},
        secret=secret,
        matches=True,
        valid_from=AT + timedelta(days=1),
        **one,
    )
    add(
        "outcomeAttestation",
        unsigned(attestation),
        accountability,
        {"fn": "verifyAttestation", "attestation": DOCUMENT, **KEYS},
        {"ok": True},
    )

    log = tl.TransparencyLog()
    for n in range(3):
        log.append({"n": n})
    head = tl.sign_tree_head(
        SIGNER, log, log_id="https://log.example.com/actions", timestamp=AT, **one
    )
    add(
        "treeHead",
        unsigned(head),
        accountability,
        {
            "fn": "verifyTreeHead",
            "treeHead": DOCUMENT,
            "logPublicKey": KEY,
            "logMldsaPublicKey": MLDSA,
            "requirePostQuantum": BOTH,
        },
        {"ok": True},
        reasons=False,
    )

    budget = budgets.build_budget_credential(
        SIGNER, subject_did=AGENT, currency="USD", per_transaction=100.0, daily=250.0, **one
    )
    add(
        "budget",
        unsigned(budget, validFrom=SECOND, validUntil=END),
        limits,
        {
            "fn": "budget.check",
            "credential": DOCUMENT,
            "agentDid": AGENT,
            "now": NOW,
            "payment": {"amount": "5", "currency": "USD"},
            **KEYS,
        },
        # A budget that holds asks for the total so far. One that does not is
        # refused at once.
        {"next": "read"},
    )

    state = receipts.build_state_receipt(
        SIGNER,
        agent=AGENT,
        interaction_id="i-1",
        action="pay",
        result="success",
        valid_from=AT,
        **one,
    )
    penalty = receipts.build_penalty_receipt(
        SIGNER,
        agent=AGENT,
        interaction_id="i-2",
        kind="policy-violation",
        severity=0.5,
        valid_from=AT,
        **one,
    )
    dispute = disputes.build_dispute(SIGNER, receipt=penalty, reason="issued in error", **one)
    resolution = disputes.build_dispute_resolution(SIGNER, dispute=dispute, upheld=True, **one)
    book = ledger.ReputationLedger(
        resolver=lambda did: SIGNER.get_public_key_jwk(), require_post_quantum=False
    )
    book.append(state)
    score = book.score(AGENT)
    snapshot = book.snapshot(SIGNER, AGENT, **one)
    threshold = portability.build_reputation_proof(
        SIGNER,
        AGENT,
        score,
        predicates=[{"path": "composite", "op": ">=", "value": 10}],
        audience="did:web:shop.example.com",
        **one,
    )
    verify = {"fn": "reputation.verify", "record": DOCUMENT, **KEYS}
    for kind, name, record, more in (
        ("stateReceipt", "state", state, {}),
        ("penaltyReceipt", "penalty", penalty, {}),
        ("dispute", "dispute", dispute, {}),
        ("disputeResolution", "resolution", resolution, {}),
        ("reputationSnapshot", "snapshot", snapshot, {"at": NOW}),
        (
            "reputationProof",
            "proof",
            threshold,
            {"at": NOW, "audience": "did:web:shop.example.com"},
        ),
    ):
        record = unsigned(record, validFrom=SECOND, validUntil=END if more else None)
        add(kind, record, limits, {**verify, "type": name, **more}, {"allowed": True})

    grant = caveats.build_capability(
        SIGNER,
        to=AGENT,
        attenuation={"action": "refund", "target": "store"},
        caveats=[caveats.value_ceiling("under-200", field="amount", limit=200)],
        valid_from=AT,
        **one,
    )
    add(
        "capability",
        unsigned(grant, validUntil=END),
        reasoning,
        {
            "fn": "verifyCapability",
            "chain": [DOCUMENT],
            "context": json.dumps({"action": "refund", "target": "store", "amount": 5}),
            "now": NOW,
            "trustedRoot": SIGNER.did,
            "requirePostQuantum": BOTH,
            "answers": {
                "keys": {SIGNER.did: {"ed25519": KEY, "mldsa": MLDSA}},
                "revoked": {grant["id"]: False, SIGNER.did: False, AGENT: False},
            },
        },
        {"ok": True},
        reasons=False,
    )

    wire = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}
    intent = deliberation.commit_intent(
        SIGNER,
        intent=wire,
        reversibility_class=deliberation.CLASS_IRREVERSIBLE_FINANCIAL,
        min_seconds=60,
        veto_authorities=[STRANGER.did],
        opens_at=AT,
        **one,
    )
    add(
        "deliberationIntent",
        unsigned(intent, validFrom=SECOND),
        reasoning,
        {"fn": "verifyIntent", "credential": DOCUMENT, **KEYS},
        {"ok": True},
        reasons=False,
    )

    record = json.loads((ROOT / "test-vectors/governor/vector.json").read_text(encoding="utf-8"))
    decision = json.loads(record["record"]["verify"][0]["record"])
    decision["governor"] = SIGNER.did
    add(
        "governorDecision",
        unsigned(decision),
        limits,
        {"fn": "governor.verifyRecord", "record": DOCUMENT, "governor": SIGNER.did, **KEYS},
        {"ok": True},
        reasons=False,
    )

    made_by = provenance.sign_inference_provenance(
        SIGNER,
        output="approved",
        model_weights_hash=provenance.weights_hash(b"weights"),
        context_chunks=["order 7", "policy"],
        valid_from=AT,
        **one,
    )
    add(
        "inferenceProvenance",
        unsigned(made_by),
        "media_rules",
        {"fn": "provenanceVerify", "credential": DOCUMENT, **KEYS},
        {"valid": True},
        reasons=False,
    )

    manifest = {
        "@context": attribution.CONTEXT,
        "type": attribution.MANIFEST_TYPE,
        "commit": "working-tree",
        "createdBy": SIGNER.did,
        "aiSession": {"did": PERSON.did, "model": None, "publicKeyJwk": {}},
        "files": [
            {
                "path": "a.txt",
                "sha256": attribution._sha256_text("one\n"),
                "lineCount": 1,
                "regions": [
                    {
                        "startLine": 1,
                        "endLine": 1,
                        "source": "human",
                        "author": SIGNER.did,
                        "model": None,
                    }
                ],
            }
        ],
        "aiAttestations": [],
        "createdAt": SECOND,
    }
    add(
        "attributionManifest",
        manifest,
        "media_rules",
        {
            "fn": "attributionVerify",
            "manifest": DOCUMENT,
            "humanKey": KEY,
            "humanMldsaKey": MLDSA,
            "requirePostQuantum": BOTH,
            "files": None,
        },
        {"valid": True},
    )

    status = authority.sign_authority_state(
        SIGNER, 5, subject_did=AGENT, valid_from=AT, created=AT, **one
    )
    add(
        "authorityState",
        unsigned(status, validUntil=END),
        "authority_state_rules",
        {
            "fn": "verify",
            "credential": DOCUMENT,
            "publicKey": "$keyBase64",
            "mldsaPublicKey": MLDSA,
            "requirePostQuantum": BOTH,
            "now": NOW,
        },
        {"valid": True},
        reasons=False,
    )

    tool = tool_registry.signable_view(
        tool_registry.sign_tool(
            SIGNER,
            {
                "name": "get_invoice",
                "description": "Read one invoice.",
                "inputSchema": {"type": "object"},
            },
            **one,
        )
    )
    add(
        "toolDescriptor",
        tool,
        "tool_rules",
        {
            "fn": "toolCheck",
            "tool": DOCUMENT,
            "publishers": {SIGNER.did: {"ed25519": KEY, "mldsa": MLDSA}},
            "requirePostQuantum": BOTH,
        },
        {"allowed": True},
    )

    challenge = proof_of_integration.build_integration_challenge(
        "https://signer.example.com/mcp", "sign", nonce="ab" * 32
    )
    answer = proof_of_integration.answer_integration_challenge(
        challenge,
        private_key=json.dumps(json.loads(SIGNER._key.export_private())),
        did=SIGNER.did,
        **one,
    )
    add(
        "integrationResponse",
        unsigned(answer, validFrom=SECOND),
        "tool_rules",
        {"fn": "integrationVerify", "response": DOCUMENT, "challenge": challenge, **KEYS},
        {"valid": True},
        reasons=False,
    )

    # The core has no rule for this record: Python checks it.
    seen = cr.build_conformance_receipt(
        subject=AGENT,
        surface="https://agent.example.com/mcp",
        criteria="tools-list",
        result="pass",
        private_key=json.dumps(json.loads(SIGNER._key.export_private())),
        did=SIGNER.did,
        observed_at=AT,
        **one,
    )
    add("conformanceReceipt", unsigned(seen), None, {}, {}, reasons=False)
    return out


def key_forms(signer: Signer) -> Dict[str, str]:
    raw = signer._raw_priv.public_key().public_bytes_raw()
    return {
        "did": signer.did,
        "ed25519": multikey.encode_ed25519_public(raw),
        "ed25519Base64": base64.b64encode(raw).decode("ascii"),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


def main() -> None:
    vector = {
        "description": " ".join((__doc__ or "").split("\n\n")[1].split()),
        "keys": {"signer": key_forms(SIGNER), "stranger": key_forms(STRANGER)},
        "cases": [{"name": name, **case} for name, case in CASES.items()],
        "records": records(),
    }
    OUT.write_text(json.dumps(vector, indent=1) + "\n", encoding="utf-8")
    print(f"{len(vector['records'])} records, {len(CASES)} cases each: {OUT}")


if __name__ == "__main__":
    main()
