#!/usr/bin/env python3
"""
Signed records as Vouch Protocol 5.0.0 made them (test-vectors/records-5.0.0/vector.json).

``records`` holds one record of each kind, made by the published 5.0.0 package
with nothing but its defaults. ``keys`` holds the public keys of the three
parties that signed them. A later version must give each record the answer 5.0.0
gave, when it is asked the way a 5.0.0 user asks.

This file is also the 5.0.0 user: ``make`` calls each signing function, and
``check`` each checking function, with arguments 5.0.0 has and no others. So it
runs on both versions.

To write the vector again, run this in an environment that has the published
package and nothing of this repository::

    pip install vouch-protocol==5.0.0
    python generate.py

``python generate.py --make FILE`` writes records made by the version it runs
on, and ``python generate.py --check FILE`` checks the records of a file. With
them, 5.0.0 can check what a later version made::

    python generate.py --make new.json      # with the later version
    python generate.py --check new.json     # with 5.0.0
"""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict

from vouch import Signer, generate_identity
from vouch.accountability import audit_trail, outcomes, transparency
from vouch.crypto import data_integrity, multikey
from vouch.heartbeat import conformance
from vouch.integrations import amnesia
from vouch.profiles import budgets
from vouch.profiles.governor import authority as governor_authority
from vouch.profiles.governor import records as governor_records
from vouch.profiles.media import attribution, provenance
from vouch.profiles.reasoning import caveats, deliberation
from vouch.profiles.reputation import disputes, ledger, policy, portability, receipts
from vouch.profiles.reputation.aggregate import ReputationScore
from vouch.status import authority
from vouch.tools import proof_of_integration, tool_registry

OUT = Path(__file__).with_name("vector.json")
AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
SOON = AT + timedelta(minutes=5)
#: Some 5.0.0 checks read the clock and take no time, so what they check lasts.
LONG = 100 * 365 * 86400
WIRE = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}
SETTLEMENT = {"method": "market-settlement", "resolutionCriteria": "price at expiry"}
CODE = "first = 1\nsecond = 2\n"

Keys = Dict[str, Dict[str, str]]


def parties() -> Dict[str, Any]:
    """The three parties, each as a 5.0.0 user makes one: with both keys."""
    return {
        name: Signer.from_keypair(generate_identity(domain=f"{name}.example.com"))
        for name in ("issuer", "agent", "person")
    }


def public_keys(signers: Dict[str, Any]) -> Keys:
    return {
        name: {
            "did": signer.get_did(),
            "ed25519": multikey.encode_ed25519_public(
                signer._raw_priv.public_key().public_bytes_raw()
            ),
            "jwk": signer.get_public_key_jwk(),
            "mldsa": signer.public_key_mldsa_multikey(),
        }
        for name, signer in signers.items()
    }


def _trail() -> Any:
    trail = audit_trail.AuditTrail()
    for n in range(3):
        trail.append(
            "read", actor="did:web:agent.example.com", resource=f"doc-{n}", decision="allow"
        )
    return trail


def _log() -> Any:
    log = transparency.TransparencyLog()
    for n in range(3):
        log.append({"n": n})
    return log


def make(signers: Dict[str, Any], folder: Path) -> Dict[str, Any]:
    """One record of each kind, with the defaults of the version this runs on.
    ``folder`` is an empty one for the attribution session."""
    issuer, agent, person = signers["issuer"], signers["agent"], signers["person"]
    did = agent.get_did()
    out: Dict[str, Any] = {}
    trail = _trail()
    out["auditExport"] = audit_trail.signed_export(trail, issuer)
    out["auditHead"] = {
        "head": audit_trail.signed_head(trail, issuer),
        "entries": [entry.to_dict() for entry in trail.entries],
    }
    out["humanOversight"] = audit_trail.build_human_oversight_attestation(
        issuer, reviewer="Ana", action_ref="urn:uuid:action-1", decision="approved"
    )
    commitment, secret = outcomes.commit_outcome(
        issuer, claim={"dir": "up"}, settlement=SETTLEMENT, private=True, valid_from=AT
    )
    out["outcome"] = {
        "commitment": commitment,
        "attestation": outcomes.attest_outcome(
            issuer,
            commitment=commitment,
            outcome={"result": "up"},
            secret=secret,
            matches=True,
            valid_from=AT + timedelta(days=1),
        ),
    }
    out["treeHead"] = transparency.sign_tree_head(
        issuer, _log(), log_id="https://log.example.com/actions", timestamp=AT
    )
    out["budget"] = budgets.build_budget_credential(
        issuer, subject_did=did, currency="USD", daily=250.0, valid_seconds=LONG
    )
    state = receipts.build_state_receipt(
        issuer, agent=did, interaction_id="i-1", action="pay", result="success", valid_from=AT
    )
    penalty = receipts.build_penalty_receipt(
        issuer, agent=did, interaction_id="i-2", kind="policy-violation", valid_from=AT
    )
    out["stateReceipt"], out["penaltyReceipt"] = state, penalty
    dispute = disputes.build_dispute(agent, receipt=penalty, reason="issued in error")
    out["dispute"] = {
        "dispute": dispute,
        "resolution": disputes.build_dispute_resolution(person, dispute=dispute, upheld=True),
    }
    book = ledger.ReputationLedger(resolver=lambda _: issuer.get_public_key_jwk())
    book.append(state)
    score: ReputationScore = book.score(did, at=SOON)
    out["reputationSnapshot"] = ledger.build_reputation_credential(
        issuer, did, score, valid_from=AT
    )
    out["reputationProof"] = portability.build_reputation_proof(
        issuer,
        did,
        score,
        predicates=[{"path": "composite", "op": ">=", "value": 10}],
        valid_from=AT,
    )
    out["capability"] = caveats.build_capability(
        issuer,
        to=did,
        attenuation={"action": "refund", "target": "store"},
        caveats=[caveats.value_ceiling("under-200", field="amount", limit=200)],
        valid_from=AT,
    )
    announced = deliberation.commit_intent(
        agent,
        intent=WIRE,
        reversibility_class="reversible",
        veto_authorities=[person.get_did()],
        opens_at=AT,
    )
    out["deliberation"] = {
        "intent": announced,
        "execution": deliberation.execute(agent, intent_credential=announced, closed_at=SOON),
    }
    out["veto"] = {
        **out["deliberation"],
        "veto": deliberation.veto_intent(person, intent_credential=announced, reason="stop"),
    }
    out["governorDecision"] = governor_records.sign_decision_record(
        {
            "type": governor_records.RECORD_TYPE,
            "requestId": "request-1",
            "timestamp": "2026-12-01T09:00:00Z",
            "governor": issuer.get_did(),
            "inputs": [
                {
                    "role": "owner",
                    "level": 2,
                    "reason": "owner_signed",
                    "sha256": "sha256:" + "0" * 64,
                    "issuer": did,
                    "credentialId": "urn:uuid:26495fed-2c6c-46e5-b0fe-a9dca54333b8",
                }
            ],
            "verdict": "deny",
            "reasons": ["not_asked_for"],
        },
        issuer,
    )
    out["authorityState"] = authority.sign_authority_state(
        issuer, 5, subject_did=did, valid_from=AT, valid_seconds=LONG
    )
    out["workerEpoch"] = governor_authority.end_worker_authority(
        issuer, did, after_epoch=5, valid_seconds=LONG
    )
    out["inferenceProvenance"] = provenance.sign_inference_provenance(
        issuer,
        output="approved",
        model_weights_hash=provenance.weights_hash(b"weights"),
        valid_from=AT,
    )
    session = attribution.AttributionSession(folder)
    session.record_edit("code.py", CODE.splitlines(True)[0], "")
    out["attributionManifest"] = {
        "manifest": session.finalize({"code.py": CODE}, issuer),
        "aiKey": session.ai_public_key_jwk,
    }
    out["toolDescriptor"] = tool_registry.sign_tool(
        issuer,
        {
            "name": "get_invoice",
            "description": "Read one invoice.",
            "inputSchema": {"type": "object"},
        },
    )
    private = {"private_key": issuer._key.export_private(), "did": issuer.get_did()}
    challenge = proof_of_integration.build_integration_challenge(
        "https://issuer.example.com/mcp", "sign", nonce="ab" * 32
    )
    out["integrationResponse"] = {
        "challenge": challenge,
        "response": proof_of_integration.answer_integration_challenge(challenge, **private),
    }
    out["conformanceReceipt"] = conformance.build_conformance_receipt(
        subject=did,
        surface="https://agent.example.com/mcp",
        criteria="tools-list",
        result="pass",
        observed_at=AT,
        **private,
    )
    out["amnesiaAttestation"] = amnesia.attest_decision(
        {
            "workspace": "/work",
            "decided_at": "2026-12-01T09:00:00Z",
            "diff_hash": "sha256:" + "0" * 64,
            "policy_hash": "sha256:" + "1" * 64,
            "overall": "allow",
        },
        issuer,
    ).credential
    return out


def _book(keys: Keys) -> Any:
    known = {party["did"]: party["ed25519"] for party in keys.values()}
    return ledger.ReputationLedger(resolver=known.get)


def _audit_head(kept: Any, keys: Keys) -> bool:
    entries = [audit_trail.AuditEntry.from_dict(entry) for entry in kept["entries"]]
    return audit_trail.verify_against_head(entries, kept["head"], keys["issuer"]["ed25519"])[0]


def _outcome(kept: Any, keys: Keys) -> bool:
    key = keys["issuer"]["ed25519"]
    return (
        outcomes.verify_commitment(kept["commitment"], key)[0]
        and outcomes.verify_attestation(
            kept["attestation"], key, commitment=kept["commitment"], committer_public_key=key
        )[0]
    )


def _tree_head(kept: Any, keys: Keys) -> bool:
    key = keys["issuer"]["ed25519"]
    proof = _log().inclusion_proof(1)
    return (
        transparency.verify_tree_head(kept, key)[0]
        and transparency.check_inclusion({"n": 1}, 1, kept, proof, log_public_key=key) is None
    )


def _budget(kept: Any, keys: Keys) -> bool:
    verifier = budgets.BudgetVerifier(
        kept, public_key=keys["issuer"]["ed25519"], agent_did=keys["agent"]["did"]
    )
    return verifier.check_payment("2", currency="USD").allowed


def _dispute(kept: Any, keys: Keys) -> bool:
    book = _book(keys)
    book.apply_resolution(kept["resolution"], keys["person"]["ed25519"])
    return (
        disputes.verify_dispute(kept["dispute"], keys["agent"]["ed25519"])[0]
        and disputes.verify_dispute_resolution(kept["resolution"], keys["person"]["ed25519"])[0]
    )


def _snapshot(kept: Any, keys: Keys) -> bool:
    key, did = keys["issuer"]["ed25519"], keys["agent"]["did"]
    rule = policy.ReputationPolicy(min_composite=1)
    return (
        ledger.verify_reputation_credential(kept, key, at=SOON)[0]
        and policy.evaluate_reputation(kept, rule, subject=did, public_key=key, at=SOON).allowed
    )


def _capability(kept: Any, keys: Keys) -> bool:
    known = {party["did"]: party["ed25519"] for party in keys.values()}
    problem = caveats.verify_capability(
        [kept],
        known.get,
        {"action": "refund", "target": "store", "amount": 5},
        root_issuer=keys["issuer"]["did"],
        now=SOON,
    )
    return problem is None


def _execution(kept: Any, keys: Keys) -> Any:
    return deliberation.check_execution(
        kept["execution"],
        kept["intent"],
        keys["agent"]["ed25519"],
        vetoes=[kept["veto"]] if "veto" in kept else [],
        veto_public_keys={keys["person"]["did"]: keys["person"]["ed25519"]},
        now=SOON,
    )


def _state(kept: Any, keys: Keys) -> bool:
    issuer = keys["issuer"]
    trusted = {issuer["did"]: issuer["ed25519"]}
    return (
        authority.verify_authority_state(kept, issuer["ed25519"], issuer_did=issuer["did"])[0]
        and authority.verify_authority_state(kept, trusted_authorities=trusted)[0]
        and authority.AuthorityEpochs(trusted).publish(kept)
        == kept["credentialSubject"]["authorityEpoch"]
    )


def _tool(kept: Any, keys: Keys) -> bool:
    issuer = keys["issuer"]
    gate = tool_registry.ToolGate({issuer["did"]: issuer["ed25519"]})
    return (
        tool_registry.verify_tool(kept, issuer["ed25519"])
        and gate.approve(kept).allowed
        and gate.check(kept).allowed
    )


def _receipt(kept: Any, keys: Keys) -> bool:
    key, holder = keys["issuer"]["ed25519"], keys["agent"]["did"]
    trust = conformance.consumable_trust([kept], at_time=SOON, prober_public_key=key, holder=holder)
    return conformance.verify_conformance_receipt(kept, public_key=key)[0] and trust > 99


def _signed(kept: Any, keys: Keys) -> bool:
    from vouch.verifier import _coerce_ed25519_public_key

    return data_integrity.verify_proof(kept, _coerce_ed25519_public_key(keys["issuer"]["ed25519"]))


def _with_issuer(verify: Callable[..., Any]) -> Callable[[Any, Keys], bool]:
    """A check that takes the record and its issuer's key, and answers yes or
    no, alone or with what the record says."""

    def check(kept: Any, keys: Keys) -> bool:
        answer = verify(kept, keys["issuer"]["ed25519"])
        return bool(answer[0] if isinstance(answer, tuple) else answer)

    return check


#: How a 5.0.0 user checks each kind. True: the record holds.
CHECKS: Dict[str, Callable[[Any, Keys], bool]] = {
    "auditExport": _with_issuer(audit_trail.verify_export),
    "auditHead": _audit_head,
    "humanOversight": _with_issuer(audit_trail.verify_human_oversight_attestation),
    "outcome": _outcome,
    "treeHead": _tree_head,
    "budget": _budget,
    "stateReceipt": lambda kept, keys: (
        _with_issuer(receipts.verify_state_receipt)(kept, keys) and _book(keys).append(kept)
    ),
    "penaltyReceipt": lambda kept, keys: (
        _with_issuer(receipts.verify_penalty_receipt)(kept, keys) and _book(keys).append(kept)
    ),
    "dispute": _dispute,
    "reputationSnapshot": _snapshot,
    "reputationProof": lambda kept, keys: portability.verify_reputation_proof(
        kept, keys["issuer"]["ed25519"], at=SOON
    )[0],
    "capability": _capability,
    "deliberation": lambda kept, keys: (
        deliberation.verify_intent(kept["intent"], keys["agent"]["ed25519"])[0]
        and _execution(kept, keys) is None
    ),
    "veto": lambda kept, keys: _execution(kept, keys) == deliberation.REASON_VETOED,
    "governorDecision": lambda kept, keys: governor_records.verify_decision_record(
        kept, governor_did=keys["issuer"]["did"], public_key=keys["issuer"]["ed25519"]
    )[0],
    "authorityState": _state,
    "workerEpoch": _state,
    "inferenceProvenance": _with_issuer(provenance.verify_inference_provenance),
    "attributionManifest": lambda kept, keys: (
        attribution.verify_manifest(kept["manifest"], keys["issuer"]["jwk"], kept["aiKey"]).ok
    ),
    "toolDescriptor": _tool,
    "integrationResponse": lambda kept, keys: proof_of_integration.verify_integration_response(
        kept["response"], kept["challenge"], public_key=keys["issuer"]["ed25519"]
    )[0],
    "conformanceReceipt": _receipt,
    "amnesiaAttestation": _signed,
}


def _version() -> str:
    from importlib.metadata import version

    return version("vouch-protocol")


def main() -> int:
    import tempfile

    if sys.argv[1:2] == ["--check"]:
        kept = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        answers = {kind: CHECKS[kind](r, kept["keys"]) for kind, r in kept["records"].items()}
        print(json.dumps(answers, indent=1))
        return 0 if len(answers) == len(CHECKS) and all(answers.values()) else 1
    target = Path(sys.argv[2]) if sys.argv[1:2] == ["--make"] else OUT
    if target == OUT and _version() != "5.0.0":
        print("run this with the published vouch-protocol 5.0.0", file=sys.stderr)
        return 2
    signers = parties()
    with tempfile.TemporaryDirectory() as folder:
        records = make(signers, Path(folder))
    vector = {
        "description": " ".join((__doc__ or "").split("\n\n")[1].split()),
        "keys": public_keys(signers),
        "records": records,
    }
    target.write_text(json.dumps(vector, indent=1) + "\n", encoding="utf-8")
    print(f"{len(records)} records: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
