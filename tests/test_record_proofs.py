"""How each kind of signed record has its proofs checked.

test-vectors/record-proofs/vector.json has one record of each kind and one
list of cases: one proof or two, either one missing, made by another key, for
another record, or with no key to check it, under each value of
``require_post_quantum``. Each case goes through the record's public check in
Python and through the core's rule.
"""

from __future__ import annotations

import copy
import json
import logging
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import pytest

from vouch import Signer, _core, generate_identity
from vouch.accountability import audit_trail as at
from vouch.accountability import outcomes as oc
from vouch.accountability import transparency as tl
from vouch.crypto import record_proofs
from vouch.heartbeat import conformance as cr
from vouch.profiles import budgets
from vouch.profiles.governor.records import verify_decision_record
from vouch.profiles.media import attribution, provenance
from vouch.profiles.reasoning import caveats, deliberation
from vouch.profiles.reputation import disputes, ledger, portability, receipts
from vouch.status import authority
from vouch.tools import proof_of_integration, tool_registry

pytestmark = pytest.mark.post_quantum_default

VECTOR = json.loads(
    (Path(__file__).resolve().parents[1] / "test-vectors/record-proofs/vector.json").read_text(
        encoding="utf-8"
    )
)
SIGNER, STRANGER = VECTOR["keys"]["signer"], VECTOR["keys"]["stranger"]
NOW = datetime(2026, 12, 1, 9, 5, tzinfo=timezone.utc)
AGENT = "did:web:agent.example.com"


def document_of(record: Dict[str, Any], case: Dict[str, Any]) -> Dict[str, Any]:
    names = case["proof"]
    proof = (
        [record["proofs"][name] for name in names]
        if isinstance(names, list)
        else record["proofs"][names]
    )
    return copy.deepcopy(dict(record["document"], proof=proof))


def mldsa_of(case: Dict[str, Any]) -> Optional[str]:
    return {"both": SIGNER["mldsa"], "wrongMldsa": STRANGER["mldsa"], "ed25519": None}[case["keys"]]


# --- the public check of each kind: whether it says yes, and why not ---------

Answer = Tuple[bool, str]
Check = Callable[[Dict[str, Any], Optional[str], Optional[bool]], Answer]


def _pair(function: Callable[..., Any], **more: Any) -> Check:
    """A check that answers (ok, ...) and takes the three key options."""

    def check(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
        out = function(
            document,
            public_key=SIGNER["ed25519"],
            mldsa_public_key=mldsa,
            require_post_quantum=both,
            **more,
        )
        return out[0], str(out[1:])

    return check


def _plain(function: Callable[..., Any], **more: Any) -> Check:
    """The same for a check whose key has no name of its own."""

    def check(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
        out = function(
            document,
            SIGNER["ed25519"],
            mldsa_public_key=mldsa,
            require_post_quantum=both,
            **more,
        )
        return (out, "") if isinstance(out, bool) else (out[0], str(out[1:]))

    return check


def _audit_head(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    text = VECTOR["records"]["auditHead"]["check"]["request"]["text"]
    entries = [at.AuditEntry(**_entry(json.loads(line))) for line in text.splitlines()]
    ok, reasons = at.verify_against_head(
        entries,
        document,
        SIGNER["ed25519"],
        mldsa_public_key=mldsa,
        require_post_quantum=both,
    )
    return ok, str(reasons)


def _entry(row: Dict[str, Any]) -> Dict[str, Any]:
    return dict(at.AuditEntry.from_dict(row).__dict__)


def _tree_head(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    out = tl.verify_tree_head(
        document, SIGNER["ed25519"], log_mldsa_public_key=mldsa, require_post_quantum=both
    )
    return out[0], str(out[1:])


def _budget(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    verdict = budgets.BudgetVerifier(
        document,
        public_key=SIGNER["ed25519"],
        mldsa_public_key=mldsa,
        require_post_quantum=both,
        agent_did=AGENT,
    ).check_payment("5", currency="USD", now=NOW)
    mandate = budgets.verify_mandate_within_budget(
        document,
        {"amount": "5", "currency": "USD"},
        budget_public_key=SIGNER["ed25519"],
        budget_mldsa_public_key=mldsa,
        require_post_quantum=both,
        agent_did=AGENT,
        now=NOW,
    )
    assert mandate.allowed == verdict.allowed
    return verdict.allowed, str(verdict.reasons)


def _capability(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    why = caveats.verify_capability(
        [document],
        {SIGNER["did"]: SIGNER["ed25519"]}.get,
        {"action": "refund", "target": "store", "amount": 5},
        root_issuer=SIGNER["did"],
        mldsa_key_resolver={SIGNER["did"]: mldsa}.get,
        require_post_quantum=both,
        now=NOW,
    )
    return why is None, str(why)


def _manifest(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    out = attribution.verify_manifest(
        document,
        attribution.public_jwk_from("did:key:" + SIGNER["ed25519"]),
        human_mldsa_public_key=mldsa,
        require_post_quantum=both,
    )
    return out.ok, str(out.reasons)


def _tool(document: Dict[str, Any], mldsa: Optional[str], both: Optional[bool]) -> Answer:
    options = {"mldsa_public_key": mldsa, "require_post_quantum": both}
    ok = tool_registry.verify_tool(document, SIGNER["ed25519"], **options)
    gate = tool_registry.ToolGate(require_post_quantum=both)
    gate.trust_publisher(SIGNER["did"], SIGNER["ed25519"], mldsa)
    verdict = gate.check(document)
    assert verdict.allowed is ok
    return ok, str(verdict.reasons)


CHECKS: Dict[str, Check] = {
    "auditExport": _plain(at.verify_export),
    "auditHead": _audit_head,
    "humanOversight": _plain(at.verify_human_oversight_attestation),
    "outcomeCommitment": _plain(oc.verify_commitment_reasons),
    "outcomeAttestation": _plain(oc.verify_attestation_reasons),
    "treeHead": _tree_head,
    "budget": _budget,
    "stateReceipt": _plain(receipts.verify_state_receipt),
    "penaltyReceipt": _plain(receipts.verify_penalty_receipt),
    "dispute": _plain(disputes.verify_dispute),
    "disputeResolution": _plain(disputes.verify_dispute_resolution),
    "reputationSnapshot": _plain(ledger.verify_reputation_credential, at=NOW),
    "reputationProof": _plain(
        portability.verify_reputation_proof, audience="did:web:shop.example.com", at=NOW
    ),
    "capability": _capability,
    "deliberationIntent": _plain(deliberation.verify_intent),
    "governorDecision": _pair(verify_decision_record, governor_did=SIGNER["did"]),
    "inferenceProvenance": _plain(provenance.verify_inference_provenance),
    "attributionManifest": _manifest,
    "authorityState": _plain(authority.verify_authority_state, at_time=NOW),
    "toolDescriptor": _tool,
    "integrationResponse": _pair(
        proof_of_integration.verify_integration_response,
        challenge=VECTOR["records"]["integrationResponse"]["check"]["request"]["challenge"],
    ),
    "conformanceReceipt": _pair(cr.verify_conformance_receipt),
}

#: The Python checks whose answer names the two reasons.
NAMED = {
    "auditExport",
    "auditHead",
    "outcomeCommitment",
    "outcomeAttestation",
    "budget",
    "attributionManifest",
    "toolDescriptor",
}


def test_the_vector_has_every_kind_of_record() -> None:
    assert set(CHECKS) == set(VECTOR["records"])


#: "whenPresent" is the core's word for a key that was found and not given. A
#: caller of the Python checks gives keys, so it has no such word.
GIVEN = [case for case in VECTOR["cases"] if case["requirePostQuantum"] != "whenPresent"]


@pytest.mark.parametrize("case", GIVEN, ids=lambda c: c["name"])
@pytest.mark.parametrize("kind", sorted(CHECKS))
def test_the_check_of_each_record(kind: str, case: Dict[str, Any]) -> None:
    document = document_of(VECTOR["records"][kind], case)
    ok, why = CHECKS[kind](document, mldsa_of(case), case["requirePostQuantum"])
    assert ok is case["ok"], why
    if kind in NAMED and case["reason"]:
        assert case["reason"] in why


def _filled(value: Any, given: Dict[str, Any]) -> Any:
    if isinstance(value, dict):
        return {k: _filled(v, given) for k, v in value.items()}
    if isinstance(value, list):
        return [_filled(v, given) for v in value]
    return given[value] if isinstance(value, str) and value in given else value


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
@pytest.mark.parametrize(
    "kind", sorted(k for k, r in VECTOR["records"].items() if r["check"]["door"])
)
def test_the_core_rule_of_each_record(kind: str, case: Dict[str, Any]) -> None:
    record = VECTOR["records"][kind]
    check = record["check"]
    request = _filled(
        check["request"],
        {
            "$document": json.dumps(document_of(record, case)),
            "$key": SIGNER["ed25519"],
            "$keyBase64": SIGNER["ed25519Base64"],
            "$mldsa": mldsa_of(case),
            "$both": case["requirePostQuantum"],
        },
    )
    door = check["door"]
    call = _core.call if door == "authority_state_rules" else _core.call_secret
    try:
        answer = json.loads(call(door, json.dumps(request)))
    except _core.CoreError as refused:
        # The authority state rule refuses a malformed set with an error.
        assert kind == "authorityState" and not case["ok"], refused
        return
    yes = all(answer.get(name) == value for name, value in check["yes"].items())
    assert yes is case["ok"], answer
    if check["reasons"] and case["reason"]:
        assert case["reason"] in json.dumps(answer)


# --- signing ----------------------------------------------------------------


def _signers() -> Tuple[Signer, Signer]:
    keys = generate_identity(domain="signer.example.com")
    alone = Signer(private_key=keys.private_key_jwk, did=keys.did)
    return Signer.from_keypair(keys), alone


BUILDERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "signed_export": lambda s, **o: at.signed_export(at.AuditTrail(), s, **o),
    "signed_head": lambda s, **o: at.signed_head(at.AuditTrail(), s, **o),
    "oversight": lambda s, **o: at.build_human_oversight_attestation(
        s, reviewer="Ana", action_ref="a", decision="approved", **o
    ),
    "tree head": lambda s, **o: tl.sign_tree_head(s, tl.TransparencyLog(), log_id="log", **o),
    "budget": lambda s, **o: budgets.build_budget_credential(
        s, subject_did=AGENT, currency="USD", daily=5.0, **o
    ),
    "state receipt": lambda s, **o: receipts.build_state_receipt(
        s, agent=AGENT, interaction_id="i", action="pay", result="success", **o
    ),
    "penalty receipt": lambda s, **o: receipts.build_penalty_receipt(
        s, agent=AGENT, interaction_id="i", kind="policy-violation", severity=0.5, **o
    ),
    "capability": lambda s, **o: caveats.build_capability(
        s, to=AGENT, attenuation={"action": "a"}, caveats=[], **o
    ),
    "authority state": lambda s, **o: authority.sign_authority_state(s, 1, **o),
    "provenance": lambda s, **o: provenance.sign_inference_provenance(
        s, output="x", model_weights_hash="uAA", **o
    ),
    "tool": lambda s, **o: tool_registry.sign_tool(s, {"name": "t"}, **o),
}


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_a_record_is_signed_with_one_key_and_with_both_when_asked(name: str) -> None:
    build = BUILDERS[name]
    signer, alone = _signers()
    for signs in (signer, alone):
        assert build(signs)["proof"]["cryptosuite"] == "eddsa-jcs-2022"
        assert build(signs, post_quantum=False)["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    suites = [proof["cryptosuite"] for proof in build(signer, post_quantum=True)["proof"]]
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    with pytest.raises(Exception, match="holds no post-quantum key"):
        build(alone, post_quantum=True)
    for guess in ("no", None, 1):
        with pytest.raises(Exception, match="post_quantum is True or False"):
            build(signer, post_quantum=guess)


def test_a_key_that_is_not_an_mldsa_key_is_the_callers_mistake() -> None:
    record = VECTOR["records"]["auditExport"]
    document = document_of(record, VECTOR["cases"][0])
    for bad in ("nonsense", SIGNER["ed25519"], b"short", 5):
        with pytest.raises(ValueError):
            at.verify_export(document, SIGNER["ed25519"], mldsa_public_key=bad)
    for guess in ("false", "whenPresent", 0):
        with pytest.raises(ValueError):
            at.verify_export(
                document,
                SIGNER["ed25519"],
                mldsa_public_key=SIGNER["mldsa"],
                require_post_quantum=guess,
            )


def test_a_pin_is_an_ed25519_key_with_an_mldsa_key_beside_it() -> None:
    pin = {"ed25519": SIGNER["ed25519"], "mldsa": SIGNER["mldsa"]}
    assert record_proofs.pin_keys(pin) == (SIGNER["ed25519"], SIGNER["mldsa"])
    assert record_proofs.pin_keys(SIGNER["ed25519"]) == (SIGNER["ed25519"], None)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "AA"}
    assert record_proofs.pin_keys(jwk) == (jwk, None)
    with pytest.raises(ValueError, match="unknown key 'ML-DSA'"):
        record_proofs.pin_keys(dict(pin, **{"ML-DSA": "u"}))
    with pytest.raises(ValueError, match="mldsa"):
        record_proofs.pin_keys(dict(pin, mldsa=SIGNER["ed25519"]))


# --- what the log says ---------------------------------------------------------

ONE = (
    "Vouch Protocol: only the Ed25519 signature of a record from {did} was checked. "
    "Give the ML-DSA key of that DID to check both signatures."
)
TWO = (
    "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given "
    "for that DID, so the record is refused. Give its ML-DSA key to check both signatures."
)


@pytest.fixture()
def said(caplog, monkeypatch):
    monkeypatch.setattr(record_proofs, "_noted", OrderedDict())
    caplog.set_level(logging.DEBUG)
    return lambda: [m for m in caplog.messages if m.startswith("Vouch Protocol: ")]


def test_one_signature_checked_is_said_once_for_each_signer(said) -> None:
    signer, other = _signers()[0], _signers()[0]
    key = signer.get_public_key_multikey()
    record = at.signed_export(at.AuditTrail(), signer)
    for _ in range(3):
        assert at.verify_export(record, key)[0]
    line = ONE.format(did=signer.get_did())
    assert said() == [line]
    assert other.get_did() == signer.get_did()  # one name, said once
    assert at.verify_export(record, key, require_post_quantum=False)[0]
    assert at.verify_export(
        at.signed_export(at.AuditTrail(), signer, post_quantum=True),
        key,
        mldsa_public_key=signer.public_key_mldsa_multikey(),
    )[0]
    assert said() == [line]


def test_an_explicit_false_logs_nothing(said) -> None:
    signer, _ = _signers()
    key = signer.get_public_key_multikey()
    for post_quantum in (False, True):
        record = at.signed_export(at.AuditTrail(), signer, post_quantum=post_quantum)
        assert at.verify_export(record, key, require_post_quantum=False)[0]
    assert said() == []


def test_two_signatures_with_no_ml_dsa_key_is_said_for_each_refusal(said) -> None:
    signer, _ = _signers()
    record = at.signed_export(at.AuditTrail(), signer, post_quantum=True)
    for _ in range(2):
        assert not at.verify_export(record, signer.get_public_key_multikey())[0]
    assert said() == [TWO.format(did=signer.get_did())] * 2


def test_a_record_that_fails_says_nothing_of_one_good_signature(said) -> None:
    signer, _ = _signers()
    record = at.signed_export(at.AuditTrail(), signer)
    assert not at.verify_export(dict(record, id="other"), signer.get_public_key_multikey())[0]
    assert said() == []
