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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer, _core, generate_identity
from vouch.accountability import audit_trail as at
from vouch.accountability import outcomes as oc
from vouch.accountability import transparency as tl
from vouch.crypto import record_proofs
from vouch.did.web import DIDDocument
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
Check = Callable[[Dict[str, Any], Optional[str], bool], Answer]


def _pair(function: Callable[..., Any], **more: Any) -> Check:
    """A check that answers (ok, ...) and takes the three key options."""

    def check(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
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

    def check(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
        out = function(
            document,
            SIGNER["ed25519"],
            mldsa_public_key=mldsa,
            require_post_quantum=both,
            **more,
        )
        return (out, "") if isinstance(out, bool) else (out[0], str(out[1:]))

    return check


def _audit_head(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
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


def _tree_head(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
    out = tl.verify_tree_head(
        document, SIGNER["ed25519"], log_mldsa_public_key=mldsa, require_post_quantum=both
    )
    return out[0], str(out[1:])


def _budget(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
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


def _capability(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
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


def _manifest(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
    out = attribution.verify_manifest(
        document,
        attribution.public_jwk_from("did:key:" + SIGNER["ed25519"]),
        human_mldsa_public_key=mldsa,
        require_post_quantum=both,
    )
    return out.ok, str(out.reasons)


def _tool(document: Dict[str, Any], mldsa: Optional[str], both: bool) -> Answer:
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


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
@pytest.mark.parametrize("kind", sorted(CHECKS))
def test_the_check_of_each_record(kind: str, case: Dict[str, Any]) -> None:
    document = document_of(VECTOR["records"][kind], case)
    # Null is a request that says nothing: the default.
    both = case["requirePostQuantum"] is not False
    ok, why = CHECKS[kind](document, mldsa_of(case), both)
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
    # A yes on the Ed25519 signature alone says so, and names the signer.
    # A budget's first answer asks for what was spent, and says neither yet.
    alone = yes and case["requirePostQuantum"] is False and "next" not in answer
    signer = "did:web:signer.example.com"
    assert answer.get("oneSignature") == ([signer] if alone else None)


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
def test_a_record_is_signed_with_both_keys(name: str) -> None:
    build = BUILDERS[name]
    signer, alone = _signers()
    for more in ({}, {"post_quantum": True}):
        suites = [proof["cryptosuite"] for proof in build(signer, **more)["proof"]]
        assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
        # A signer with one key never signs with one quietly.
        with pytest.raises(Exception, match="--add-post-quantum-key.*post_quantum=False"):
            build(alone, **more)
    for signs in (signer, alone):
        assert build(signs, post_quantum=False)["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    for guess in ("no", None, 1):
        with pytest.raises(Exception, match="post_quantum is True or False"):
            build(signer, post_quantum=guess)


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_a_key_held_elsewhere_says_how_to_sign(name: str) -> None:
    keys = Ed25519PrivateKey.generate()
    outside = Signer.from_backend(
        "did:web:kms.example.com", keys.public_key().public_bytes_raw(), keys.sign
    )
    with pytest.raises(Exception, match="held elsewhere.*post_quantum=False"):
        BUILDERS[name](outside)
    assert BUILDERS[name](outside, post_quantum=False)["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def test_a_key_that_is_not_an_mldsa_key_is_the_callers_mistake() -> None:
    record = VECTOR["records"]["auditExport"]
    document = document_of(record, VECTOR["cases"][0])
    for bad in ("nonsense", SIGNER["ed25519"], b"short", 5):
        with pytest.raises(ValueError):
            at.verify_export(document, SIGNER["ed25519"], mldsa_public_key=bad)
    for guess in ("false", "whenPresent", 0, None):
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


# --- the signer's own identity or DID document as the key ----------------------


def _document(signer: Signer) -> Dict[str, Any]:
    did = signer.get_did()
    keys = (signer.get_public_key_multikey(), signer.public_key_mldsa_multikey())
    methods = [
        {"id": f"{did}#key-{n}", "type": "Multikey", "controller": did, "publicKeyMultibase": key}
        for n, key in enumerate(keys, 1)
    ]
    return {"id": did, "verificationMethod": methods, "assertionMethod": [m["id"] for m in methods]}


def test_a_signers_identity_or_document_brings_both_keys() -> None:
    signer, alone = _signers()
    stranger = Signer.from_keypair(generate_identity(domain="stranger.example.com"))
    record = at.signed_export(at.AuditTrail(), signer)
    document = _document(signer)
    pin = {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }
    for known in (signer, document, DIDDocument.from_json(document), pin):
        assert at.verify_export(record, known)[0]
    # The key is asked of whoever signed: nobody else's identity checks it.
    for wrong in (stranger, _document(stranger)):
        assert not at.verify_export(record, wrong)[0]
    # An identity with one key, or a document with one, brings one.
    assert "mldsa_key_missing" in str(at.verify_export(record, alone)[1])
    only = dict(document, assertionMethod=document["assertionMethod"][:1])
    assert "mldsa_key_missing" in str(at.verify_export(record, only)[1])
    # A method of another controller is no key of this DID.
    lent = copy.deepcopy(document)
    lent["verificationMethod"][1]["controller"] = stranger.get_did()
    assert not at.verify_export(record, lent)[0]
    # A key given on its own is the one that is used.
    other = stranger.public_key_mldsa_multikey()
    assert not at.verify_export(record, signer, mldsa_public_key=other)[0]


def test_every_check_takes_the_signers_identity() -> None:
    signer, agent = _signers()[0], "did:web:agent.example.com"
    did = signer.get_did()
    trail = at.AuditTrail()
    trail.append("read", actor=agent, resource="r", decision="allow")
    made = {name: build(signer) for name, build in BUILDERS.items()}
    assert at.verify_against_head(trail.entries, at.signed_head(trail, signer), signer)[0]
    assert at.verify_human_oversight_attestation(made["oversight"], signer)
    assert tl.verify_tree_head(made["tree head"], signer)[0]
    paid = budgets.BudgetVerifier(made["budget"], public_key=signer, agent_did=AGENT)
    assert paid.check_payment("1", currency="USD").allowed
    assert receipts.verify_state_receipt(made["state receipt"], signer)[0]
    assert receipts.verify_penalty_receipt(made["penalty receipt"], signer)[0]
    book = ledger.ReputationLedger(resolver={did: signer}.get)
    assert book.append(made["state receipt"])
    assert ledger.verify_reputation_credential(book.snapshot(signer, agent), signer)[0]
    context = {"action": "a"}
    chain = [made["capability"]]
    assert caveats.verify_capability(chain, {did: signer}.get, context, root_issuer=did) is None
    assert authority.verify_authority_state(made["authority state"], signer, issuer_did=did)[0]
    trusted = {did: signer}
    assert authority.verify_authority_state(made["authority state"], trusted_authorities=trusted)[0]
    assert provenance.verify_inference_provenance(made["provenance"], signer)[0]
    assert tool_registry.verify_tool(made["tool"], signer)
    gate = tool_registry.ToolGate({did: signer})
    assert gate.check(made["tool"]).allowed
    commitment, secret = oc.commit_outcome(
        signer,
        claim={"dir": "up"},
        settlement={"method": "market", "resolutionCriteria": "price"},
        private=True,
    )
    assert oc.verify_commitment(commitment, signer)[0]
    settled = oc.attest_outcome(
        signer, commitment=commitment, outcome={"result": "up"}, secret=secret, matches=True
    )
    assert oc.verify_attestation(
        settled, signer, commitment=commitment, committer_public_key=signer
    )[0]


# --- what the log says ---------------------------------------------------------

ONE = (
    "Vouch Protocol: a record from {did} has one signature and needs two, so the record is "
    "refused. Records made with an older version have one. To read them, use: require_post_quantum=False"
)
TWO = (
    "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given "
    "for that DID, so the record is refused. Give its ML-DSA key to check both signatures: the "
    "signer prints it with vouch whoami --mldsa-key"
)


@pytest.fixture()
def said(caplog):
    caplog.set_level(logging.DEBUG)
    return lambda: [m for m in caplog.messages if m.startswith("Vouch Protocol: ")]


def test_a_refusal_for_the_second_signature_says_what_to_do(said) -> None:
    signer, _ = _signers()
    key = signer.get_public_key_multikey()
    older = at.signed_export(at.AuditTrail(), signer, post_quantum=False)
    assert not at.verify_export(older, key)[0]
    assert said() == [ONE.format(did=signer.get_did())]
    assert not at.verify_export(at.signed_export(at.AuditTrail(), signer), key)[0]
    assert said()[1:] == [TWO.format(did=signer.get_did())]


def test_a_record_that_holds_or_is_wrong_says_nothing(said) -> None:
    signer, _ = _signers()
    key = signer.get_public_key_multikey()
    for post_quantum in (False, True):
        record = at.signed_export(at.AuditTrail(), signer, post_quantum=post_quantum)
        assert at.verify_export(record, key, require_post_quantum=False)[0]
        changed = dict(record, id="other")
        assert not at.verify_export(changed, key, require_post_quantum=False)[0]
    assert at.verify_export(record, signer)[0]
    assert said() == []
