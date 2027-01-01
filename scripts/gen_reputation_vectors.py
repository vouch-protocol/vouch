#!/usr/bin/env python3
"""Write test-vectors/reputation/vector.json from the Python reference.

Every case is one request of the core's ``reputation.*`` rules and the members
its answer must hold. The scores, documents, roots and decisions come from the
Python reference. Where the core leaves out a receipt the reference's
``aggregate_receipts`` still counts (one the agent wrote about itself, one
dated in the future), the expected score is the reference's score of the
receipts that are left, and the script checks that the two really differ.

    python scripts/gen_reputation_vectors.py
"""

import asyncio
import base64
import copy
import json
import uuid
from datetime import datetime, timedelta, timezone
from functools import partial
from itertools import count
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer
from vouch.crypto import data_integrity, multikey
from vouch.profiles.reputation import engine as engine_module
from vouch.profiles.reputation.aggregate import aggregate_receipts
from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution
from vouch.profiles.reputation.ledger import (
    LedgerError,
    ReputationLedger,
    build_reputation_credential,
    receipt_digest,
)
from vouch.profiles.reputation.policy import (
    ReputationPolicy,
    evaluate_reputation,
    policy_for_stakes,
    reputation_pointer,
)
from vouch.profiles.reputation.portability import (
    build_reputation_proof,
    verify_reputation_proof,
)
from vouch.profiles.reputation.receipts import (
    build_penalty_receipt,
    build_state_receipt,
    _claim_digest,
)

OUT = Path(__file__).resolve().parent.parent / "test-vectors" / "reputation" / "vector.json"
AT = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Party:
    def __init__(self, byte, did=None):
        seed = bytes([byte]) * 32
        public = (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        self.key = multikey.encode_ed25519_public(public)
        self.did = did or f"did:key:{self.key}"
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(public), "d": b64url(seed)}
        self.signer = Signer(private_key=json.dumps(jwk), did=self.did)


AGENT = Party(1)
BANK = Party(2, "did:web:bank.example")
SHOP = Party(3)
AUTHORITY = Party(4, "did:web:authority.example")
OPERATOR = Party(5, "did:web:ledger.example")
STRANGER = Party(6)
KEYS = {p.did: p.key for p in (AGENT, BANK, SHOP, AUTHORITY, OPERATOR, STRANGER)}

CASES = []


def text(document):
    return json.dumps(document)


#: The records here carry the Ed25519 proof alone, so each check says so.
#: test-vectors/record-proofs has the same records with both proofs.
CHECKS = ("score", "admit", "verify", "evaluate")


def case(name, request, expect, **extra):
    if request["fn"].partition(".")[2] in CHECKS:
        request = {**request, "requirePostQuantum": False}
    CASES.append({"name": name, "request": request, "expect": expect, **extra})


def state(party, days_ago=1, result="success", agent=AGENT.did, **kw):
    n = next(SERIAL)
    return build_state_receipt(
        party.signer,
        agent=agent,
        interaction_id=f"i-{n}",
        action="pay",
        result=result,
        valid_from=AT - timedelta(days=days_ago),
        post_quantum=False,
        **kw,
    )


def penalty(party, days_ago=1, severity=1.0, **kw):
    return build_penalty_receipt(
        party.signer,
        agent=AGENT.did,
        interaction_id=f"p-{next(SERIAL)}",
        kind="policy-violation",
        severity=severity,
        valid_from=AT - timedelta(days=days_ago),
        post_quantum=False,
        **kw,
    )


def resigned(document, party):
    document = {k: v for k, v in document.items() if k != "proof"}
    document["proof"] = data_integrity.build_proof(
        document, party.signer._raw_priv, party.signer.verification_method_id()
    )
    return document


def expected_score(receipts, **kw):
    """The reference's score and evidence root of receipts that all count."""
    ledger = ReputationLedger(resolver=lambda issuer: KEYS.get(issuer), require_post_quantum=False)
    for receipt in receipts:
        ledger.append(receipt)
    score = ledger.score(AGENT.did, at=AT, **kw)
    assert score.to_dict() == aggregate_receipts(receipts, agent=AGENT.did, at=AT, **kw).to_dict()
    return {
        "score": score.to_dict(),
        "receiptCount": ledger.count(AGENT.did),
        "evidenceRoot": ledger.root(AGENT.did),
    }


def score_request(receipts, **more):
    return {
        "fn": "reputation.score",
        "agent": AGENT.did,
        "receipts": [r if isinstance(r, str) else text(r) for r in receipts],
        "publicKeys": KEYS,
        "at": iso(AT),
        **more,
    }


def score_case(name, given, counted, left_out, options=None, **more):
    expect = expected_score(counted, **(options or {}))
    expect["leftOut"] = [{"index": i, "reason": r} for i, r in left_out]
    case(name, score_request(given, **more), expect)


def receipts_cases():
    good = [
        state(BANK, 1, sla_met=True),
        state(SHOP, 40, result="failure", sla_met=False),
        state(BANK, 200),
        penalty(AUTHORITY, 10, 0.5),
    ]
    score_case("four good receipts", good, good, [])
    score_case("no receipts", [], [], [])
    score_case(
        "other settings",
        good,
        good,
        [],
        options={
            "half_life_days": 30.0,
            "baseline": 40.0,
            "span": 30.0,
            "type_weights": {"StateReceipt": 2.0},
            "issuer_weight": {BANK.did: 0.25},
        },
        halfLifeDays=30,
        baseline=40,
        span=30,
        typeWeights={"StateReceipt": 2.0},
        issuerWeights={BANK.did: 0.25},
    )

    forged = copy.deepcopy(good[1])
    forged["credentialSubject"]["result"] = "success"
    score_case(
        "attack: a forged receipt is left out and the rest are scored",
        [good[0], forged, good[2]],
        [good[0], good[2]],
        [(1, "reputation_proof_invalid")],
    )
    wrong = resigned(state(BANK, 2), STRANGER)
    score_case(
        "attack: signed with another key",
        [good[0], wrong],
        [good[0]],
        [(1, "reputation_proof_invalid")],
    )
    nameless = state(Party(9, "did:web:unknown.example"), 2)
    score_case(
        "attack: an issuer with no key",
        [good[0], nameless],
        [good[0]],
        [(1, "reputation_key_missing")],
    )
    score_case(
        "attack: one unreadable text among good ones",
        [good[0], "{not json", good[2]],
        [good[0], good[2]],
        [(1, "reputation_record_malformed")],
    )
    bad_rating = state(BANK, 3)
    bad_rating["type"] = ["VerifiableCredential", "ReviewCredential"]
    bad_rating["credentialSubject"] = {"id": AGENT.did, "ratings": {"reliability": "lots"}}
    score_case(
        "attack: one bad receipt among good ones",
        [good[0], resigned(bad_rating, BANK), good[2]],
        [good[0], good[2]],
        [(1, "reputation_rating_not_a_number")],
    )

    own = state(AGENT, 1)
    assert aggregate_receipts([good[1], own], agent=AGENT.did, at=AT).count > 2
    score_case(
        "attack: a receipt the agent wrote about itself",
        [good[1], own],
        [good[1]],
        [(1, "reputation_receipt_self_issued")],
    )
    alias = Party(1, "did:web:alias.example")
    KEYS[alias.did] = alias.key
    score_case(
        "attack: the agent's own key under another name",
        [good[1], state(alias, 1)],
        [good[1]],
        [(1, "reputation_receipt_self_issued")],
    )

    again = copy.deepcopy(good[0])
    again["proof"].pop("@context", None)
    score_case(
        "attack: a replayed receipt counts once",
        [good[0], good[1], good[0], again],
        [good[0], good[1]],
        [(2, "reputation_receipt_already_counted"), (3, "reputation_receipt_already_counted")],
    )
    same_id = copy.deepcopy(good[1])
    same_id["id"] = good[0]["id"]
    same_id = resigned(same_id, SHOP)
    second_id = resigned({**copy.deepcopy(good[0]), "validFrom": iso(AT)}, BANK)
    score_case(
        "attack: the same id twice from one issuer, and once from another",
        [good[0], second_id, same_id],
        [good[0], same_id],
        [(1, "reputation_receipt_already_counted")],
    )

    future = state(BANK, -30)
    later = expected_score([good[1]])["score"]
    assert aggregate_receipts([good[1], future], agent=AGENT.did, at=AT).to_dict() != later
    expect = expected_score([good[1], future])
    expect["score"] = later
    expect["leftOut"] = []
    case(
        "attack: a receipt dated in the future adds nothing",
        score_request([good[1], future]),
        expect,
    )

    other = state(BANK, 1, agent=STRANGER.did)
    score_case(
        "a receipt about another agent",
        [good[0], other],
        [good[0]],
        [(1, "reputation_receipt_about_another_agent")],
    )

    ledger = ReputationLedger(resolver=KEYS.get, require_post_quantum=False)
    for receipt in good:
        ledger.append(receipt)
    dispute = build_dispute(
        SHOP.signer, receipt=good[1], reason="not mine", valid_from=AT, post_quantum=False
    )
    ruling = build_dispute_resolution(
        OPERATOR.signer,
        dispute=dispute,
        upheld=True,
        rationale="agreed",
        valid_from=AT,
        post_quantum=False,
    )
    assert ledger.apply_resolution(ruling, OPERATOR.key)
    kept = [good[0], good[2], good[3]]
    assert ledger.root(AGENT.did) == expected_score(kept)["evidenceRoot"]
    score_case(
        "an upheld dispute takes the receipt out",
        good,
        kept,
        [(1, "reputation_receipt_excluded")],
        excludedDigests=[ruling["credentialSubject"]["receipt"]["digest"]],
    )
    score_case(
        "a receipt excluded by id",
        good,
        kept,
        [(1, "reputation_receipt_excluded")],
        excludedIds=[good[1]["id"]],
    )
    # The excluded claim again, signed anew under another id and date.
    again = copy.deepcopy(good[1])
    again["id"] = "urn:uuid:00000000-0000-0000-0000-00000000aaaa"
    again["validFrom"] = iso(AT - timedelta(days=1))
    again = resigned(again, SHOP)
    for name, how in (
        ("by id", {"excludedIds": [good[1]["id"]]}),
        ("by digest", {"excludedDigests": [ruling["credentialSubject"]["receipt"]["digest"]]}),
    ):
        ledger = ReputationLedger(resolver=KEYS.get, require_post_quantum=False)
        for receipt in [*good, again]:
            assert ledger.append(receipt)
        if "excludedIds" in how:
            ledger.exclude(how["excludedIds"][0])
        else:
            ledger.exclude_digest(how["excludedDigests"][0])
        assert ledger.root(AGENT.did) == expected_score(kept)["evidenceRoot"]
        score_case(
            f"attack: an excluded receipt signed again, excluded {name}",
            [again, *good],
            kept,
            [(0, "reputation_receipt_excluded"), (2, "reputation_receipt_excluded")],
            **how,
        )
    # The ledger never held the disputed receipt: the dispute names its claim.
    claim = ruling["credentialSubject"]["receipt"]["claim"]
    assert claim == _claim_digest(good[1]) == _claim_digest(again)
    rest = [good[0], good[2], good[3]]
    ledger = ReputationLedger(resolver=KEYS.get, require_post_quantum=False)
    for receipt in [again, *rest]:
        assert ledger.append(receipt)
    assert not ledger.apply_resolution(ruling, OPERATOR.key)
    assert ledger.root(AGENT.did) == expected_score(rest)["evidenceRoot"]
    score_case(
        "attack: a disputed receipt signed again, where the disputed one was never given",
        [again, *rest],
        rest,
        [(0, "reputation_receipt_excluded")],
        excludedClaims=[claim],
    )
    # Another issuer's receipt about the same interaction says something else.
    elsewhere = copy.deepcopy(good[1])
    elsewhere["id"] = "urn:uuid:00000000-0000-0000-0000-00000000bbbb"
    elsewhere["issuer"] = BANK.did
    elsewhere = resigned(elsewhere, BANK)
    assert _claim_digest(elsewhere) != claim
    score_case(
        "another issuer's receipt about the disputed interaction still counts",
        [again, elsewhere, *rest],
        [elsewhere, *rest],
        [(0, "reputation_receipt_excluded")],
        excludedClaims=[claim],
    )
    for bad in (True, False, None, [4], " 4 "):
        rated = resigned(review(BANK, {"reliability": bad}), BANK)
        try:
            ReputationLedger(resolver=KEYS.get, require_post_quantum=False).append(rated)
        except LedgerError:
            pass
        else:
            raise AssertionError(f"Python admits the rating {bad!r}")
        score_case(
            f"attack: a review rating of {json.dumps(bad)}",
            [good[0], rated],
            [good[0]],
            [(1, "reputation_rating_not_a_number")],
        )
        case(
            f"attack: admit refuses a review rating of {json.dumps(bad)}",
            {"fn": "reputation.admit", "receipt": text(rated), "publicKey": BANK.key},
            {"allowed": False, "reasons": ["reputation_rating_not_a_number"]},
        )
    return good, dispute, ruling


def review(party, ratings):
    document = state(party, 3)
    document["type"] = ["VerifiableCredential", "ReviewCredential"]
    document["credentialSubject"] = {"id": AGENT.did, "ratings": ratings}
    return document


def admit_cases(good):
    receipt = good[0]
    case(
        "admit a good receipt",
        {"fn": "reputation.admit", "receipt": text(receipt), "publicKey": BANK.key},
        {
            "allowed": True,
            "reasons": [],
            "agent": AGENT.did,
            "issuer": BANK.did,
            "id": receipt["id"],
            "digest": receipt_digest(receipt),
        },
    )
    for name, document, key, reason in [
        ("wrong key", receipt, SHOP.key, "reputation_proof_invalid"),
        ("no key", receipt, None, "reputation_key_missing"),
        ("a key that is none", receipt, "z6Mknot", "reputation_key_unusable"),
        ("self receipt", state(AGENT), AGENT.key, "reputation_receipt_self_issued"),
        (
            "a proof that names another DID",
            resigned(receipt, Party(2, "did:web:other.example")),
            BANK.key,
            "reputation_issuer_mismatch",
        ),
    ]:
        case(
            f"attack: admit refuses {name}",
            {"fn": "reputation.admit", "receipt": text(document), "publicKey": key},
            {"allowed": False, "reasons": [reason]},
        )


def build_cases(good, dispute, ruling):
    def unsigned(document):
        return {k: v for k, v in document.items() if k != "proof"}

    def build(name, document, request):
        request = {**request, "credentialId": document["id"], "now": document["validFrom"]}
        case(name, request, {"credential": unsigned(document)})

    receipt = good[0]
    subject = receipt["credentialSubject"]
    build(
        "build a state receipt",
        receipt,
        {
            "fn": "reputation.receipt",
            "kind": "state",
            "issuer": BANK.did,
            "agent": AGENT.did,
            "interactionId": subject["interactionId"],
            "action": "pay",
            "result": "success",
            "slaMet": True,
        },
    )
    fine = good[3]
    build(
        "build a penalty receipt",
        fine,
        {
            "fn": "reputation.receipt",
            "kind": "penalty",
            "issuer": AUTHORITY.did,
            "agent": AGENT.did,
            "interactionId": fine["credentialSubject"]["interactionId"],
            "penaltyKind": "policy-violation",
            "severity": 0.5,
        },
    )
    build(
        "build a dispute",
        dispute,
        {
            "fn": "reputation.dispute",
            "issuer": SHOP.did,
            "receipt": text(good[1]),
            "reason": "not mine",
        },
    )
    build(
        "build a resolution",
        ruling,
        {
            "fn": "reputation.resolution",
            "issuer": OPERATOR.did,
            "dispute": text(dispute),
            "upheld": True,
            "rationale": "agreed",
        },
    )

    ledger = ReputationLedger(resolver=KEYS.get, require_post_quantum=False)
    for r in good:
        ledger.append(r)
    score = ledger.score(AGENT.did, at=AT)
    snapshot = ledger.snapshot(
        OPERATOR.signer, AGENT.did, at=AT, valid_seconds=3600, post_quantum=False
    )
    build(
        "build a snapshot",
        snapshot,
        {
            "fn": "reputation.snapshot",
            "issuer": OPERATOR.did,
            "agent": AGENT.did,
            "score": score.to_dict(),
            "evidenceRoot": ledger.root(AGENT.did),
            "receiptCount": ledger.count(AGENT.did),
            "validSeconds": 3600,
        },
    )
    predicates = [
        {"path": "composite", "op": ">=", "value": 50},
        {"path": "dimensions.compliance", "op": ">", "value": 60},
        {"path": "dimensions.nothing", "op": "<", "value": 1},
    ]
    proof = build_reputation_proof(
        OPERATOR.signer,
        AGENT.did,
        score,
        predicates=predicates,
        audience="did:web:verifier.example",
        valid_from=AT,
        valid_seconds=3600,
        post_quantum=False,
    )
    build(
        "build a threshold proof",
        proof,
        {
            "fn": "reputation.proof",
            "issuer": OPERATOR.did,
            "agent": AGENT.did,
            "score": score.to_dict(),
            "predicates": predicates,
            "audience": "did:web:verifier.example",
            "validSeconds": 3600,
        },
    )
    pointer = reputation_pointer(registry="https://r.example", subject=AGENT.did, record="r1")
    case(
        "a pointer",
        {
            "fn": "reputation.pointer",
            "registry": "https://r.example",
            "subject": AGENT.did,
            "record": "r1",
        },
        {"pointer": pointer},
    )
    return score, snapshot, proof, predicates


def verify_cases(good, dispute, ruling, snapshot, proof, predicates):
    for kind, document, party in [
        ("state", good[0], BANK),
        ("penalty", good[3], AUTHORITY),
        ("dispute", dispute, SHOP),
        ("resolution", ruling, OPERATOR),
    ]:
        base = {"fn": "reputation.verify", "type": kind, "publicKey": party.key}
        case(
            f"verify a {kind}",
            {**base, "record": text(document)},
            {"allowed": True, "subject": document["credentialSubject"]},
        )
        case(
            f"attack: {kind} under the wrong key",
            {**base, "record": text(document), "publicKey": STRANGER.key},
            {"allowed": False, "reasons": ["reputation_proof_invalid"], "subject": None},
        )
    case(
        "attack: a receipt shown as a snapshot",
        {
            "fn": "reputation.verify",
            "type": "snapshot",
            "record": text(good[0]),
            "publicKey": BANK.key,
            "at": iso(AT),
        },
        {"allowed": False, "reasons": ["reputation_record_malformed"]},
    )

    audience = "did:web:verifier.example"
    base = {"fn": "reputation.verify", "type": "proof", "publicKey": OPERATOR.key}
    for name, when, require, reason in [
        ("a proof in date", AT, predicates[:1], None),
        ("within the clock skew", AT + timedelta(seconds=3630), None, None),
        ("attack: an expired proof", AT + timedelta(seconds=3631), None, "reputation_expired"),
        (
            "attack: a proof from the future",
            AT - timedelta(days=1),
            None,
            "reputation_not_yet_valid",
        ),
        ("a predicate it does not hold", AT, [predicates[2]], "reputation_predicate_unmet"),
        (
            "a predicate it does not state",
            AT,
            [{"path": "composite", "op": ">=", "value": 99}],
            "reputation_predicate_unmet",
        ),
    ]:
        ok, assertions = verify_reputation_proof(
            proof,
            OPERATOR.key,
            require=require,
            audience=audience,
            at=when,
            require_post_quantum=False,
        )
        assert ok == (reason is None), name
        request = {**base, "record": text(proof), "at": iso(when), "audience": audience}
        if require is not None:
            request["require"] = require
        expect = {"allowed": ok, "reasons": [reason] if reason else []}
        if ok:
            expect["assertions"] = assertions
        case(name, request, expect)
    case(
        "attack: a proof for another audience",
        {**base, "record": text(proof), "at": iso(AT), "audience": "did:web:else.example"},
        {"allowed": False, "reasons": ["reputation_audience_mismatch"]},
    )
    case(
        "a snapshot about someone else",
        {
            "fn": "reputation.verify",
            "type": "snapshot",
            "record": text(snapshot),
            "publicKey": OPERATOR.key,
            "at": iso(AT),
            "subject": STRANGER.did,
        },
        {"allowed": False, "reasons": ["reputation_subject_mismatch"]},
    )


def evaluate_cases(score, snapshot):
    def evaluate(
        name,
        reasons,
        *,
        policy=None,
        stakes=None,
        at=AT,
        value=None,
        key=OPERATOR.key,
        subject=AGENT.did,
        strict=False,
    ):
        value = snapshot if value is None else value
        chosen = (
            policy_for_stakes(stakes)
            if stakes
            else ReputationPolicy(
                min_composite=policy.get("minComposite", 0.0),
                min_dimensions=policy.get("minDimensions", {}),
                max_age_seconds=policy.get("maxAgeSeconds"),
            )
        )
        unsigned = "type" not in value
        decision = evaluate_reputation(
            value,
            chosen,
            subject=subject,
            public_key=key,
            at=at,
            allow_unsigned=unsigned,
            require_post_quantum=False,
        )
        assert decision.allowed == (not reasons) or strict, (name, decision)
        request = {"fn": "reputation.evaluate", "subject": subject, "at": iso(at)}
        request.update({"stakes": stakes} if stakes else {"policy": policy})
        if unsigned:
            request["computedScore"] = value
        else:
            request["snapshot"] = text(value)
            request["publicKey"] = key
        expect = {"allowed": not reasons, "reasons": reasons}
        if not strict:
            expect["numbers"] = {"composite": decision.composite}
        case(name, request, expect)

    for level in ("low", "medium", "high"):
        chosen = policy_for_stakes(level)
        ok = evaluate_reputation(
            snapshot,
            chosen,
            subject=AGENT.did,
            public_key=OPERATOR.key,
            at=AT,
            require_post_quantum=False,
        ).allowed
        reasons = []
        if not ok:
            if score.composite < chosen.min_composite:
                reasons.append("reputation_below_composite")
            if any(score.dimensions.get(d, 0) < m for d, m in chosen.min_dimensions.items()):
                reasons.append("reputation_below_dimension")
        evaluate(f"{level} stakes", reasons, stakes=level)
    evaluate("a low bar", [], policy={"minComposite": 1})
    evaluate(
        "a high bar",
        ["reputation_below_composite", "reputation_below_dimension"],
        policy={"minComposite": 99, "minDimensions": {"nothing": 1}},
    )
    evaluate(
        "attack: an expired snapshot",
        ["reputation_expired"],
        policy={},
        at=AT + timedelta(hours=2),
    )
    evaluate(
        "a stale snapshot",
        ["reputation_snapshot_stale"],
        policy={"maxAgeSeconds": 60},
        at=AT + timedelta(seconds=61),
    )
    evaluate(
        "attack: a snapshot under the wrong key",
        ["reputation_proof_invalid", "reputation_no_composite"],
        policy={},
        key=STRANGER.key,
    )
    evaluate(
        "attack: another agent's snapshot",
        ["reputation_subject_mismatch", "reputation_no_composite"],
        policy={},
        subject=STRANGER.did,
    )
    evaluate(
        "a score the caller computed",
        [],
        policy={"minComposite": 50},
        value={"composite": 80.0, "dimensions": {}},
    )
    case(
        "attack: a threshold that is not a number",
        {
            "fn": "reputation.evaluate",
            "subject": AGENT.did,
            "at": iso(AT),
            "policy": {"minComposite": None},
            "computedScore": {"composite": 80, "dimensions": {}},
        },
        {"allowed": False, "reasons": ["reputation_policy_invalid"]},
    )


def standing_cases():
    """The kept score, one step after another on one store for each group."""
    clock = [0.0]

    async def run(group, config, steps):
        engine = engine_module.ReputationEngine(config=config[1])
        for op, days, amount in steps:
            moment = AT + timedelta(days=days)
            clock[0] = moment.timestamp()
            if op in ("success", "failure"):
                await getattr(engine, f"record_{op}")(AGENT.did)
            elif op in ("slash", "boost"):
                await getattr(engine, op)(AGENT.did, amount, "why")
            elif op == "reset":
                await engine.reset(AGENT.did)
            now = await engine.get_score(AGENT.did)
            request = {
                "fn": "reputation.standing",
                "op": op,
                "did": AGENT.did,
                "now": iso(moment),
            }
            if config[0]:
                request["config"] = config[0]
            if amount is not None:
                request["amount"] = amount
            numbers = {
                "score": now.score,
                "totalActions": now.total_actions,
                "successRate": now.success_rate,
                "lastActionAt": now.last_action_at,
            }
            expect = {"allowed": True, "reasons": [], "numbers": numbers, "tier": now.tier}
            case(f"{group} {len(CASES)}: {op} on day {days}", request, expect, store=group)

    with mock.patch.object(engine_module.time, "time", lambda: clock[0]):
        asyncio.run(
            run(
                "defaults",
                ({}, None),
                [
                    ("read", 0, None),
                    ("success", 0, None),
                    ("success", 0, None),
                    ("failure", 1, None),
                    ("boost", 1, 40),
                    ("read", 7, None),
                    ("read", 12, None),
                    ("read", 40, None),
                    ("slash", 40, 30),
                    ("slash", 41, -500),
                    ("success", 100, None),
                    ("reset", 101, None),
                    ("boost", 101, 2.5),
                ],
            )
        )
        asyncio.run(
            run(
                "settings",
                (
                    {"successReward": 7, "decayRate": 0.5, "decayThresholdDays": 1},
                    {"success_reward": 7, "decay_rate": 0.5, "decay_threshold_days": 1},
                ),
                [("success", 0, None), ("boost", 0, 30), ("read", 2, None), ("read", 4, None)],
            )
        )
        # The system's power is a digit off for these, which moves the score
        # to the next whole number.
        for seconds, rate in ((2640, 0.9543399401976542), (14100, 0.7641186168113132)):
            asyncio.run(
                run(
                    f"exact power after {seconds} seconds",
                    (
                        {"decayRate": rate, "decayThresholdDays": 0},
                        {"decay_rate": rate, "decay_threshold_days": 0},
                    ),
                    [("boost", 0, 50), ("read", seconds / 86400, None)],
                )
            )


def exact_weight_cases():
    # The system's power is a digit off for these, which moves the sixth
    # decimal of the weight.
    for days, half_life in ((207, 839.3054116569132), (386, 1682.0666736918806)):
        old = [state(BANK, days)]
        score_case(
            f"a fading weight that must be exact, {days} days old",
            old,
            old,
            [],
            options={"half_life_days": half_life},
            halfLifeDays=half_life,
        )


def main():
    global SERIAL
    SERIAL = count(1)
    ids = count(1)
    build = partial(data_integrity.build_proof, created=AT)
    with mock.patch.object(uuid, "uuid4", lambda: uuid.UUID(int=next(ids))):
        with mock.patch.object(data_integrity, "build_proof", build):
            good, dispute, ruling = receipts_cases()
            admit_cases(good)
            score, snapshot, proof, predicates = build_cases(good, dispute, ruling)
            verify_cases(good, dispute, ruling, snapshot, proof, predicates)
            evaluate_cases(score, snapshot)
            standing_cases()
            exact_weight_cases()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    note = "Made by scripts/gen_reputation_vectors.py from the Python reference."
    OUT.write_text(json.dumps({"note": note, "cases": CASES}, indent=1) + "\n")
    print(f"{len(CASES)} cases")


if __name__ == "__main__":
    main()
