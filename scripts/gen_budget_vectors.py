#!/usr/bin/env python3
"""Write test-vectors/limits/budget.json from the Python reference.

Every language plays the same scenarios: a signed budget credential, the
issuer's key, the agent that pays, and a list of steps against one store.
A step's verdict is what ``BudgetVerifier`` answers; reasons are compared by
their code (the part before the first ":").

    python scripts/gen_budget_vectors.py
"""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import limit_store
from vouch.crypto import data_integrity, multikey
from vouch.profiles.budgets import BudgetVerifier

OUT = Path(__file__).resolve().parent.parent / "test-vectors" / "limits" / "budget.json"
AGENT = "did:example:agent"
NOW = datetime(2030, 3, 10, 12, 0, 0, tzinfo=timezone.utc)


def _key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, multikey.encode_ed25519_public(public)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


PRIVATE, PUBLIC = _key(7)
_, WRONG = _key(9)
ISSUER = "did:key:" + PUBLIC


def credential(budget, *, subject=AGENT, seconds=86400, start=NOW - timedelta(hours=1)):
    document = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/budget/v1",
        ],
        "type": ["VerifiableCredential", "VouchBudgetCredential"],
        "issuer": ISSUER,
        "validFrom": _iso(start),
        "validUntil": _iso(start + timedelta(seconds=seconds)),
        "credentialSubject": {"id": subject, "budget": budget, "scope": ["payments"]},
    }
    document["proof"] = data_integrity.build_proof(
        document, PRIVATE, f"{ISSUER}#{PUBLIC}", created=start
    )
    return document


def pay(amount, at=NOW, op="spend", verifier=0, **more):
    step = {"op": op, "amount": amount, "currency": "USD", "now": _iso(at), "verifier": verifier}
    step.update(more)
    return step


def scenarios():
    day = credential({"currency": "USD", "daily": "100", "monthly": "150"})
    tampered = copy.deepcopy(day)
    tampered["credentialSubject"]["budget"]["daily"] = "1000000"
    capped = credential(
        {
            "currency": "USD",
            "perTransaction": "50",
            "daily": "500",
            "perCounterparty": {"acme.com": "60"},
        }
    )
    month = credential({"currency": "USD", "monthly": "100"}, seconds=40 * 86400)
    renewed = credential(
        {"currency": "USD", "monthly": "100"}, seconds=41 * 86400, start=NOW - timedelta(hours=2)
    )
    return [
        {
            "name": "overspend and a replayed spend",
            "credentials": [day],
            "steps": [pay("40"), pay("40"), pay("40"), pay("20"), pay("0.0000001")],
        },
        {
            "name": "a new verifier keeps the total",
            "credentials": [day],
            "steps": [pay("70"), pay("40", verifier=1), pay("30", verifier=1), pay("1")],
        },
        {
            "name": "the clock set back opens nothing",
            "credentials": [month],
            "steps": [
                pay("90", NOW + timedelta(days=2)),
                pay("20", NOW),
                pay("10", NOW),
            ],
        },
        {
            "name": "a renewed budget carries the month on",
            "credentials": [month, renewed],
            "steps": [pay("80"), pay("30", credential=1), pay("20", credential=1)],
        },
        {
            "name": "per transaction and per counterparty",
            "credentials": [capped],
            "steps": [
                pay("51", counterparty="acme.com"),
                pay("40", counterparty="acme.com"),
                pay("40", counterparty="ACME.com"),
                pay("20", counterparty="https://acme.com:443"),
                pay("1"),
                pay("1", counterparty="ac\u200bme.com"),
            ],
        },
        {
            "name": "check counts nothing and record counts past the limit",
            "credentials": [day],
            "steps": [
                pay("90", op="check"),
                pay("90", op="check"),
                pay("90", op="record"),
                pay("20"),
                pay("10"),
            ],
        },
        {
            "name": "a reset starts again",
            "credentials": [day],
            "steps": [
                pay("100"),
                pay("1"),
                {"op": "reset", "now": _iso(NOW), "verifier": 0},
                pay("100"),
            ],
        },
        {
            "name": "wrong currency, scope and amounts",
            "credentials": [day],
            "steps": [
                pay("1", currency="EUR"),
                pay("1", scope="travel"),
                pay("-1"),
                pay("0"),
                pay("1_0"),
                pay("abc"),
                pay("100"),
            ],
        },
        {
            "name": "outside the dates",
            "credentials": [day],
            "steps": [pay("1", NOW - timedelta(days=2)), pay("1", NOW + timedelta(days=3))],
        },
        {
            "name": "a changed limit does not verify",
            "credentials": [tampered],
            "steps": [pay("1")],
        },
        {
            "name": "another issuer key",
            "credentials": [day],
            "publicKey": WRONG,
            "steps": [pay("1")],
        },
        {
            "name": "another agent's budget",
            "credentials": [
                credential({"currency": "USD", "daily": "100"}, subject="did:example:other")
            ],
            "steps": [pay("1")],
        },
    ]


def run(scenario):
    store = limit_store.MemoryLimitStore()
    verifiers = {}
    public = scenario.get("publicKey", PUBLIC)
    for step in scenario["steps"]:
        which = step.get("credential", 0)
        key = (which, step.get("verifier", 0))
        if key not in verifiers:
            verifiers[key] = BudgetVerifier(
                scenario["credentials"][which],
                public_key=public,
                agent_did=AGENT,
                store=store,
                require_post_quantum=False,
            )
        verifier = verifiers[key]
        now = datetime.strptime(step["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        op = step["op"]
        if op == "reset":
            verifier.reset_totals(now=now)
            step["allowed"], step["reasons"] = True, []
            continue
        if op == "record":
            verifier.record_payment(step["amount"], counterparty=step.get("counterparty"), now=now)
            step["allowed"], step["reasons"] = True, []
            continue
        check = verifier.check_and_record if op == "spend" else verifier.check_payment
        verdict = check(
            step["amount"],
            counterparty=step.get("counterparty"),
            currency=step["currency"],
            now=now,
            scope=step.get("scope", "payments"),
        )
        step["allowed"] = verdict.allowed
        step["reasons"] = [reason.split(":", 1)[0] for reason in verdict.reasons]


def main():
    cases = scenarios()
    for case in cases:
        case.setdefault("publicKey", PUBLIC)
        run(case)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"agentDid": AGENT, "scenarios": cases}, indent=1) + "\n")
    for case in cases:
        print(case["name"], [(s["allowed"], s["reasons"]) for s in case["steps"]])


if __name__ == "__main__":
    main()
