"""The shared budget scenarios, played by the Python reference.

Every SDK plays test-vectors/limits/budget.json. This keeps the file true to
Python, so a change in Python shows up here first.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch import limit_store
from vouch.profiles.budgets import BudgetVerifier

VECTOR = json.loads(
    (Path(__file__).resolve().parent.parent / "test-vectors" / "limits" / "budget.json").read_text()
)


@pytest.mark.parametrize("scenario", VECTOR["scenarios"], ids=lambda s: s["name"])
def test_python_answers_as_the_shared_scenarios_say(scenario):
    store = limit_store.MemoryLimitStore()
    verifiers = {}
    for step in scenario["steps"]:
        which = (step.get("credential", 0), step.get("verifier", 0))
        if which not in verifiers:
            verifiers[which] = BudgetVerifier(
                scenario["credentials"][which[0]],
                public_key=scenario["publicKey"],
                agent_did=VECTOR["agentDid"],
                store=store,
            )
        verifier = verifiers[which]
        now = datetime.strptime(step["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if step["op"] == "reset":
            verifier.reset_totals(now=now)
        elif step["op"] == "record":
            verifier.record_payment(step["amount"], counterparty=step.get("counterparty"), now=now)
        else:
            check = verifier.check_and_record if step["op"] == "spend" else verifier.check_payment
            verdict = check(
                step["amount"],
                counterparty=step.get("counterparty"),
                currency=step["currency"],
                now=now,
                scope=step.get("scope", "payments"),
            )
            assert verdict.allowed == step["allowed"]
            assert [reason.split(":", 1)[0] for reason in verdict.reasons] == step["reasons"]
