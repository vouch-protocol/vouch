"""What a wrapped tool or an MCP call signs under a job card, and with which proofs.

Run from the repository root: ``python test-vectors/sign-tools/generate_job_card.py``.
"""

import json
from pathlib import Path
from types import SimpleNamespace

from vouch.autosign import card_resource, proofs_for

HERE = Path(__file__).parent
CARD = json.loads((HERE.parent / "job" / "wire.json").read_text(encoding="utf-8"))["issue"][0]


def grant(intent, issuer):
    # The rules read the intent alone. The signatures are checked as the call
    # is signed.
    return {"issuer": issuer, "credentialSubject": {"intent": intent}}


_card = grant(CARD["answer"]["intent"], CARD["request"]["ownerDid"])
_helper = grant(
    {
        "action": "crm_lookup",
        "target": "acme-dev",
        "resource": CARD["answer"]["intent"]["resource"],
        "delegatee": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    },
    CARD["request"]["agentDid"],
)
GRANTS = {
    "card": [_card],
    "helper": [_card, _helper],
    # The card itself is not at hand, so the guard alone rules on it.
    "helperAlone": [_helper],
    "plain": [
        grant(
            {"action": "crm_lookup", "target": "acme-dev", "resource": "customers"},
            CARD["request"]["ownerDid"],
        )
    ],
}


def case(name, under, tool, arguments, post_quantum=None):
    parent = GRANTS[under]
    entry = {"name": name, "grant": under, "tool": tool, "arguments": arguments}
    entry["postQuantum"] = post_quantum
    # Whether the signer is a helper, made while the job runs.
    entry["helper"] = under.startswith("helper")
    signer = SimpleNamespace(_is_helper=entry["helper"])
    both = proofs_for(post_quantum, parent, signer).get("post_quantum", True)
    try:
        resource = card_resource(parent, tool, "acme-dev", arguments)
        entry["expect"] = {"resource": resource, "postQuantum": both}
    except ValueError as e:
        entry["expect"] = {"refused": str(e)}
    return entry


CASES = [
    case("the lead's call", "card", "crm_lookup", {"customer_id": "C1"}),
    case("a helper's call", "helper", "crm_lookup", {"customer_id": "C1"}),
    case("no arguments", "helperAlone", "crm_lookup", {}),
    case("the order of the arguments does not count", "card", "deploy", {"b": 1, "a": [True]}),
    case("text that is not plain ASCII", "helper", "crm_lookup", {"customer_id": "café/☃"}),
    case("both proofs when asked for", "helper", "crm_lookup", {"customer_id": "C1"}, True),
    case("one proof when asked for", "helper", "crm_lookup", {"customer_id": "C1"}, False),
    case("a tool the card does not list", "card", "wire_money", {}),
    case("an address the card does not list", "card", "send_email", {"to": "eve@evil.com"}),
    case("a file outside the folder", "card", "read_file", {"path": "../secrets"}),
    case("a line with no value to count", "helper", "crm_lookup", {}),
    case("no job card", "plain", "crm_lookup", {"customer_id": "C1"}),
    case("no job card, one proof", "plain", "crm_lookup", {"customer_id": "C1"}, False),
]


if __name__ == "__main__":
    out = {
        "description": "What a call to a wrapped tool signs under a job card. See README.md.",
        "target": "acme-dev",
        "grants": GRANTS,
        "cases": CASES,
    }
    (HERE / "job-card.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
