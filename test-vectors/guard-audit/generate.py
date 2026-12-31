"""Write test-vectors/guard-audit/vector.json: the audit entry a guard writes
for one decision, and where its trail is, as the Rust core gives them.

Run from the repository root:

    PYTHONPATH=. python test-vectors/guard-audit/generate.py [--check]
"""

import json
import os
import sys
import tempfile
from pathlib import Path

from vouch import AuditTrail
from vouch._corecall import call
from vouch.guard._engine import short_resource

HERE = Path(__file__).resolve().parent
NOW = "2026-12-27T08:30:00Z"
POLICY_ID = "sha256:" + "ab" * 32
AGENT = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
PASSPORT = {"issuer": AGENT, "credentialId": "urn:uuid:3f1c9a52-6f0e-4b8e-9c2d-1a2b3c4d5e6f"}

ENTRIES = [
    {
        "name": "an allowed tool call whose template made the resource",
        "call": {"action": "read_report", "resource": "reports/q3", "logResource": "reports/q3"},
        "decision": {"allowed": True, "issuer": AGENT, "ruleId": "reports", "passport": PASSPORT},
    },
    {
        "name": "an allowed tool call with no template: its arguments are left out",
        "call": {
            "action": "pay",
            "resource": '{"card":"4111-1111-1111-1111"}',
            "logResource": None,
            "arguments": {"card": "4111-1111-1111-1111"},
        },
        "decision": {"allowed": True, "issuer": AGENT, "passport": PASSPORT},
    },
    {
        "name": "a plain check shows its resource",
        "call": {"action": "transfer", "resource": "accounts/7"},
        "decision": {"allowed": True, "issuer": AGENT, "ruleId": None, "passport": PASSPORT},
    },
    {
        "name": "a refusal with a code, after the credential verified",
        "call": {"action": "transfer", "resource": "accounts/7"},
        "decision": {
            "allowed": False,
            "reason": "credential already used",
            "code": "nonce_replay",
            "issuer": AGENT,
            "passport": PASSPORT,
            "detail": "never recorded",
            "note": "never recorded",
        },
    },
    {
        "name": "a refusal of a DID that only claims to sign",
        "call": {"action": "transfer", "resource": "accounts/7"},
        "decision": {"allowed": False, "reason": "untrusted issuer", "issuer": AGENT},
    },
    {
        "name": "a refusal with no credential",
        "call": {"action": "transfer", "resource": "accounts/7"},
        "decision": {"allowed": False, "reason": "no credential", "issuer": None},
    },
    {
        "name": "text from a caller is kept short and on one line",
        "call": {"action": "read\nall\tof\u0000it", "resource": "r" * 300},
        "decision": {"allowed": False, "reason": "untrusted issuer", "issuer": "not a DID"},
    },
    {
        "name": "a call the guard could not read",
        "call": {"action": None, "logResource": None},
        "decision": {"allowed": False, "reason": "credential did not verify"},
    },
]

POLICY = json.dumps({"version": 1, "target": "crm", "trust": {"issuers": [AGENT]}})
PLACES = [
    {"name": "the default, with the rules in code", "policy": POLICY, "given": None},
    {
        "name": "off in the policy",
        "policy": json.dumps({"version": 1, "target": "crm", "audit": False}),
        "given": None,
    },
    {
        "name": "a file named in the policy, required",
        "policy": json.dumps(
            {"version": 1, "target": "crm", "audit": {"file": "logs/a.jsonl", "required": True}}
        ),
        "given": None,
    },
    {"name": "off in code", "policy": POLICY, "given": False},
    {"name": "a whole path in code", "policy": POLICY, "given": "/var/log/vouch/a.jsonl"},
    {"name": "required in code", "policy": POLICY, "given": {"required": True}},
    {
        "name": "the code wins over the policy",
        "policy": json.dumps({"version": 1, "audit": False}),
        "given": {"file": "b.jsonl"},
    },
]


#: Resources a template made, and whether an entry shows them: at most 128
#: printable characters (letters of any language count; tabs, line breaks and
#: invisible format marks do not), else the entry leaves the resource out.
SHOWN = [
    "notes/hi",
    "notes/café",
    "notes/日本語",
    "notes/" + "b" * 200,
    "n" * 128,
    "n" * 129,
    "é" * 128,
    "notes/a\tb",
    "notes/a\nb",
    "notes/\u200fx",
    "notes/\x7f",
    "",
]


def build():
    entries = []
    for case in ENTRIES:
        request = {"fn": "entry", "now": NOW, "policyId": POLICY_ID, **case}
        request.pop("name")
        entry = call("guard_audit", request)["entry"]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "trail.jsonl")
            AuditTrail(path).append(
                entry["action"],
                actor=entry.get("actor"),
                resource=entry.get("resource"),
                decision=entry["decision"],
                metadata=entry["metadata"],
                timestamp=entry["timestamp"],
            )
            with open(path, encoding="utf-8") as file:
                line = file.read().rstrip("\n")
        entries.append(
            {
                "name": case["name"],
                "now": NOW,
                "policyId": POLICY_ID,
                "call": case["call"],
                "decision": case["decision"],
                "entry": entry,
                "line": line,
            }
        )
    places = []
    for case in PLACES:
        request = {"fn": "place", "policyFile": None, "folder": "/srv/app", **case}
        request.pop("name")
        got = call("guard_audit", request)
        places.append(
            {
                **case,
                "policyFile": None,
                "folder": "/srv/app",
                **{k: got[k] for k in ("path", "required", "named", "policyId")},
            }
        )
    return {
        "about": (
            "The audit entry a guard writes for one decision (entries), and where its trail is "
            "(places), as the Rust core gives them (core/vouch-core/src/guard_audit.rs). Each "
            "entry case: the request to the guard_audit rule 'entry' (now, policyId, call, "
            "decision), the entry it gives, and the first line of a trail that holds it. Each "
            "place case: the request to 'place' and its path, required, named and policyId. "
            "Each shown case: a resource a template made, and whether an entry shows it."
        ),
        "version": 1,
        "entries": entries,
        "places": places,
        "shown": [{"resource": r, "shown": short_resource(r) is not None} for r in SHOWN],
    }


def main():
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    target = HERE / "vector.json"
    if "--check" in sys.argv:
        if target.read_text("utf-8") != text:
            print("vector.json is out of date: run generate.py", file=sys.stderr)
            return 1
        return 0
    target.write_text(text, "utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
