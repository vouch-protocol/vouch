"""
Generate effective.json: what a policy says once every default is filled in.

    PYTHONPATH=. python test-vectors/policy-rules/effective_generate.py [--check]

Each case has a policy file's text (``policy``), what the environment variable
VOUCH_REPLAY_STORE holds (``replayStoreEnv``, null when it is not set), and the
whole policy (``effective``), as ``Policy.to_dict`` of the Python loader gives it.
Members that nobody wrote and that have no default are left out. A replay store
URL is never shown: it reads ``"<url>"``.

``effective_of`` is also what tests/test_guard_decision_vector.py runs.
"""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

OUT = Path(__file__).resolve().parent / "effective.json"

AGENT = "did:web:agent.example"
# The keys of ../require-suites/vector.json.
KEYS = json.loads((OUT.parents[1] / "require-suites" / "vector.json").read_text(encoding="utf-8"))
ED, ML, SLH = (KEYS[name] for name in ("publicKey", "mldsa44PublicKey", "slhdsa128PublicKey"))


def effective_of(text: str, store: Optional[str]) -> Dict[str, Any]:
    from vouch.policy import Policy
    from vouch.policy._file import parse_policy_text

    document, problems = parse_policy_text(text.encode("utf-8"), "<vector>")
    env = {} if store is None else {"VOUCH_REPLAY_STORE": store}
    return Policy.from_dict(document, source="<vector>", env=env, _problems=problems).to_dict()


def rule(resource: str = "reports/**", **more: Any) -> Dict[str, Any]:
    return {"action": "read", "resource": resource, **more}


def documents() -> List[Any]:
    everyone = [{"did": "*", "allow": [rule()]}]
    full = {
        "$schema": "https://vouch-protocol.com/schemas/vouch-policy.json",
        "version": 1,
        "description": "Everything written",
        "target": "files",
        "trust": {
            "issuers": [AGENT],
            "keys": {"did:web:pinned.example": ED},
            "roots": ["did:web:company.example"],
            "acceptDelegates": False,
            "allowAnyIssuer": True,
        },
        "credential": {
            "maxLifetime": "10m",
            "maxPresentationLifetime": "7d",
            "clockSkew": "0s",
            "requirePostQuantum": True,
            "requireSuites": ["mldsa44-jcs-2024", "eddsa-jcs-2022"],
            "maxBytes": 4096,
        },
        "checks": {
            "revocation": False,
            "chain": "required",
            "requireResource": False,
            "revokedList": "lists/revoked.json",
        },
        "rules": [{"did": AGENT, "allow": [rule(id="one", target="mail", tier="critical")]}],
        "freshness": {
            "defaultTier": "sensitive",
            "authorityEpochMaxStep": 3,
            "tiers": {
                "routine": {
                    "statusMaxAge": "2h",
                    "requireSession": True,
                    "trustThreshold": 0.25,
                    "authority": {"enforceEpoch": True, "requireLiveCosign": True},
                    "intentSealMaxAge": "90s",
                }
            },
        },
        "network": {
            "replayStore": "memory",
            "didResolution": False,
            "fetchHosts": ["Agent.Example", "status.example:8443"],
            "fetchBudget": "5s",
            "allowedHosts": ["api.example:8000"],
            "allowedOrigins": ["https://App.example"],
            "workers": 3,
            "maxPending": 10,
            "maxPendingPerHost": 2,
        },
        "heartbeat": {
            "vitals": ["did:web:one.example", "did:web:two.example"],
            "quorum": 2,
            "client": {"vitals": "https://one.example/beat", "interval": "30s"},
            "vitalsService": {
                "agents": [AGENT],
                "acceptAnyDidKey": True,
                "interval": "20s",
                "maxMissed": 5,
                "livePassValidity": "40s",
                "requireAudience": False,
                "quorumMembers": ["did:web:one.example", "did:web:two.example"],
                "initialTrust": 0.5,
                "decayLambda": 0.5,
                "maxTtl": "2h",
                "scope": ["read", "write"],
                "maxRequestAge": "10s",
                "requireActionLeafHashes": False,
            },
        },
        "signing": {
            "defaultValidity": "1m",
            "maxValidity": "2m",
            "hybrid": True,
            "consent": "always",
            "allowAnyAction": True,
            "allowGrants": True,
        },
        "robotics": {"maxInputBytes": 1048576, "maxItems": 10000},
    }
    roots = {"roots": ["did:web:company.example"]}
    return [
        ("only a version", {"version": 1}),
        ("a target and a rule", {"version": 1, "target": "files", "rules": everyone}),
        ("everything is written", full),
        ("an empty list of rules stays", {"version": 1, "rules": []}),
        ("a DID with an empty allow list", {"version": 1, "rules": [{"did": AGENT, "allow": []}]}),
        (
            "a rule takes the policy's target, and a name by its place",
            {
                "version": 1,
                "target": "files",
                "rules": [
                    {"did": AGENT, "allow": [rule(), rule("plans/*", target="*", id="")]},
                    {"did": "*", "allow": [rule("open", tier="routine")]},
                ],
            },
        ),
        (
            "two blocks for one DID become one",
            {
                "version": 1,
                "target": "files",
                "rules": [
                    {"did": AGENT, "allow": [rule("a"), rule("b")]},
                    {"did": "*", "allow": [rule("c")]},
                    {"did": AGENT, "allow": [rule("d")]},
                ],
            },
        ),
        (
            "places in rules are written in one way",
            {
                "version": 1,
                "target": "files",
                "rules": [
                    {
                        "did": "*",
                        "allow": [rule("/a//b/c/"), rule("//a/**"), rule("public.*")],
                    }
                ],
            },
        ),
        ("a root, so delegates are accepted", {"version": 1, "trust": roots}),
        (
            "a root, and delegates are not accepted",
            {"version": 1, "trust": {**roots, "acceptDelegates": False}},
        ),
        (
            "a root given by its domain",
            {"version": 1, "trust": {"roots": ["Company.example", "did:web:Other.example:Team"]}},
        ),
        (
            "pinned keys, one of each kind",
            {
                "version": 1,
                "trust": {
                    "keys": {
                        "did:web:a.example": ED,
                        "did:web:b.example": {"ed25519": ED},
                        "did:web:c.example": {"ed25519": ED, "mldsa44": ML},
                        "did:web:d.example": {"ed25519": ED, "slhdsa128": SLH},
                        "did:web:e.example": {"ed25519": ED, "mldsa44": ML, "slhdsa128": SLH},
                    }
                },
            },
        ),
        (
            "times are written in the largest unit that fits",
            {
                "version": 1,
                "credential": {
                    "maxLifetime": "3600s",
                    "maxPresentationLifetime": "48h",
                    "clockSkew": "120s",
                },
                "network": {"fetchBudget": "90s"},
            },
        ),
        (
            "a tier with one setting keeps its other defaults",
            {
                "version": 1,
                "freshness": {
                    "tiers": {
                        "critical": {"authority": {"enforceEpoch": False}},
                        "sensitive": {"trustThreshold": 1, "intentSealMaxAge": None},
                        "routine": {"statusMaxAge": "0s", "authority": {}},
                    }
                },
            },
        ),
        ("one worker still has one place for a host", {"version": 1, "network": {"workers": 1}}),
        ("a host's places are half the workers", {"version": 1, "network": {"workers": 9}}),
        (
            "origins as a browser sends them",
            {
                "version": 1,
                "network": {
                    "allowedOrigins": [
                        "https://App.example:443",
                        "http://app.example:80",
                        "http://localhost:03000",
                        "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                    ]
                },
            },
        ),
        (
            "a shared replay store is not shown",
            {"version": 1, "network": {"replayStore": "rediss://:secret@cache.example:6380/0"}},
        ),
        (
            "an empty heartbeat.vitalsService turns it on",
            {"version": 1, "heartbeat": {"vitalsService": {}}},
        ),
        ("a section that is null has its defaults", {"version": 1, "credential": None}),
        (
            "a vitals service is named, so every tier asks for a live pass",
            {"version": 1, "heartbeat": {"vitals": ["did:web:one.example"]}},
        ),
        (
            "a vitals service is named, and one tier says it needs no live pass",
            {
                "version": 1,
                "heartbeat": {"vitals": ["did:web:one.example"]},
                "freshness": {"tiers": {"routine": {"requireSession": False}}},
            },
        ),
        (
            "an empty heartbeat.vitals asks for no live pass",
            {"version": 1, "heartbeat": {"vitals": []}},
        ),
    ]


def build() -> Dict[str, Any]:
    cases = []
    named = [(name, document, None) for name, document in documents()]
    named.append(
        (
            "the environment names a shared replay store",
            {"version": 1},
            "redis://cache.example:6379",
        )
    )
    named.append(("the environment holds only spaces", {"version": 1}, "  "))
    for name, document, store in named:
        text = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
        cases.append(
            {
                "name": name,
                "policy": text,
                "replayStoreEnv": store,
                "effective": effective_of(text, store),
            }
        )
    return {
        "description": (
            "A policy file's text, and the whole policy with every default filled in, from the "
            "Python loader. replayStoreEnv is what VOUCH_REPLAY_STORE holds, or null. The order of "
            "members does not count; the order of lists does."
        ),
        "version": "1.0",
        "cases": cases,
    }


def main() -> None:
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} is out of date: run this script without --check")
        print(f"{OUT}: up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
