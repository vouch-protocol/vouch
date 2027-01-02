"""
Seeded random inputs for the differential tests: the same input goes to
Python, the Rust core, TypeScript and Go (tests/xlang), and every answer
must be the same.

Every generator takes a ``random.Random``, so a run is reproduced exactly
from its seed (``VOUCH_DIFF_SEED``).
"""

from __future__ import annotations

import copy
import json
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from xlang import builders as b

BASE = datetime(2026, 5, 1, 11, 59, 30, tzinfo=timezone.utc)

AGENT = b.Party(1)
VITALS = [b.Party(40 + i) for i in range(5)]
ROOT = b.Party(2)
OTHER = b.Party(5)

# Values that tend to find disagreements: wrong types, edge numbers, odd text.
ODD = [
    # No -0.0: JSON in JavaScript cannot carry it (JSON.stringify(-0) is "0").
    None,
    True,
    False,
    0,
    -1,
    1,
    2**53 - 1,
    2**53,
    -(2**53),
    0.5,
    # No large float such as 1e21: from 2^64 up TypeScript and Go refuse a
    # whole number on purpose, while Python reads it exactly (see
    # test_signed_records.py).
    1e-21,
    1e-7,
    "",
    " ",
    "1",
    "NaN",
    "é",
    "\U0001f600",
    "a\u0000b",
    [],
    {},
    [1, "x"],
    {"k": None},
    "2026-05-01T12:00:00Z",
    "2026-05-01T12:00:00",
    "did:key:z6Mk",
    "did:web:x.example",
]


def odd(rnd: random.Random) -> Any:
    return copy.deepcopy(rnd.choice(ODD))


def _paths(value, prefix=()):
    yield prefix
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _paths(v, prefix + (i,))


def mutate(rnd: random.Random, value: Any, n: int = 1) -> Any:
    """``value`` with ``n`` random members replaced, removed or added."""
    out = copy.deepcopy(value)
    for _ in range(n):
        paths = [p for p in _paths(out) if p]
        if not paths:
            return out
        path = rnd.choice(paths)
        parent = out
        for p in path[:-1]:
            parent = parent[p]
        r = rnd.random()
        if r < 0.6:
            parent[path[-1]] = odd(rnd)
        elif r < 0.8 and isinstance(parent, dict):
            parent.pop(path[-1], None)
        elif isinstance(parent, dict):
            parent["x" + str(rnd.randrange(100))] = odd(rnd)
    return out


# ---------------------------------------------------------------------------
# JCS
# ---------------------------------------------------------------------------


def random_json(rnd: random.Random, depth: int = 0) -> Any:
    r = rnd.random()
    if depth > 3 or r < 0.45:
        kind = rnd.randrange(7)
        if kind == 0:
            return rnd.choice([None, True, False])
        if kind == 1:
            return rnd.randint(-(2**53) + 1, 2**53 - 1)
        if kind == 2:
            return rnd.choice(
                [
                    0.1,
                    1e21,
                    1e-7,
                    123456789.0123,
                    5e-324,
                    1.7976931348623157e308,
                    -0.0,
                    1e20,
                    0.000001,
                ]
            )
        if kind == 3:
            return rnd.uniform(-1e6, 1e6)
        if kind == 4:
            return "".join(rnd.choice('abé€\U0001f600"\\/\n\t ') for _ in range(rnd.randrange(6)))
        if kind == 5:
            return rnd.choice(["", "\u0000", "\u007f", "ÿ", "﻿"])
        return rnd.random() * 10 ** rnd.randint(-30, 30)
    if r < 0.7:
        return [random_json(rnd, depth + 1) for _ in range(rnd.randrange(4))]
    keys = ["a", "b", "é", "\U0001f600", "aa", "A", "1", "", "€", "z\u0000"]
    return {rnd.choice(keys): random_json(rnd, depth + 1) for _ in range(rnd.randrange(5))}


def jcs_cases(rnd: random.Random, n: int) -> List[Dict[str, Any]]:
    cases = []
    for i in range(n):
        value = random_json(rnd)
        text = json.dumps(value, ensure_ascii=rnd.random() < 0.5)
        # JavaScript reads every number as a double, so a TypeScript API run
        # is skipped for integers it cannot hold (the core still runs).
        cases.append({"id": f"jcs.{i}", "op": "jcs", "input": {"text": text}})
    return cases


# ---------------------------------------------------------------------------
# Live passes and trust decay
# ---------------------------------------------------------------------------


def _signer(p: b.Party):
    import xlang
    from vouch.signer import Signer

    return Signer(private_key=xlang._jwk(p.seed_hex), did=p.did)


def live_pass_cases(rnd: random.Random, n: int) -> List[Dict[str, Any]]:
    from vouch.credential import build_live_pass, sign_live_pass

    cases = []
    for i in range(n):
        named = rnd.sample(VITALS, rnd.randint(1, 4))
        issued = BASE + timedelta(seconds=rnd.randint(-30, 30))
        v = build_live_pass(
            rnd.choice([AGENT.did, AGENT.did, OTHER.did]),
            [p.did for p in named],
            decay_lambda=rnd.choice([0.001, 0.01, 0.0, 0.5]),
            initial_trust=rnd.choice([1.0, 0.8, 0.4, 0.0]),
            max_ttl_seconds=300,
            scope=["x"],
            valid_seconds=rnd.choice([60, 300]),
            issued_at=issued,
            live_pass_id=f"urn:uuid:00000000-0000-4000-8000-{i:012d}",
        )
        for j, p in enumerate(rnd.sample(named, rnd.randint(0, len(named)))):
            v = sign_live_pass(v, _signer(p), co_sign=j > 0, post_quantum=False)
        if rnd.random() < 0.4:
            v = mutate(rnd, v, rnd.randint(1, 2))
        now = b.protocol_time(BASE + timedelta(seconds=rnd.choice([0, 10, 59, 90, 299, 400, -100])))
        trusted = rnd.sample(VITALS, rnd.randint(1, 5))
        req: Dict[str, Any] = {
            "livePass": v,
            "now": now,
            "clockSkewSeconds": rnd.choice([0, 30, 120]),
            # These live passes have the Ed25519 signature alone.
            "requirePostQuantum": False,
        }
        if rnd.random() < 0.3:
            req["vitals"] = trusted[0].did
            req["threshold"] = 1
        else:
            req["vitals"] = [p.did for p in trusted]
            req["threshold"] = rnd.randint(1, len(trusted))
        if rnd.random() < 0.3:
            req["subjectKey"] = AGENT.multikey
        cases.append({"id": f"live pass.{i}", "op": "live_pass", "input": req})
        cases.append(
            {
                "id": f"trust.{i}",
                "op": "evaluate_trust",
                "input": {"livePass": v, "threshold": rnd.choice([0.0, 0.5, 0.9, 1.0]), "now": now},
            }
        )
    return cases


# ---------------------------------------------------------------------------
# Attenuation and grant chains
# ---------------------------------------------------------------------------

ACTIONS = ["read", "write", "admin", "*"]
RESOURCES = [
    "https://x.example/",
    "https://x.example/a",
    "https://x.example/a/b",
    "https://y.example/",
    "https://x.example/a/../b",
]


def _intent(rnd: random.Random) -> Dict[str, Any]:
    intent: Dict[str, Any] = {
        "action": rnd.choice(ACTIONS)
        if rnd.random() < 0.7
        else rnd.sample(ACTIONS, rnd.randint(1, 3)),
        "target": rnd.choice(["t", "u", ["t", "u"]]),
        "resource": rnd.choice(RESOURCES),
    }
    if rnd.random() < 0.3:
        intent["rateLimit"] = {
            "limit": rnd.choice([1, 10, 100, -1, 2.5]),
            "window": rnd.choice(["1m", "1h", "1d", "30s", "x"]),
        }
    if rnd.random() < 0.2:
        intent["maxSpend"] = {"amount": rnd.choice(["10.00", "5", "-1"]), "currency": "USD"}
    return intent


def _link(rnd: random.Random, issuer: str, subject: str) -> Dict[str, Any]:
    start = BASE - timedelta(seconds=rnd.choice([0, 600, 3600]))
    return {
        "issuer": issuer,
        "subject": subject,
        "intent": _intent(rnd),
        "validFrom": b.protocol_time(start),
        "validUntil": b.protocol_time(start + timedelta(seconds=rnd.choice([60, 3600, 7200]))),
    }


def attenuation_cases(rnd: random.Random, n: int) -> List[Dict[str, Any]]:
    cases = []
    dids = ["did:web:root", "did:web:a", "did:web:b", "did:web:c"]
    for i in range(n):
        depth = rnd.randint(1, 4)
        chain = [
            _link(rnd, dids[k], dids[k + 1] if k + 1 < len(dids) else "did:web:z")
            for k in range(depth)
        ]
        if rnd.random() < 0.3:
            chain = mutate(rnd, chain)
        req: Dict[str, Any] = {
            "chain": chain,
            "nowIso": b.protocol_time(BASE),
            "clockSkewSeconds": 30,
        }
        if rnd.random() < 0.7:
            req["trustedRoot"] = rnd.choice([["did:web:root"], ["did:web:other"], []])
        if rnd.random() < 0.3:
            req["budget"] = {
                "maxDepth": rnd.randint(1, 4),
                "maxCumulativeTtlSeconds": rnd.choice([60, 3600, 100000]),
            }
        if rnd.random() < 0.2:
            req["revokedIndices"] = [rnd.randrange(depth)]
        cases.append(
            {"id": f"chain.{i}", "op": "validate_chain", "input": {"text": json.dumps(req)}}
        )
        parent, child = (
            _link(rnd, "did:web:root", "did:web:a"),
            _link(rnd, "did:web:a", "did:web:b"),
        )
        if rnd.random() < 0.3:
            child = mutate(rnd, child)
        cases.append(
            {
                "id": f"nonexp.{i}",
                "op": "attenuation",
                "input": {"fn": "nonExpansion", "parent": parent, "child": child},
            }
        )
    return cases


def grant_chain_cases(rnd: random.Random, n: int) -> List[Dict[str, Any]]:
    grant = b.issue(
        ROOT,
        {
            "action": "read",
            "target": "did:web:files.example",
            "resource": "https://files.example/",
            "delegatee": AGENT.did,
        },
        now="2026-05-01T11:30:00Z",
        seconds=3600,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000d1",
    )
    under = b.issue(AGENT, parentCredential=grant, now=b.START)
    fns = [
        "grantDigest",
        "bindingFieldsProblem",
        "isReplicaGrant",
        "isGrantIntent",
        "parentGrants",
        "chainCapability",
        "presentedChainProblem",
    ]
    cases = []
    for i in range(n):
        g = mutate(rnd, grant, rnd.randint(0, 2))
        fn = rnd.choice(fns)
        args: Dict[str, Any] = {
            "grantDigest": {"grant": g},
            "bindingFieldsProblem": {
                "subject": g.get("credentialSubject") if isinstance(g, dict) else g
            },
            "isReplicaGrant": {"grant": g},
            "isGrantIntent": {
                "intent": (g.get("credentialSubject") or {}).get("intent")
                if isinstance(g, dict) and isinstance(g.get("credentialSubject"), dict)
                else g
            },
            "parentGrants": {"parent": rnd.choice([g, [g], [grant, g]])},
            "chainCapability": {"grants": [g], "includeTime": rnd.random() < 0.5},
            "presentedChainProblem": {
                "credentials": [grant, mutate(rnd, under, rnd.randint(0, 1))]
            },
        }[fn]
        cases.append({"id": f"grant.{i}", "op": "grant_chain", "input": dict(args, fn=fn)})
    return cases


# ---------------------------------------------------------------------------
# Decision outcomes
# ---------------------------------------------------------------------------


def decision_cases(rnd: random.Random, n: int) -> List[Dict[str, Any]]:
    web = b.Party(4, did="did:web:agent.example")
    good = b.issue(AGENT)
    web_cred = b.issue(web)
    grant = b.issue(
        ROOT,
        {
            "action": "read",
            "target": "did:web:files.example",
            "resource": "https://files.example/",
            "delegatee": AGENT.did,
        },
        now="2026-05-01T11:30:00Z",
        seconds=3600,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000d2",
    )
    under = b.issue(AGENT, parentCredential=grant, now=b.START)
    cases = []
    for i in range(n):
        base_cred = rnd.choice([good, web_cred, under])
        cred = base_cred
        r = rnd.random()
        if r < 0.45:
            cred = mutate(rnd, base_cred, rnd.randint(1, 2))
        elif r < 0.75:
            # Changed and signed again, so a rule other than the signature decides.
            signer = AGENT if base_cred is not web_cred else web
            try:
                cred = b.resign(signer, mutate(rnd, base_cred, 1))
            except Exception:  # noqa: BLE001 - an unsignable mutation stays unsigned
                cred = mutate(rnd, base_cred, 1)
        # 299, not 300: at exactly validUntil plus the skew, a check with a
        # replay store also counts the time it took, so the answer would
        # depend on how fast each language runs.
        req: Dict[str, Any] = {
            "credential": cred,
            "now": b.protocol_time(
                BASE + timedelta(seconds=rnd.choice([0, 30, 299, 400, -120, 3000]))
            ),
        }
        if rnd.random() < 0.3:
            req["trustedRoot"] = rnd.choice(
                [[ROOT.did], [AGENT.did], ["agent.example"], [OTHER.did]]
            )
        if rnd.random() < 0.3:
            req["expectedResource"] = rnd.choice(
                [b.INTENT["resource"], "https://files.example/other"]
            )
        if rnd.random() < 0.2:
            req["clockSkewSeconds"] = rnd.choice([0, 30, 120])
        if rnd.random() < 0.2:
            req["publicKey"] = rnd.choice([AGENT.multikey, OTHER.multikey])
        if base_cred is web_cred or rnd.random() < 0.1:
            req["documents"] = {web.did: rnd.choice([web.document(), mutate(rnd, web.document())])}
        cases.append({"id": f"decision.{i}", "op": "decision", "input": req})
    return cases
