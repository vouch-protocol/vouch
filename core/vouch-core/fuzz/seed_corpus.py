#!/usr/bin/env python3
"""
Write the seed corpus for every cargo-fuzz target from the shared test
vectors, so fuzzing starts from real requests instead of empty input.

    python core/vouch-core/fuzz/seed_corpus.py            # writes fuzz/corpus/<target>/
    python core/vouch-core/fuzz/seed_corpus.py --out DIR

Each seed is one JSON text. The corpus is generated, never committed
(fuzz/.gitignore); the fuzzer adds what it finds to the same folders.
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parents[2] / "test-vectors"

RULES = {
    "grant_chain": [
        "grantDigest",
        "bindingFieldsProblem",
        "chainBindingProblem",
        "isReplicaGrant",
        "isGrantIntent",
        "presentedChainProblem",
        "parentGrants",
        "chainLinks",
        "checkGrantChain",
        "chainCapability",
        "grantChain",
    ],
    "attenuation": [
        "capabilityView",
        "nonExpansion",
        "inherit",
        "encodedSize",
        "chainBudgetExceeded",
        "resourceIsUnsafe",
        "resourceWithin",
        "parseDurationSeconds",
        "rateWithin",
        "malformedDimension",
        "firstBroaderStep",
        "effectiveCapability",
    ],
    "authority_state": ["build", "verify", "readEpoch", "readStatus", "freshnessRule"],
    "lineage": [
        "predecessorProblem",
        "predecessorKey",
        "heartbeatRequestProblem",
        "isDidSyntax",
        "isCanaryValue",
        "stripSidecars",
        "verifyEquivocationProof",
        "proofAppliesTo",
    ],
}

NOW = "2026-05-01T12:00:00Z"


def walk(value: Any) -> Iterator[Any]:
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)


def load(rel: str) -> Any:
    path = VECTORS / rel
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def every_vector() -> List[Any]:
    out = []
    for path in sorted(VECTORS.rglob("*.json")):
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def credentials(docs: List[Any], limit: int = 400) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for doc in docs:
        for v in walk(doc):
            if isinstance(v, dict) and "proof" in v and "type" in v:
                key = json.dumps(v, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    out.append(v)
                    if len(out) >= limit:
                        return out
    return out


def requests(doc: Any) -> List[Any]:
    cases = doc.get("cases", []) if isinstance(doc, dict) else []
    return [c["request"] for c in cases if isinstance(c, dict) and "request" in c]


def seeds() -> Dict[str, List[Any]]:
    docs = every_vector()
    creds = credentials(docs)
    out: Dict[str, List[Any]] = {
        k: []
        for k in (
            "verify_decision",
            "inputs_needed",
            "issuance",
            "grant_chain",
            "attenuation",
            "authority_state",
            "session_voucher",
            "lineage",
            "trusted_roots",
            "jcs",
            "robotics_verify",
            "c_abi",
        )
    }
    decision = requests(load("verify-decision/vector.json"))
    out["verify_decision"] += decision
    out["inputs_needed"] += decision
    out["issuance"] += requests(load("issuance/vector.json"))
    out["attenuation"] += requests(load("delegation-attenuation/vector.json"))
    roots = load("trusted-roots/vector.json")
    out["trusted_roots"] += [
        {"root": r}
        for r in (roots.get("roots", []) if isinstance(roots, dict) else [])
        if isinstance(r, str)
    ]
    out["trusted_roots"] += [
        {"root": r} for r in ("example.com", "did:web:example.com", "did:key:z6Mk", "http://x")
    ]
    jcs = load("jcs/vectors.json")
    for v in jcs.get("vectors", []) if isinstance(jcs, dict) else []:
        for key in ("input", "value", "json"):
            if key in v:
                out["jcs"].append(v[key])
    out["jcs"] += creds[:100]
    for name, fns in RULES.items():
        for fn in fns:
            out[name].append({"fn": fn})
            for c in creds[:12]:
                out[name].append(
                    {
                        "fn": fn,
                        "grant": c,
                        "credential": c,
                        "parent": c,
                        "child": c,
                        "chain": [c],
                        "grants": [c],
                        "intent": c.get("credentialSubject", {}).get("intent"),
                        "value": c,
                        "nowIso": NOW,
                        "now": NOW,
                    }
                )
    eq = load("heartbeat-equivocation/vector.json")
    for c in eq.get("cases", []) if isinstance(eq, dict) else []:
        out["lineage"].append(
            {
                "fn": "verifyEquivocationProof",
                "proof": c.get("proof"),
                "publicKey": eq.get("ed25519", {}).get("public_key_b64"),
            }
        )
    trust = load("trust_entropy/vector.json")
    for c in trust.get("cases", []) if isinstance(trust, dict) else []:
        v = c.get("input", {}).get("session_voucher")
        if v is not None:
            out["session_voucher"].append({"voucher": v, "threshold": 0.5, "now": NOW})
            out["session_voucher"].append(
                {"voucher": v, "validators": [], "now": NOW, "requireSession": True}
            )
    for c in creds:
        out["session_voucher"].append({"voucher": c, "validators": c.get("issuer"), "now": NOW})
        out["robotics_verify"].append(c)
    for name in list(out):
        if name != "c_abi":
            out["c_abi"] += out[name][:60]
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=str(HERE / "corpus"))
    args = ap.parse_args()
    root = Path(args.out)
    total = 0
    for target, values in seeds().items():
        folder = root / target
        folder.mkdir(parents=True, exist_ok=True)
        for v in values:
            text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            data = text.encode("utf-8")
            (folder / hashlib.sha1(data).hexdigest()).write_bytes(data)
            total += 1
        print(f"{target}: {len(values)} seeds")
    print(f"{total} seeds in {root}")


if __name__ == "__main__":
    main()
