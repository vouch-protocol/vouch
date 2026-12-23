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
import ipaddress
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

# Seeds for the engagement grant's value parsers, beside the cases its
# value-level vectors hold (test-vectors/engagement-grant/).
ENGAGEMENT_NAMES = [
    "example.com",
    "App.Example.COM",
    "example.com.",
    "xn--bcher-kva.example",
    "XN--BCHER-KVA.example",
    "xn--fa-hia.example",
    "0300.0.2.1",
    "foo.0x1",
    "app.localhost",
    "example.com\na.example.com",
    "example.com\nA.B.EXAMPLE.COM",
    "*.example.co.uk",
    "a_b.db.example.com\ndb.example.com",
    "_dmarc.example.com\nexample.com",
    "db\nexample.com",
    "a." * 121 + "example.com",
    "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 57 + ".com",
    "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 52 + ".example",
]
ENGAGEMENT_A_LABELS = [
    "bcher-kva",
    "xn--bcher-kva",
    "fa-hia",
    "egbpdaj6bu4bxfgehfvwxn",
    "3B-ww4c5e180e575a65lsy2b",
    "a\ufe12b",
]
ENGAGEMENT_ADDRESSES = [
    "192.0.2.1",
    "192.0.2.01",
    "0xc0000201",
    "2001:db8::1",
    "2001:DB8:0:0:0:0:0:1",
    "::ffff:192.0.2.1",
    "64:ff9b::c000:201",
    "2001:db8:1:2:0:5efe:a14:2",
    "fe80::1%eth0",
    "[2001:db8::1]",
    "2001:db8:64::c633:6407\n2001:db8:64::/96",
    "2001:db8:1:2::\n2001:db8:1:2::/128",
    "2001:db8:1:2:fdff:ffff:ffff:fffe",
    "2001:db8:1:2:fdff:ffff:ffff:ff80\n2001:db8:1:2::/64",
    "2001:db8::192.0.2.1",
    "::c000:201",
]
ENGAGEMENT_PREFIXES = [
    "10.0.0.0/8,10.1.0.0/16",
    "192.0.2.0/25,192.0.2.128/25",
    "2000::/3 64:ff9b::/96 2002::/16 2003::/16",
    "169.254.169.254/31,169.254.169.255/32",
    "2001:db8::/32\n2001:db8:64::/96\n2001:db8:1:2:0:5efe::/96",
    "0.0.0.0/0,::/0,224.0.0.0/4",
    "2001:db8:1:2::/65,2001:db8:1:2:8000::/65",
    "2001:db8:1:2::/66,2001:db8:1:2:4000::/66,2001:db8:1:2:8000::/66,2001:db8:1:2:c000::/66",
    "2001:db8:1:3::/64,2001:db8:1:2::/80",
    "2002:c000:201:1::/80,2001::/23,2001:2::/48,100:0:0:1::/64",
]
ENGAGEMENT_SERVICES = [
    [
        {"protocol": "icmp"},
        {"protocol": "tcp", "ports": ["22", "8000-8080"]},
        {"protocol": "udp", "ports": ["53"]},
    ],
    [{"protocol": "tcp", "ports": ["443", "22", "23"]}, {"protocol": "tcp", "ports": ["8080"]}],
    [{"protocol": "icmp", "ports": ["1"]}],
    [{"protocol": "tcp", "ports": ["0", "65536", "08", "10-5"]}],
]


def walk(value: Any) -> Iterator[Any]:
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)


def expand_generated(case: Any) -> Any:
    """A case with its "generated" lists written out (engagement vectors,
    round 15): each item sets the member at "path", a JSON pointer into the
    case, to "count" IPv4 prefixes, the i-th being "first" with its address
    raised by i * "stride"."""
    if not isinstance(case, dict) or "generated" not in case:
        return case
    out = json.loads(json.dumps(case))
    for rule in out.pop("generated"):
        net = ipaddress.ip_network(rule["first"])
        base = int(net.network_address)
        blocks = [
            f"{ipaddress.IPv4Address(base + i * rule['stride'])}/{net.prefixlen}"
            for i in range(rule["count"])
        ]
        parent, member = rule["path"].rsplit("/", 1)
        node: Any = out
        for part in parent.split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            node = node[int(part)] if isinstance(node, list) else node[part]
        node[member.replace("~1", "/").replace("~0", "~")] = blocks
    return out


def load(rel: str) -> Any:
    path = VECTORS / rel
    doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if rel.startswith("engagement-grant/") and isinstance(doc, dict):
        for key, value in doc.items():
            if isinstance(value, list):
                doc[key] = [expand_generated(case) for case in value]
    return doc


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


def engagement_time_seeds(out: Dict[str, List[Any]]) -> None:
    """Seeds for the engagement grant's time parsers, from its time vectors."""
    d = "engagement-grant/time/"
    gt = load(d + "grant-times.json")
    for group in ("builder", "targets", "offsets"):
        out["engagement_grant_time"] += [c["input"] for c in gt.get(group, [])]
    out["engagement_grant_time"] += [
        c["validFrom"] + "|" + c["validUntil"] for c in gt.get("validity", [])
    ]
    zn = load(d + "zone-names.json")
    out["engagement_zone_name"] += [c["input"] for c in zn.get("builder", [])]
    lists = load(d + "zone-name-lists.json")
    out["engagement_zone_name"] += lists.get("accepted", [])[::7]
    out["engagement_zone_name"] += [e["name"] for e in lists.get("legacy", [])][::5]
    wk = load(d + "weekly.json")
    out["engagement_weekly"] += [c["input"] for c in wk.get("builder", [])]
    sc = load(d + "schedules.json")
    out["engagement_offsets"] += [c["offsets"] for c in sc.get("recorded", [])]
    out["engagement_offsets"] += [
        c["expected"]["offsets"] for c in sc.get("computed", []) if c["expected"]["offsets"]
    ]
    win = load(d + "windows.json")
    for c in win.get("builder", []):
        seed = {k: c[k] for k in ("window", "validFrom", "validUntil", "timesAreUtc", "copied")}
        seed["time"] = c["validFrom"]
        out["engagement_window"].append(seed)
    for c in win.get("validator", []):
        out["engagement_window"].append(
            {"window": c["window"], "validFrom": c["validFrom"], "validUntil": c["validUntil"]}
        )
    out["engagement_instant_text"] += [c["request"] for c in load(d + "instants.json")["cases"]]
    dec = load(d + "decisions.json")
    for g in dec.get("groups", []):
        for c in g.get("checks", []):
            seed = {
                "window": g["window"],
                "validFrom": g["validFrom"],
                "validUntil": g["validUntil"],
            }
            seed.update(c["target"])
            out["engagement_window"].append(seed)


def engagement_seeds(out: Dict[str, List[Any]]) -> None:
    out["engagement_names"] += ENGAGEMENT_NAMES
    out["engagement_a_labels"] += ENGAGEMENT_A_LABELS
    out["engagement_addresses"] += ENGAGEMENT_ADDRESSES
    out["engagement_prefixes"] += ENGAGEMENT_PREFIXES
    out["engagement_services"] += ENGAGEMENT_SERVICES
    folder = "engagement-grant/"
    for case in load(folder + "names.json").get("cases", []):
        out["engagement_names"].append(case["input"])
        if case["input"].lower().startswith("xn--"):
            out["engagement_a_labels"].append(case["input"].split(".")[0])
    for case in load(folder + "public-suffix.json").get("cases", [])[:300]:
        out["engagement_names"].append(case["name"])
    for case in load(folder + "addresses.json").get("cases", []):
        nat64 = case.get("nat64Prefixes", [])
        out["engagement_addresses"].append(case["input"] + ("\n" + nat64[0] if nat64 else ""))
    prefixes = load(folder + "prefixes.json")
    for case in load(folder + "selectors.json").get("resolutionNames", []):
        out["engagement_names"].append(case["input"] + "\nexample.com")
    addresses = load(folder + "addresses.json")
    for case in addresses.get("resolutionAddresses", []):
        nat64 = case.get("nat64Prefixes", [])
        out["engagement_addresses"].append(case["input"] + ("\n" + nat64[0] if nat64 else ""))
    for case in addresses.get("anycastDecisions", []):
        out["engagement_addresses"].append(
            case["target"] + ("\n" + case["allowBlocks"][0] if case["allowBlocks"] else "")
        )
    for group in ("parse", "roles", "allowBlocks", "nat64Lists", "entryAddresses"):
        for case in prefixes.get(group, []):
            value = case.get("input", case.get("prefix"))
            out["engagement_prefixes"].append(",".join(value) if isinstance(value, list) else value)
    for case in prefixes.get("allowBlockSets", []):
        out["engagement_prefixes"].append(",".join(case["prefixes"]))
    for case in prefixes.get("aggregation", []):
        out["engagement_prefixes"].append(",".join(p for p, _ in case["input"]))
    for case in load(folder + "services.json").get("cases", []):
        out["engagement_services"].append(json.dumps(case["input"]))
    grants = load(folder + "grants.json")
    for case in grants.get("builds", []):
        out["engagement_build_grant"].append(case["request"])
        out["engagement_grant_reader"].append(case["grant"])
    for case in grants.get("equivalents", []):
        out["engagement_build_grant"] += case["requests"]
        out["engagement_grant_reader"].append(case["grant"])
    for case in grants.get("refusals", []):
        target = "engagement_build_grant" if case["stage"] == "build" else "engagement_grant_reader"
        out[target].append(case["input"])
    for case in grants.get("signed", []):
        out["engagement_grant_reader"].append(case["grant"])
        out["engagement_build_grant"].append(dict(case["grant"], timesAreUtc=True))
    # Round 11 F11-9: texts as files hold them, some with a byte order mark.
    for case in grants.get("texts", []):
        for text in case["texts"]:
            if case["stage"] in ("build", "both"):
                out["engagement_build_grant"].append(text)
            if case["stage"] in ("validate", "both"):
                out["engagement_grant_reader"].append(text)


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
            "engagement_grant_time",
            "engagement_zone_name",
            "engagement_weekly",
            "engagement_offsets",
            "engagement_window",
            "engagement_names",
            "engagement_a_labels",
            "engagement_addresses",
            "engagement_prefixes",
            "engagement_services",
            "engagement_grant_reader",
            "engagement_build_grant",
            "engagement_instant_text",
        )
    }
    engagement_time_seeds(out)
    engagement_seeds(out)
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
