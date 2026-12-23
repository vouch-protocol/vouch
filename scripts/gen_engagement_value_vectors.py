#!/usr/bin/env python3
"""
Write the engagement grant's value-level test vectors: names, domain
selectors, addresses, prefixes and services (design record
docs/engagement/adr/001-engagement-grant.md, 3.3.1 to 3.3.8 and section 10).

    python -I scripts/gen_engagement_value_vectors.py

The expected codes are written here by hand, so the vectors say what the
record intends. Everything that can be computed is computed here without the
core: A-labels with Python's own Punycode codec, separators from Python's
Unicode data, canonical addresses with the ipaddress module, the IPv4
address C's inet_aton reads with the platform's socket.inet_aton, and every
aggregation and overlap with a separate, plain algorithm. The core's unit
tests then check that the core agrees with every case.

It writes, in test-vectors/engagement-grant/:

- names.json: each input read as an entry by a builder, by the validator,
  as a target host and as a target alias;
- selectors.json: domain selectors by role and stage, builder shorthand,
  kinds outside profile 1, and matching;
- addresses.json: addresses, with the listed NAT64 prefixes they are read
  under;
- prefixes.json: prefix grammar, carrying ranges by role, allow-block
  checks, aggregation by services, overlaps, NAT64 lists and entry
  addresses;
- services.json: services lists.

Standard library only. It refuses to run when Python's Unicode version is not
the one versions.json records for the separator set. A rerun gives no diff.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import socket
import unicodedata
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-vectors/engagement-grant"
VERSIONS = json.loads((OUT / "versions.json").read_text(encoding="utf-8"))

SEPARATOR_TARGETS = ("\u002e", "\u3002", "\uff0e", "\uff61")


def write(name: str, doc: Dict[str, Any]) -> None:
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    (OUT / name).write_text(text, encoding="utf-8")
    print(f"{name}: written")


# -----------------------------------------------------------------------------
# Services, shared by the sections below
# -----------------------------------------------------------------------------

Services = Tuple[bool, FrozenSet[int], FrozenSet[int]]


def services_from(doc: List[Dict[str, Any]]) -> Services:
    icmp, tcp, udp = False, set(), set()
    for e in doc:
        if e["protocol"] == "icmp":
            icmp = True
            continue
        target = tcp if e["protocol"] == "tcp" else udp
        for p in e["ports"]:
            lo, _, hi = p.partition("-")
            target.update(range(int(lo), int(hi or lo) + 1))
    return icmp, frozenset(tcp), frozenset(udp)


def port_texts(ports: FrozenSet[int]) -> List[str]:
    out: List[str] = []
    for p in sorted(ports):
        if out and int(out[-1].rpartition("-")[2]) + 1 == p:
            lo = out[-1].partition("-")[0]
            out[-1] = f"{lo}-{p}"
        else:
            out.append(str(p))
    return out


def services_json(s: Services) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if s[0]:
        out.append({"protocol": "icmp"})
    if s[1]:
        out.append({"protocol": "tcp", "ports": port_texts(s[1])})
    if s[2]:
        out.append({"protocol": "udp", "ports": port_texts(s[2])})
    return out


def union(a: Services, b: Services) -> Services:
    return a[0] or b[0], a[1] | b[1], a[2] | b[2]


def tcp(*ports: str) -> List[Dict[str, Any]]:
    return [{"protocol": "tcp", "ports": list(ports)}]


# -----------------------------------------------------------------------------
# Names (3.3.1)
# -----------------------------------------------------------------------------


def a_label(text: str) -> str:
    return "xn--" + text.encode("punycode").decode("ascii")


def separators() -> List[int]:
    out = []
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if any(t in unicodedata.normalize("NFKC", chr(cp)) for t in SEPARATOR_TARGETS):
            out.append(cp)
    return out


def ascii_lower(text: str) -> str:
    return "".join(c.lower() if "A" <= c <= "Z" else c for c in text)


LONG_NAME = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])

# (input, code for an entry, or None when it is accepted). A target reads the
# same rules and gives the same code. "alias" overrides the alias reading for
# inputs that end with a dot.
NAME_CASES: List[Tuple[str, Optional[str], Optional[Tuple[str, str]]]] = [
    ("example.com", None, None),
    ("EXAMPLE.com", None, None),
    ("App.Example.COM", None, None),
    ("example.com.", "host_trailing_dot", ("name", "example.com")),
    ("EXAMPLE.com.", "host_trailing_dot", ("name", "EXAMPLE.com")),
    ("example.com..", "host_trailing_dot", ("code", "host_trailing_dot")),
    (".example.com", "host_empty_label", None),
    ("a..example.com", "host_empty_label", None),
    ("", "host_empty", None),
    (".", "host_trailing_dot", ("code", "host_empty")),
    (LONG_NAME, None, None),
    (LONG_NAME + "e", "host_too_long", None),
    ("a" * 64 + ".example.com", "host_label_too_long", None),
    ("a" * 63 + ".example.com", None, None),
    ("-a.example.com", "host_bad_label", None),
    ("a-.example.com", "host_bad_label", None),
    ("a_b.example.com", "host_bad_label", None),
    ("*.example.com", "host_bad_label", None),
    ("exa mple.com", "host_bad_label", None),
    ("localhost", "host_single_label", None),
    ("localhost.", "host_trailing_dot", ("code", "host_single_label")),
    ("app.localhost", "host_special_use", None),
    ("app.LOCALHOST", "host_special_use", None),
    ("localhost.example.com", None, None),
    ("example", "host_single_label", None),
    ("foo.0x1", "host_numeric_tld", None),
    ("foo.0X1F", "host_numeric_tld", None),
    ("foo.123", "host_numeric_tld", None),
    ("foo.0xg", None, None),
    ("1.2.3.4.5", "host_numeric_tld", None),
    ("192.0.2.1", "host_is_address", None),
    ("0300.0.2.1", "host_is_address", None),
    ("0xc0.0.2.1", "host_is_address", None),
    ("0xc0000201", "host_is_address", None),
    ("3221225985", "host_is_address", None),
    ("192.0.2.01", "host_is_address", None),
    ("192.0.2", "host_is_address", None),
    ("127.1", "host_is_address", None),
    ("2001:db8::1", "host_is_address", None),
    ("[2001:db8::1]", "host_is_address", None),
    ("example.com:443", "host_is_address", None),
    ("bücher.example", "host_not_ascii", None),
    ("example\u3002com", "host_not_ascii", None),
    ("xn--bcher-kva.example", None, None),
    ("XN--BCHER-KVA.EXAMPLE", None, None),
    ("xn--0.example", "host_bad_a_label", None),
    ("xn--abc-123.example", "host_bad_a_label", None),
    (a_label("faß") + ".example", "host_deviation_character", None),
    ("www." + a_label("ς") + ".example", "host_deviation_character", None),
    (a_label("a\u200cb") + ".example", "host_deviation_character", None),
    (a_label("a\u200db") + ".example", "host_deviation_character", None),
    (a_label("faß") + ".xn--0.example", "host_bad_a_label", None),
    ("fass.example", None, None),
    (a_label("σ") + ".example", None, None),
]


def names_doc() -> Dict[str, Any]:
    cases = list(NAME_CASES)
    for cp in separators():
        if cp < 0x80:
            continue
        cases.append((a_label("a" + chr(cp) + "b") + ".example", "host_bad_a_label", None))
    out = []
    seen = set()
    for text, code, alias in cases:
        if text in seen:
            raise SystemExit(f"case listed twice: {text!r}")
        seen.add(text)
        if code is None:
            canonical = ascii_lower(text)
            entry: Dict[str, Any] = {"name": canonical, "lowered": canonical != text}
            validate: Dict[str, Any] = (
                {"ok": True} if canonical == text else {"code": "not_canonical"}
            )
            target: Dict[str, Any] = {"ok": True}
        else:
            entry = {"code": code}
            validate = {"code": code}
            target = {"code": code}
        if alias is None:
            alias_doc = {"name": text} if code is None else {"code": code}
        else:
            alias_doc = {alias[0]: alias[1]}
        out.append(
            {
                "input": text,
                "entry": entry,
                "validate": validate,
                "target": target,
                "alias": alias_doc,
            }
        )
    return {
        "description": "DNS names (3.3.1). Each input is read four ways: as an entry by a builder (which lowers ASCII "
        "letters and reports it), by the validator (which wants the canonical spelling), as a target host (never "
        "rewritten) and as a target alias (which may end with one dot). Expected values are written by hand; "
        "A-labels are computed with Python's Punycode codec, and the separator cases cover every non-ASCII code "
        "point of the generated separator set.",
        "unicodeVersion": unicodedata.unidata_version,
        "cases": out,
    }


# -----------------------------------------------------------------------------
# Domain selectors (3.3.2)
# -----------------------------------------------------------------------------


def sel(name: str, policy: str, **extra: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"name": name, "wildcardPolicy": policy}
    out.update(extra)
    return out


def ok_sel(
    name: str,
    policy: str,
    max_depth: Optional[int] = None,
    lowered: bool = False,
    notes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    s: Dict[str, Any] = {"name": name, "wildcardPolicy": policy}
    if max_depth is not None:
        s["maxDepth"] = max_depth
    return {"selector": s, "lowered": lowered, "notes": notes or []}


def refused(code: str, path: str) -> Dict[str, Any]:
    return {"code": code, "path": path}


TPA = "sha256:" + "ab" * 32
# The shared-address mark of round 7 W5, in its canonical form.
SHARED: Dict[str, Any] = {
    "hosts": ["api.example.com"],
    "tcpPorts": ["443"],
    "addresses": ["203.0.113.10/32"],
}


SELECTOR_CASES: List[Dict[str, Any]] = [
    # Forms by role.
    {
        "selector": sel("app.example.com", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("app.example.com", "exact_only"),
    },
    {
        "selector": sel("App.Example.com", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("app.example.com", "exact_only", lowered=True),
    },
    {
        "selector": sel("App.Example.com", "exact_only"),
        "role": "allow",
        "stage": "validate",
        "expected": refused("not_canonical", "/name"),
    },
    {
        "selector": sel("example.com", "name_and_subdomains"),
        "role": "allow",
        "stage": "build",
        "expected": refused("selector_form_not_allowed", "/wildcardPolicy"),
    },
    {
        "selector": sel("example.com", "single_level"),
        "role": "deny",
        "stage": "build",
        "expected": refused("selector_form_not_allowed", "/wildcardPolicy"),
    },
    {
        "selector": sel("example.com", "all_subdomains"),
        "role": "deny",
        "stage": "build",
        "expected": refused("selector_form_not_allowed", "/wildcardPolicy"),
    },
    {
        "selector": sel("example.com", "subdomains"),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_policy_unknown", "/wildcardPolicy"),
    },
    {
        "selector": sel("example.com.", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": refused("host_trailing_dot", "/name"),
    },
    # Depth and approval.
    {
        "selector": sel("example.com", "all_subdomains", approvalReference="sow-7", maxDepth=3),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("example.com", "all_subdomains", 3),
    },
    {
        "selector": sel("example.com", "all_subdomains", approvalReference="sow-7"),
        "role": "allow",
        "stage": "build",
        "expected": refused("missing_max_depth", "/maxDepth"),
    },
    {
        "selector": sel("example.com", "all_subdomains", approvalReference="sow-7", maxDepth=1),
        "role": "allow",
        "stage": "build",
        "expected": refused("max_depth_invalid", "/maxDepth"),
    },
    {
        "selector": sel("example.com", "all_subdomains", approvalReference="sow-7", maxDepth=128),
        "role": "allow",
        "stage": "build",
        "expected": refused("max_depth_invalid", "/maxDepth"),
    },
    {
        "selector": sel("example.com", "single_level", maxDepth=2),
        "role": "allow",
        "stage": "build",
        "expected": refused("max_depth_invalid", "/maxDepth"),
    },
    {
        "selector": sel("example.com", "all_subdomains", maxDepth=2),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_unapproved", "/approvalReference"),
    },
    {
        "selector": sel("example.com", "all_subdomains"),
        "role": "criticalityBelowDefault",
        "stage": "build",
        "expected": ok_sel("example.com", "all_subdomains"),
    },
    {
        "selector": sel("example.com", "name_and_subdomains", approvalReference="sow-7"),
        "role": "deny",
        "stage": "build",
        "expected": refused("approval_not_allowed", "/approvalReference"),
    },
    {
        "selector": sel("example.com", "single_level", approvalReference="sow-7"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("example.com", "single_level"),
    },
    # Public suffixes.
    {
        "selector": sel("co.uk", "single_level"),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_public_suffix", "/name"),
    },
    {
        "selector": sel("co.uk", "name_and_subdomains"),
        "role": "deny",
        "stage": "build",
        "expected": refused("wildcard_public_suffix", "/name"),
    },
    {
        "selector": sel("co.uk", "name_and_subdomains"),
        "role": "criticalityBelowDefault",
        "stage": "build",
        "expected": refused("wildcard_public_suffix", "/name"),
    },
    {
        "selector": sel("co.uk", "name_and_subdomains"),
        "role": "criticalityAtOrAboveDefault",
        "stage": "validate",
        "expected": refused("wildcard_public_suffix", "/name"),
    },
    {
        "selector": sel("co.uk", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("co.uk", "exact_only"),
    },
    {
        "selector": sel("example.co.uk", "single_level"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("example.co.uk", "single_level"),
    },
    {
        "selector": sel("kawasaki.jp", "all_subdomains", approvalReference="sow-7", maxDepth=2),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_spans_public_suffix", "/name"),
    },
    {
        "selector": sel("kawasaki.jp", "single_level"),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_spans_public_suffix", "/name"),
    },
    {
        "selector": sel("kawasaki.jp", "single_level"),
        "role": "criticalityBelowDefault",
        "stage": "validate",
        "expected": refused("wildcard_spans_public_suffix", "/name"),
    },
    {
        "selector": sel("kawasaki.jp", "single_level"),
        "role": "criticalityAtOrAboveDefault",
        "stage": "build",
        "expected": ok_sel("kawasaki.jp", "single_level"),
    },
    {
        "selector": sel("kawasaki.jp", "name_and_subdomains"),
        "role": "deny",
        "stage": "build",
        "expected": ok_sel("kawasaki.jp", "name_and_subdomains"),
    },
    {
        "selector": sel("amazonaws.com", "single_level"),
        "role": "allow",
        "stage": "build",
        "expected": refused("wildcard_spans_public_suffix", "/name"),
    },
    # Third parties.
    {
        "selector": sel("foo.github.io", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": refused("third_party_unapproved", "/thirdPartyAuthorization"),
    },
    {
        "selector": sel("github.io", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": refused("third_party_unapproved", "/thirdPartyAuthorization"),
    },
    {
        "selector": sel("foo.github.io", "exact_only"),
        "role": "allow",
        "stage": "validate",
        "expected": ok_sel("foo.github.io", "exact_only"),
    },
    {
        "selector": sel("foo.github.io", "exact_only", thirdPartyAuthorization=TPA),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("foo.github.io", "exact_only", notes=["third_party_selector"]),
    },
    {
        "selector": sel("foo.github.io", "single_level", thirdPartyAuthorization=TPA),
        "role": "allow",
        "stage": "build",
        "expected": refused("third_party_not_exact", "/thirdPartyAuthorization"),
    },
    {
        "selector": sel("foo.github.io", "exact_only", thirdPartyAuthorization=TPA),
        "role": "deny",
        "stage": "build",
        "expected": refused("selector_form_not_allowed", "/thirdPartyAuthorization"),
    },
    {
        "selector": sel("foo.github.io", "name_and_subdomains"),
        "role": "deny",
        "stage": "build",
        "expected": ok_sel("foo.github.io", "name_and_subdomains"),
    },
    # Shared addresses and metadata names.
    {
        "selector": sel("idp.example.com", "name_and_subdomains", sharedAddress=SHARED),
        "role": "deny",
        "stage": "build",
        "expected": ok_sel("idp.example.com", "name_and_subdomains", notes=["shared_address_deny"]),
    },
    {
        "selector": sel("idp.example.com", "exact_only", sharedAddress=SHARED),
        "role": "allow",
        "stage": "build",
        "expected": refused("selector_form_not_allowed", "/sharedAddress"),
    },
    {
        "selector": sel("metadata.google.internal", "exact_only"),
        "role": "allow",
        "stage": "build",
        "expected": refused("metadata_endpoint_in_scope", "/name"),
    },
    {
        "selector": sel("google.internal", "single_level"),
        "role": "allow",
        "stage": "build",
        "expected": ok_sel("google.internal", "single_level", notes=["metadata_in_selector"]),
    },
    {
        "selector": sel("metadata.google.internal", "name_and_subdomains"),
        "role": "deny",
        "stage": "build",
        "expected": ok_sel("metadata.google.internal", "name_and_subdomains"),
    },
]

SHORTHAND_CASES: List[Dict[str, Any]] = [
    {
        "input": "a.example.com",
        "list": "assets",
        "expected": dict(ok_sel("a.example.com", "exact_only"), widenedDeny=False),
    },
    {
        "input": "*.example.com",
        "list": "assets",
        "expected": dict(ok_sel("example.com", "single_level"), widenedDeny=False),
    },
    {
        "input": "*.Example.com",
        "list": "assets",
        "expected": dict(ok_sel("example.com", "single_level", lowered=True), widenedDeny=False),
    },
    {
        "input": "db.example.com",
        "list": "hardDeny",
        "expected": dict(ok_sel("db.example.com", "name_and_subdomains"), widenedDeny=True),
    },
    {
        "input": "*.example.com",
        "list": "hardDeny",
        "expected": dict(ok_sel("example.com", "name_and_subdomains"), widenedDeny=True),
    },
    # Round 13 F13-7: at or above the default, a bare name becomes
    # name_and_subdomains, as *.name does (the report says widened_criticality).
    {
        "input": "db.example.com",
        "list": "criticalityAtOrAboveDefault",
        "expected": dict(ok_sel("db.example.com", "name_and_subdomains"), widenedDeny=False),
    },
    {
        "input": "db.example.com",
        "list": "criticalityBelowDefault",
        "expected": dict(ok_sel("db.example.com", "exact_only"), widenedDeny=False),
    },
    {
        "input": "*.prod.example.com",
        "list": "criticalityAtOrAboveDefault",
        "expected": dict(ok_sel("prod.example.com", "name_and_subdomains"), widenedDeny=False),
    },
    {
        "input": "*.dev.example.com",
        "list": "criticalityBelowDefault",
        "expected": dict(ok_sel("dev.example.com", "single_level"), widenedDeny=False),
    },
    {"input": "*.co.uk", "list": "assets", "expected": refused("wildcard_public_suffix", "")},
    {"input": "*.co.uk", "list": "hardDeny", "expected": refused("wildcard_public_suffix", "")},
    {
        "input": "*.co.uk",
        "list": "criticalityAtOrAboveDefault",
        "expected": refused("wildcard_public_suffix", ""),
    },
    {
        "input": "*.example.co.uk",
        "list": "assets",
        "expected": dict(ok_sel("example.co.uk", "single_level"), widenedDeny=False),
    },
    {"input": "*.internal", "list": "assets", "expected": refused("host_single_label", "")},
    {
        "input": "*.kawasaki.jp",
        "list": "assets",
        "expected": refused("wildcard_spans_public_suffix", ""),
    },
    {
        "input": "*.foo.github.io",
        "list": "assets",
        "expected": refused("third_party_unapproved", ""),
    },
    {"input": "a.*.example.com", "list": "assets", "expected": refused("wildcard_position", "")},
    {"input": "*", "list": "hardDeny", "expected": refused("wildcard_position", "")},
    {"input": "**.example.com", "list": "assets", "expected": refused("wildcard_position", "")},
    {"input": "*.example.com.", "list": "assets", "expected": refused("host_trailing_dot", "")},
]

# -----------------------------------------------------------------------------
# Round 6: the depth bound (V10), names in resolutions (V4), true-only flags
# -----------------------------------------------------------------------------

MAX_NAME_BYTES = 253


def name_of_len(n: int) -> str:
    """A name of exactly n bytes ending in .example, from labels of at most 63
    bytes."""
    tail = ".example"
    head = n - len(tail)
    labels = []
    while head > 0:
        take = min(63, head - 2) if head > 63 else head
        labels.append("a" * take)
        head -= take
        if head > 0:
            head -= 1
    name = ".".join(labels) + tail
    assert len(name) == n, name
    return name


def depth_room(name: str) -> int:
    """V10: below a name of L bytes, a matching name has at most
    floor((253 - L) / 2) more labels, each one byte and a dot."""
    return max(0, MAX_NAME_BYTES - len(name)) // 2


def depth_expected(
    name: str, policy: str, role: str, max_depth: Optional[int], stage: str
) -> Dict[str, Any]:
    """The expected result for a long-name selector, from the bound alone (the
    names here pass every other rule). B = 0 refuses every wildcard. A
    selector deeper than B is capped by a builder (all_subdomains becomes
    single_level when B is 1, else maxDepth becomes B; reported with the
    request's form as cappedFrom) and refused by the validator as
    not_canonical, at the member a builder rewrites (record 3.3.2)."""
    room = depth_room(name)
    if policy != "exact_only" and room == 0:
        return refused("selector_form_not_allowed", "/wildcardPolicy")
    depth = max_depth if (policy == "all_subdomains" and role == "allow") else None
    if depth is not None:
        assert 2 <= depth <= 127
    if policy == "all_subdomains" and room == 1:
        out_policy, out_depth = "single_level", None
    elif depth is not None and depth > room:
        out_policy, out_depth = policy, room
    else:
        return ok_sel(name, policy, depth)
    if stage == "validate":
        if out_policy != policy:
            return refused("not_canonical", "/wildcardPolicy")
        return refused("not_canonical", "/maxDepth")
    out = ok_sel(name, out_policy, out_depth)
    out["cappedFrom"] = sel(name, policy, **({} if depth is None else {"maxDepth": depth}))
    return out


def depth_cases() -> List[Dict[str, Any]]:
    out = []
    for n in (243, 245, 249, 250, 251, 252, 253):
        name = name_of_len(n)
        forms: List[Tuple[str, str, Optional[int]]] = [
            ("exact_only", "allow", None),
            ("single_level", "allow", None),
            ("all_subdomains", "allow", 2),
            ("all_subdomains", "allow", 5),
            ("all_subdomains", "criticalityBelowDefault", None),
            ("all_subdomains", "criticalityAtOrAboveDefault", None),
            ("name_and_subdomains", "deny", None),
            ("name_and_subdomains", "criticalityAtOrAboveDefault", None),
        ]
        for policy, role, depth in forms:
            extra: Dict[str, Any] = {}
            if role == "allow" and policy == "all_subdomains":
                extra = {"approvalReference": "sow-7", "maxDepth": depth}
            for stage in ("build", "validate"):
                out.append(
                    {
                        "selector": sel(name, policy, **extra),
                        "role": role,
                        "stage": stage,
                        "expected": depth_expected(name, policy, role, depth, stage),
                    }
                )
    # Below example.com: 121 one-letter labels fit, 122 do not.
    for depth in (121, 122, 127):
        for stage in ("build", "validate"):
            out.append(
                {
                    "selector": sel(
                        "example.com", "all_subdomains", approvalReference="sow-7", maxDepth=depth
                    ),
                    "role": "allow",
                    "stage": stage,
                    "expected": depth_expected(
                        "example.com", "all_subdomains", "allow", depth, stage
                    ),
                }
            )
    return out


def order_cases() -> List[Dict[str, Any]]:
    """Round 19 F19-1: one order for a selector's checks. The policy,
    maxDepth and approval read the selector as written, then the room rule
    runs, then third parties, public suffixes, sharedAddress and the metadata
    table. The validator's not_canonical for the room rule comes last, so a
    value refused anyway gives the same code in both stages. Each case is
    written by hand and checked in build and in validate with one result."""
    forms: List[Tuple[int, str, str, Dict[str, Any], Dict[str, Any]]] = [
        (
            52,
            "all_subdomains",
            "allow",
            {"approvalReference": "sow-7"},
            refused("missing_max_depth", "/maxDepth"),
        ),
        (
            52,
            "all_subdomains",
            "allow",
            {"approvalReference": "sow-7", "maxDepth": 1},
            refused("max_depth_invalid", "/maxDepth"),
        ),
        (
            52,
            "name_and_subdomains",
            "deny",
            {"maxDepth": 3},
            refused("max_depth_invalid", "/maxDepth"),
        ),
        (
            52,
            "name_and_subdomains",
            "deny",
            {"approvalReference": "sow-7"},
            refused("approval_not_allowed", "/approvalReference"),
        ),
        (
            52,
            "all_subdomains",
            "allow",
            {"maxDepth": 2},
            refused("wildcard_unapproved", "/approvalReference"),
        ),
        (
            50,
            "all_subdomains",
            "allow",
            {"maxDepth": 2},
            refused("wildcard_unapproved", "/approvalReference"),
        ),
        (
            49,
            "all_subdomains",
            "allow",
            {"maxDepth": 5},
            refused("wildcard_unapproved", "/approvalReference"),
        ),
        (
            50,
            "all_subdomains",
            "allow",
            {"maxDepth": 2, "approvalReference": "sow-7", "thirdPartyAuthorization": TPA},
            refused("third_party_not_exact", "/thirdPartyAuthorization"),
        ),
    ]
    out = []
    for n, policy, role, extra, expected in forms:
        # a*63 . a*63 . a*63 . a*n .example: 200 + n bytes.
        name = ".".join(["a" * 63] * 3 + ["a" * n]) + ".example"
        assert name == name_of_len(200 + n), name
        assert depth_room(name) == {52: 0, 50: 1, 49: 2}[n], name
        for stage in ("build", "validate"):
            out.append(
                {
                    "selector": sel(name, policy, **extra),
                    "role": role,
                    "stage": stage,
                    "expected": dict(expected),
                }
            )
    return out


def depth_shorthand() -> List[Dict[str, Any]]:
    out = []
    for n in (250, 251, 252, 253):
        name = name_of_len(n)
        exp = depth_expected(name, "name_and_subdomains", "deny", None, "build")
        out.append(
            {
                "input": name,
                "list": "hardDeny",
                "expected": refused(exp["code"], "")
                if "code" in exp
                else dict(exp, widenedDeny=True),
            }
        )
    # Round 14 F14-14 (canon R14-7): the record's 253-byte name (63 a, 63 b,
    # 63 c and 49 d as labels, then .example.com). Shorthand widens it in
    # hardDeny and in a raising criticality entry, and no name fits below
    # it, so it is refused; the detail names the selector object form.
    name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 49]) + ".example.com"
    assert len(name) == 253 and depth_room(name) == 0
    for list_name in ("hardDeny", "criticalityAtOrAboveDefault"):
        out.append(
            {
                "input": name,
                "list": list_name,
                "expected": refused("selector_form_not_allowed", ""),
            }
        )
    return out


LOOSE_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


def loose_form(text: str) -> bool:
    """V4: the looser matching-only form: 1 to 253 bytes, labels of 1 to 63
    bytes of lower-case ASCII letters, digits, '-' and '_', no empty label and
    no trailing dot."""
    return 1 <= len(text) <= MAX_NAME_BYTES and all(
        LOOSE_LABEL.fullmatch(label) for label in text.split(".")
    )


# (input, the 3.3.1 code that refuses it, or None for a 3.3.1 name). Whether
# the loose form keeps it is computed by loose_form; a name in neither form is
# resolutions_invalid.
RESOLUTION_NAME_CASES: List[Tuple[str, Optional[str]]] = [
    ("db.example.com", None),
    ("xn--bcher-kva.example", None),
    ("_dmarc.example.com", "host_bad_label"),
    ("a_b.db.example.com", "host_bad_label"),
    ("-a.db.example.com", "host_bad_label"),
    ("a-.db.example.com", "host_bad_label"),
    ("db", "host_single_label"),
    ("db.123", "host_numeric_tld"),
    ("192.0.2.1", "host_is_address"),
    ("0xc0000201", "host_is_address"),
    ("db.localhost", "host_special_use"),
    ("xn--0.example.com", "host_bad_a_label"),
    (a_label("faß") + ".example", "host_deviation_character"),
    ("a." * 126 + "_", "host_bad_label"),
    ("a." * 126 + "ab", "host_too_long"),
    ("a" * 64 + ".example.com", "host_label_too_long"),
    ("", "host_empty"),
    ("Db.example.com", None),
    ("DB_X.example.com", "host_bad_label"),
    ("XN--0.example.com", "host_bad_a_label"),
    ("db.example.com.", "host_trailing_dot"),
    ("db..example.com", "host_empty_label"),
    (".db.example.com", "host_empty_label"),
    ("db example.com", "host_bad_label"),
    ("db.example.com:443", "host_is_address"),
    ("*.example.com", "host_bad_label"),
    ("bücher.example", "host_not_ascii"),
]

LOOSE_SELECTORS = [
    sel("db.example.com", "name_and_subdomains"),
    sel("db.example.com", "exact_only"),
    sel("example.com", "single_level"),
    sel("example.com", "all_subdomains", maxDepth=2),
]

ROLES = ["allow", "deny", "criticalityBelowDefault", "criticalityAtOrAboveDefault"]


def resolution_names() -> List[Dict[str, Any]]:
    out = []
    for text, strict_code in RESOLUTION_NAME_CASES:
        lower = text == ascii_lower(text)
        case: Dict[str, Any] = {"input": text}
        if strict_code is None and lower:
            case["expected"] = {"name": text, "mayMatch": ROLES}
        elif lower and loose_form(text):
            assert strict_code is not None
            case["expected"] = {
                "loose": text,
                "refused": strict_code,
                "mayMatch": ["deny", "criticalityAtOrAboveDefault"],
            }
        else:
            case["expected"] = refused("resolutions_invalid", "")
        if "code" not in case["expected"]:
            case["matching"] = [
                {"selector": s, "matches": slow_matches(s, text)} for s in LOOSE_SELECTORS
            ]
        out.append(case)
    return out


# (member, value, expected): addressesUnknown is true or left out; "absent"
# stands for leaving the member out. sharedAddress is no longer a flag
# (round 7 W5): its object form has its own cases below.
FLAG_CASES: List[Tuple[str, Any, Dict[str, Any]]] = [
    ("addressesUnknown", "absent", {"value": False}),
    ("addressesUnknown", True, {"value": True}),
    ("addressesUnknown", False, refused("wrong_type", "")),
    ("addressesUnknown", "true", refused("wrong_type", "")),
    ("addressesUnknown", None, refused("wrong_type", "")),
]

# The shared-address mark of a deny entry's domain selector (round 7 W5,
# round 8 X1 and X16), written by hand: (value, stage, expected).
# expected.value is the canonical mark; lowered and dropped are the hosts
# indexes a builder lowered or dropped as repeats. The canonical addresses
# are checked here with ipaddress.collapse_addresses.
MARK_ADDRESSES = ["203.0.113.10/32"]


def mark(hosts: Any, ports: Any, addresses: Any = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"hosts": hosts, "tcpPorts": ports}
    out["addresses"] = list(MARK_ADDRESSES) if addresses is None else addresses
    return out


def collapsed(prefixes: List[str]) -> List[str]:
    nets = [ipaddress.ip_network(p) for p in prefixes]
    v4 = ipaddress.collapse_addresses([n for n in nets if n.version == 4])
    v6 = ipaddress.collapse_addresses([n for n in nets if n.version == 6])
    return [str(n) for n in list(v4) + list(v6)]


def spread_blocks(n: int) -> List[str]:
    """n /24 blocks that never merge: every other /24 from 10.0.0.0, sorted
    (round 15 F15-13, the 4096-block caps)."""
    out = ["10.%d.%d.0/24" % (i // 128, (i % 128) * 2) for i in range(n)]
    assert len(collapsed(out)) == n
    return out


# Round 15: a list of thousands of blocks is stored as a rule, so the files
# stay small. A case's "generated" items each set the member at "path", an
# RFC 6901 pointer into the case, to "count" prefixes, the i-th (from 0)
# being "first" with its address raised by i * "stride". spread_blocks is
# the rule from 10.0.0.0/24 with stride 512.
GENERATED_NOTE = (
    "generated (round 15): a list of thousands of IPv4 blocks is stored as a rule; each item sets the case "
    "member at path, an RFC 6901 pointer into the case, to count prefixes, the i-th (from 0) being first with "
    "its address raised by i * stride."
)
RULE_FIRST = "10.0.0.0/24"
RULE_STRIDE = 512
RULE_MIN = 1000


def rule_blocks(rule: Dict[str, Any]) -> List[str]:
    net = ipaddress.ip_network(rule["first"])
    base = int(net.network_address)
    return [
        "%s/%d" % (ipaddress.IPv4Address(base + i * rule["stride"]), net.prefixlen)
        for i in range(rule["count"])
    ]


def expand_generated(case: Dict[str, Any]) -> Dict[str, Any]:
    """The case with its generated lists written out, as a runner reads it."""
    out = copy.deepcopy(case)
    for rule in out.pop("generated", []):
        parent, member = rule["path"].rsplit("/", 1)
        node: Any = out
        for part in parent.split("/")[1:]:
            part = part.replace("~1", "/").replace("~0", "~")
            node = node[int(part)] if isinstance(node, list) else node[part]
        node[member.replace("~1", "/").replace("~0", "~")] = rule_blocks(rule)
    return out


def compact(case: Dict[str, Any]) -> Dict[str, Any]:
    """Store each list of RULE_MIN or more blocks that the rule gives as the
    rule, and check that expanding the stored case gives the case back."""
    out = copy.deepcopy(case)
    rules: List[Dict[str, Any]] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key in list(node):
                value = node[key]
                at = path + "/" + key.replace("~", "~0").replace("/", "~1")
                if isinstance(value, list) and len(value) >= RULE_MIN:
                    rule = {
                        "path": at,
                        "first": RULE_FIRST,
                        "stride": RULE_STRIDE,
                        "count": len(value),
                    }
                    if rule_blocks(rule) == value:
                        rules.append(rule)
                        del node[key]
                        continue
                walk(value, at)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, "%s/%d" % (path, i))

    walk(out, "")
    if rules:
        assert "generated" not in case
        out["generated"] = rules
        if expand_generated(out) != case:
            raise SystemExit("a generated list does not expand to its case")
    return out


SHARED_ADDRESS_CASES: List[Tuple[Any, str, Dict[str, Any]]] = [
    (SHARED, "validate", {"value": SHARED, "lowered": [], "dropped": []}),
    (True, "build", refused("wrong_type", "")),
    (False, "build", refused("wrong_type", "")),
    (1, "validate", refused("wrong_type", "")),
    ([SHARED], "build", refused("wrong_type", "")),
    (
        mark(["API.example.com", "a.example.com", "api.example.com"], ["8443", "443", "443"]),
        "build",
        {
            "value": mark(["a.example.com", "api.example.com"], ["443", "8443"]),
            "lowered": [0],
            "dropped": [2],
        },
    ),
    (mark(["API.example.com"], ["443"]), "validate", refused("not_canonical", "/hosts/0")),
    (
        mark(["b.example.com", "a.example.com"], ["443"]),
        "validate",
        refused("not_canonical", "/hosts/0"),
    ),
    (
        mark(["a.example.com", "a.example.com"], ["443"]),
        "validate",
        refused("not_canonical", "/hosts/1"),
    ),
    (mark(["a.example.com"], ["443", "443"]), "validate", refused("not_canonical", "/tcpPorts")),
    (
        mark(["a.example.com"], ["444", "443"]),
        "build",
        {"value": mark(["a.example.com"], ["443-444"]), "lowered": [], "dropped": []},
    ),
    # Round 8 X16: ["443", "444"] and ["443-444"] are one form.
    (mark(["a.example.com"], ["443", "444"]), "validate", refused("not_canonical", "/tcpPorts")),
    (
        mark(["a.example.com"], ["443-444"]),
        "validate",
        {"value": mark(["a.example.com"], ["443-444"]), "lowered": [], "dropped": []},
    ),
    (mark(["a.example.com"], []), "build", refused("selector_form_not_allowed", "/tcpPorts")),
    (mark([], ["443"]), "build", refused("selector_form_not_allowed", "/hosts")),
    (
        {"tcpPorts": ["443"], "addresses": MARK_ADDRESSES},
        "build",
        refused("selector_form_not_allowed", "/hosts"),
    ),
    (
        {"hosts": ["a.example.com"], "addresses": MARK_ADDRESSES},
        "build",
        refused("selector_form_not_allowed", "/tcpPorts"),
    ),
    (
        dict(mark(["a.example.com"], ["443"]), udpPorts=["53"], b=1),
        "build",
        refused("unknown_member", "/b"),
    ),
    (mark("a.example.com", ["443"]), "build", refused("wrong_type", "/hosts")),
    (mark([1], ["443"]), "build", refused("wrong_type", "/hosts/0")),
    (mark(["a.example.com."], ["443"]), "build", refused("host_trailing_dot", "/hosts/0")),
    (mark(["localhost"], ["443"]), "build", refused("host_single_label", "/hosts/0")),
    (mark(["a.example.com"], ["0"]), "build", refused("port_invalid", "/tcpPorts/0")),
    (mark(["a.example.com"], [443]), "build", refused("wrong_type", "/tcpPorts/0")),
    # Round 8 X1: the mark names the shared front end's addresses.
    (
        {"hosts": ["a.example.com"], "tcpPorts": ["443"]},
        "build",
        refused("selector_form_not_allowed", "/addresses"),
    ),
    (
        mark(["a.example.com"], ["443"], []),
        "build",
        refused("selector_form_not_allowed", "/addresses"),
    ),
    (
        mark(["a.example.com"], ["443"], "203.0.113.10/32"),
        "build",
        refused("wrong_type", "/addresses"),
    ),
    (mark(["a.example.com"], ["443"], [7]), "build", refused("wrong_type", "/addresses/0")),
    (
        mark(["a.example.com"], ["443"], ["203.0.113.11/32", "2001:DB8::/48", "203.0.113.10/32"]),
        "build",
        {
            "value": mark(
                ["a.example.com"],
                ["443"],
                collapsed(["203.0.113.11/32", "2001:db8::/48", "203.0.113.10/32"]),
            ),
            "lowered": [],
            "dropped": [],
        },
    ),
    (
        mark(["a.example.com"], ["443"], ["203.0.113.10/32", "203.0.113.11/32"]),
        "validate",
        refused("not_canonical", "/addresses"),
    ),
    # Round 15 F15-13 (conformance L9): 4096 blocks after merging.
    (
        mark(["a.example.com"], ["443"], spread_blocks(4097)),
        "build",
        refused("list_too_long", "/addresses"),
    ),
    (
        mark(["a.example.com"], ["443"], spread_blocks(4096)),
        "build",
        {
            "value": mark(["a.example.com"], ["443"], collapsed(spread_blocks(4096))),
            "lowered": [],
            "dropped": [],
        },
    ),
]


# (input, family, expected): a prefix or address string read by the address
# rules (made /32 or /128), a name string by the name shorthand in
# targets.assets.
FAMILY_CASES: List[Tuple[str, str, Dict[str, Any]]] = [
    ("203.0.113.0/24", "prefix", {"prefix": "203.0.113.0/24"}),
    ("203.0.113.0/024", "prefix", {"code": "prefix_length_invalid"}),
    ("203.0.113.7", "address", {"prefix": "203.0.113.7/32"}),
    ("2001:DB8::7", "address", {"prefix": "2001:db8::7/128"}),
    ("0300.0.2.1", "address", {"code": "address_ipv4_nonstandard"}),
    ("1.2.3.4.5", "address", {"code": "address_invalid"}),
    ("192.0.2.1:443", "address", {"code": "address_invalid"}),
    ("[2001:db8::1]", "address", {"code": "address_bracketed"}),
    ("example.com:443", "address", {"code": "address_invalid"}),
    # Round 14 F14-19 (conformance L6): a host written with a scheme or a
    # port keeps its family's code (the detail says to write the host alone).
    ("edi.partnerco.example:443", "address", {"code": "address_invalid"}),
    ("https://edi.partnerco.example", "prefix", {"code": "prefix_invalid"}),
    ("0xc0000201", "name", {"code": "host_is_address"}),
    ("app.example.com", "name", {"name": "app.example.com"}),
    ("*.example.com", "name", {"name": "example.com"}),
    ("", "name", {"code": "host_empty"}),
]

KIND_CASES = [
    {"kind": "domain", "expected": {"kind": "domain"}},
    {"kind": "ipRange", "expected": {"kind": "ipRange"}},
    {"kind": "cloudAccount", "expected": refused("kind_not_in_profile", "")},
    {"kind": "cloudResource", "expected": refused("kind_not_in_profile", "")},
    {"kind": "repository", "expected": refused("kind_not_in_profile", "")},
    {"kind": "url", "expected": refused("kind_not_in_profile", "")},
]


def slow_matches(selector: Dict[str, Any], host: str) -> bool:
    anchor = selector["name"].split(".")
    labels = host.split(".")
    if len(labels) < len(anchor):
        return False
    depth = len(labels) - len(anchor)
    if [ascii_lower(x) for x in labels[depth:]] != [ascii_lower(x) for x in anchor]:
        return False
    policy = selector["wildcardPolicy"]
    if policy == "exact_only":
        return depth == 0
    if policy == "single_level":
        return depth == 1
    if policy == "all_subdomains":
        return 1 <= depth <= selector.get("maxDepth", 1 << 30)
    return True


MATCH_SELECTORS = [
    sel("example.com", "single_level"),
    sel("example.com", "exact_only"),
    sel("example.com", "all_subdomains", maxDepth=2),
    sel("payments.example.com", "name_and_subdomains"),
]
MATCH_HOSTS = [
    "example.com",
    "evil-example.com",
    "a.b.example.com.evil",
    "a.b.example.com",
    "a.example.com",
    "A.EXAMPLE.COM",
    "a.b.c.example.com",
    "xexample.com",
    "payments.example.com",
    "db.prod.payments.example.com",
    "payments.example.com.evil",
]


def depth_interval(s: Dict[str, Any]) -> Tuple[int, float]:
    policy = s["wildcardPolicy"]
    if policy == "exact_only":
        return 0, 0
    if policy == "single_level":
        return 1, 1
    if policy == "all_subdomains":
        return 1, s.get("maxDepth", float("inf"))
    return 0, float("inf")


def contains(parent: Dict[str, Any], child: Dict[str, Any]) -> bool:
    """Every name the child matches, the parent matches."""
    if child["name"] != parent["name"] and not child["name"].endswith("." + parent["name"]):
        return False
    d = child["name"].count(".") - parent["name"].count(".")
    p_lo, p_hi = depth_interval(parent)
    c_lo, c_hi = depth_interval(child)
    return c_lo + d >= p_lo and c_hi + d <= p_hi


def services_difference(a: Services, b: Services) -> Services:
    return a[0] and not b[0], a[1] - b[1], a[2] - b[2]


def empty(s: Services) -> bool:
    return not s[0] and not s[1] and not s[2]


SHAPE = ("name", "wildcardPolicy", "maxDepth")
EXTRA = ("approvalReference", "thirdPartyAuthorization")


def reduce_domain_allow(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """3.3.7 written plainly: merge same shapes (refusing a differing
    approvalReference or thirdPartyAuthorization), then keep each selector's
    services that no other, larger selector holds, never reducing one with
    thirdPartyAuthorization."""
    merged: List[Dict[str, Any]] = []
    for i, e in enumerate(entries):
        shape = {k: e[k] for k in SHAPE if k in e}
        same = [m for m in merged if m["shape"] == shape]
        if same:
            m = same[0]
            if any(m["extra"].get(k) != e.get(k) for k in EXTRA):
                return {"code": "duplicate_entry", "path": f"/{i}"}
            m["services"] = union(m["services"], services_from(e["services"]))
            m["sources"].append(i)
        else:
            merged.append(
                {
                    "shape": shape,
                    "extra": {k: e[k] for k in EXTRA if k in e},
                    "services": services_from(e["services"]),
                    "sources": [i],
                }
            )
    merged.sort(
        key=lambda m: (
            m["shape"]["name"],
            m["shape"]["wildcardPolicy"],
            m["shape"].get("maxDepth", -1),
        )
    )
    out, dropped = [], []
    for m in merged:
        kept = m["services"]
        if "thirdPartyAuthorization" not in m["extra"]:
            for other in merged:
                if other is not m and contains(other["shape"], m["shape"]):
                    kept = services_difference(kept, other["services"])
        if empty(kept):
            dropped += m["sources"]
            continue
        entry = dict(m["shape"])
        entry.update(m["extra"])
        entry["services"] = services_json(kept)
        out.append({"entry": entry, "sources": m["sources"], "reduced": kept != m["services"]})
    return {"entries": out, "dropped": sorted(dropped)}


def allow(name: str, policy: str, services: List[Dict[str, Any]], **extra: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"name": name, "wildcardPolicy": policy}
    out.update(extra)
    out["services"] = services
    return out


TPA2 = "sha256:" + "cd" * 32
DOMAIN_ALLOW_INPUTS: List[List[Dict[str, Any]]] = [
    [
        allow("app.example.com", "exact_only", tcp("443")),
        allow("app.example.com", "exact_only", tcp("22")),
    ],
    [
        allow("app.example.com", "exact_only", tcp("22", "443")),
        allow("app.example.com", "exact_only", tcp("443", "8443")),
    ],
    [
        allow("api.example.com", "exact_only", tcp("443"), thirdPartyAuthorization=TPA),
        allow("api.example.com", "exact_only", tcp("443"), thirdPartyAuthorization=TPA2),
    ],
    [
        allow("api.example.com", "exact_only", tcp("443"), thirdPartyAuthorization=TPA),
        allow("api.example.com", "exact_only", tcp("8443")),
    ],
    [
        allow("example.com", "all_subdomains", tcp("443"), maxDepth=3, approvalReference="sow-7"),
        allow("example.com", "all_subdomains", tcp("22"), maxDepth=3, approvalReference="sow-8"),
    ],
    [
        allow("example.com", "single_level", tcp("443")),
        allow("api.example.com", "exact_only", tcp("443"), thirdPartyAuthorization=TPA),
    ],
    [
        allow("example.com", "single_level", tcp("443")),
        allow("a.example.com", "exact_only", tcp("443")),
    ],
    [
        allow("example.com", "single_level", tcp("443")),
        allow("a.example.com", "exact_only", tcp("22", "443")),
    ],
    [
        allow("example.com", "all_subdomains", tcp("443"), maxDepth=3, approvalReference="sow-7"),
        allow("example.com", "all_subdomains", tcp("443"), maxDepth=2, approvalReference="sow-7"),
        allow("example.com", "single_level", tcp("22", "443")),
        allow("example.com", "exact_only", tcp("443")),
        allow("a.b.c.example.com", "exact_only", tcp("443")),
        allow("a.b.c.d.example.com", "exact_only", tcp("443")),
    ],
]


def selectors_doc() -> Dict[str, Any]:
    matching = []
    for s in MATCH_SELECTORS:
        for h in MATCH_HOSTS:
            matching.append({"selector": s, "host": h, "matches": slow_matches(s, h)})
    return {
        "description": "Domain selectors (3.3.2): each selector checked in a role (allow, deny, a criticality entry "
        "below or at or above the default) by a builder or the validator; builder shorthand strings by list; "
        "selector kinds (profile 1 takes domain and ipRange only); and matching, computed here by comparing label "
        "lists. A selector member that is present is passed as present; its value is not checked here. families: which "
        "rule family reads a shorthand string, and the result. domainAllow: the canonical allow domain set (3.3.7), "
        "computed here by a plain merge and an all-pairs containment check. Long names (round 6 V10): below a name "
        "of L bytes at most B = floor((253 - L) / 2) labels fit, computed here. B = 0 refuses every wildcard form "
        "(selector_form_not_allowed). A builder caps a deeper selector and reports the request's form as cappedFrom "
        "(rewrite max_depth_capped): with B = 1 all_subdomains becomes single_level, else maxDepth becomes B. The "
        "validator refuses it as not_canonical, at /wildcardPolicy when a builder would write single_level and at "
        "/maxDepth when it would lower maxDepth. A selector's checks run in one order (round 19 F19-1): the name, "
        "the policy, maxDepth and approval as written, the room rule, third parties, public suffixes, sharedAddress, "
        "then the metadata table; the validator's not_canonical for the room rule comes after all of them. "
        "resolutionNames (round 6 V4): a name in an entry's resolutions is a 3.3.1 name "
        "(written by hand), else the looser matching-only form (computed here: 1 to 253 bytes, labels of 1 to 63 "
        "lower-case letters, digits, '-' or '_') that may match deny and raising criticality entries only, else "
        "resolutions_invalid; matching computed by comparing label lists. flags: addressesUnknown is true or left "
        "out (round 6 L6). sharedAddress (round 7 W5): the object {hosts, tcpPorts} a deny entry's domain selector "
        "may carry, written by hand; true is wrong_type, a missing or empty member selector_form_not_allowed. "
        + GENERATED_NOTE,
        "publicSuffixList": VERSIONS["publicSuffixList"]["version"],
        "cases": SELECTOR_CASES + depth_cases() + order_cases(),
        "shorthand": SHORTHAND_CASES + depth_shorthand(),
        "families": [{"input": t, "family": f, "expected": e} for t, f, e in FAMILY_CASES],
        "domainAllow": [
            {"input": x, "expected": reduce_domain_allow(x)} for x in DOMAIN_ALLOW_INPUTS
        ],
        "kinds": KIND_CASES,
        "matching": matching,
        "resolutionNames": resolution_names(),
        "flags": [
            dict({"member": m, "expected": e}, **({} if v == "absent" else {"value": v}))
            for m, v, e in FLAG_CASES
        ],
        "sharedAddress": [
            compact({"value": v, "stage": st, "expected": e}) for v, st, e in SHARED_ADDRESS_CASES
        ],
    }


# -----------------------------------------------------------------------------
# Addresses (3.3.3)
# -----------------------------------------------------------------------------


def canonical_v6(value: int) -> str:
    """RFC 5952 text, always in hex (Python writes IPv4-mapped addresses dotted)."""
    groups = [(value >> (112 - 16 * i)) & 0xFFFF for i in range(8)]
    best_at, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_len and j - i >= 2:
                best_at, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_at < 0:
        return ":".join(f"{g:x}" for g in groups)
    head = ":".join(f"{g:x}" for g in groups[:best_at])
    tail = ":".join(f"{g:x}" for g in groups[best_at + best_len :])
    return head + "::" + tail


def canonical_address(text: str) -> str:
    a = ipaddress.ip_address(text)
    return str(a) if a.version == 4 else canonical_v6(int(a))


def inet_aton(text: str) -> str:
    return socket.inet_ntoa(socket.inet_aton(text))


def v4(value: int) -> str:
    return str(ipaddress.IPv4Address(value & 0xFFFFFFFF))


# (input, nat64 prefixes, code or None). For carrying refusals the embedded
# IPv4 address is computed below.
ADDRESS_CASES: List[Tuple[str, List[str], Optional[str]]] = [
    ("192.0.2.1", [], None),
    ("0.0.0.0", [], None),
    ("255.255.255.255", [], None),
    ("2001:db8::1", [], None),
    ("2001:DB8::1", [], None),
    ("2001:0db8:0000:0000:0000:ff00:0042:8329", [], None),
    ("2001:db8:0:0:1:0:0:1", [], None),
    ("::", [], None),
    ("::1", [], None),
    ("fe80::1", [], None),
    ("2001:db8::192.0.2.1", [], None),
    ("2001:db8::0.0.0.1", [], None),
    ("2001:db8:1:2:3:4:192.0.2.1", [], None),
    ("fe80::10.0.0.1", [], None),
    ("::1.0.0.0", [], "address_embeds_ipv4"),
    ("fd00:ec2::254", [], None),
    ("0300.0.2.1", [], "address_ipv4_nonstandard"),
    ("0xc0.0.2.1", [], "address_ipv4_nonstandard"),
    ("0xc0000201", [], "address_ipv4_nonstandard"),
    ("3221225985", [], "address_ipv4_nonstandard"),
    ("192.0.2.01", [], "address_ipv4_nonstandard"),
    ("192.0.2", [], "address_ipv4_nonstandard"),
    ("127.1", [], "address_ipv4_nonstandard"),
    ("2001:db8::010.0.0.1", [], "address_ipv4_nonstandard"),
    ("192.0.2.256", [], "address_invalid"),
    ("1.2.3.4.5", [], "address_invalid"),
    ("", [], "address_invalid"),
    ("192.0.2.1:443", [], "address_invalid"),
    ("1::2::3", [], "address_invalid"),
    ("12345::", [], "address_invalid"),
    ("fe80::1%eth0", [], "address_zone_id"),
    ("fe80::1%25eth0", [], "address_zone_id"),
    ("[2001:db8::1]", [], "address_bracketed"),
    ("[2001:db8::1]:443", [], "address_bracketed"),
    ("::ffff:192.0.2.1", [], "address_ipv4_mapped"),
    ("::ffff:c000:201", [], "address_ipv4_mapped"),
    ("::192.0.2.1", [], "address_embeds_ipv4"),
    ("::ffff:0:192.0.2.1", [], "address_embeds_ipv4"),
    ("64:ff9b::192.0.2.1", [], "address_embeds_ipv4"),
    ("64:ff9b:1:c000:2:100::", [], "address_embeds_ipv4"),
    ("2002:c000:201::1", [], "address_embeds_ipv4"),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", [], "address_embeds_ipv4"),
    ("2001:db8:64::c633:6407", ["2001:db8:64::/96"], "address_embeds_ipv4"),
    ("2001:db8:64::c633:6407", [], None),
    ("2001:db8:1:2:0:5efe:a14:2", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:300:5efe:a14:2", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:400:5efe:a14:2", [], None),
]


def embedded(text: str, nat64: List[str]) -> str:
    """The IPv4 address a carrying address holds, computed with ipaddress and
    RFC 6052 section 2.2 (byte 8, the u octet, is skipped)."""
    a = ipaddress.IPv6Address(text)
    if a.ipv4_mapped is not None:
        return str(a.ipv4_mapped)
    if a.teredo is not None:
        server, client = a.teredo
        return f"{client} (server {server})"
    if a.sixtofour is not None:
        return str(a.sixtofour)
    b = a.packed
    for p in ["64:ff9b::/96", "64:ff9b:1::/48"] + nat64:
        n = ipaddress.IPv6Network(p)
        if a in n:
            octets = [x for i, x in enumerate(b) if i >= n.prefixlen // 8 and i != 8][:4]
            return ".".join(str(x) for x in octets)
    # The IPv4-compatible and SIIT ranges, and ISATAP identifiers: the low 32 bits.
    return str(ipaddress.IPv4Address(b[12:]))


# (address, forbidden, special classes, metadata endpoint), written by hand.
# Classes nest since round 6 (benchmarking's 2001:2::/48 lies inside
# ietf_protocol's 2001::/23), so an address has a list, in the record's order.
CLASS_CASES: List[Tuple[str, bool, Any, bool]] = [
    ("0.0.0.0", True, None, False),
    ("0.1.2.3", True, None, False),
    ("255.255.255.255", True, None, False),
    ("240.0.0.1", True, None, False),
    ("224.0.0.251", True, None, False),
    ("::", True, None, False),
    ("ff02::1", True, None, False),
    ("10.1.2.3", False, "private_use", False),
    ("172.31.255.255", False, "private_use", False),
    ("172.32.0.0", False, None, False),
    ("192.168.1.1", False, "private_use", False),
    ("100.64.0.1", False, "shared_address", False),
    ("100.100.100.200", False, "shared_address", True),
    # Round 21 F21-2: loopback is forbidden, not a class.
    ("127.0.0.1", True, None, False),
    ("::1", True, None, False),
    ("169.254.169.254", False, "link_local", True),
    ("169.254.170.2", False, "link_local", True),
    ("169.254.170.23", False, "link_local", True),
    ("fe80::1", False, "link_local", False),
    ("192.0.0.9", False, "ietf_protocol", False),
    ("192.88.99.1", False, "relay_anycast", False),
    ("198.18.0.1", False, "benchmarking", False),
    ("2001:2::1", False, ["ietf_protocol", "benchmarking"], False),
    ("2001::1", False, "ietf_protocol", False),
    ("2001:20::1", False, "ietf_protocol", False),
    ("2001:1ff:ffff::1", False, "ietf_protocol", False),
    ("2001:200::1", False, None, False),
    ("fc00::1", False, "unique_local", False),
    ("fd00:ec2::254", False, "unique_local", True),
    ("fd00:ec2::23", False, "unique_local", True),
    ("fec0::1", False, "site_local", False),
    ("100::1", False, "discard_only", False),
    ("100:0:0:1::1", False, "discard_only", False),
    ("100:0:0:2::1", False, None, False),
    ("5f00::1", False, "segment_routing", False),
    ("168.63.129.16", False, None, True),
    ("192.0.2.1", False, None, False),
    ("2001:db8::1", False, None, False),
]


RFC2526_FIRST = 0xFDFF_FFFF_FFFF_FF80
RFC2526_LAST = 0xFDFF_FFFF_FFFF_FFFF


def anycast_kind(text: str) -> Optional[Dict[str, Any]]:
    """V7: the Subnet-Router anycast address (RFC 4291 2.6.1, interface
    identifier all zero) or an RFC 2526 reserved subnet anycast address
    (identifier fdff:ffff:ffff:ff80 to fdff:ffff:ffff:ffff, the anycast ID in
    the low 7 bits). IPv4 has neither."""
    a = ipaddress.ip_address(text)
    if a.version == 4:
        return None
    iid = int(a) & (2**64 - 1)
    if iid == 0:
        return {"kind": "subnetRouter"}
    if RFC2526_FIRST <= iid <= RFC2526_LAST:
        return {"kind": "reserved", "id": iid - RFC2526_FIRST}
    return None


ANYCAST_ADDRESSES = [
    "2001:db8:1:2::",
    "2001:db8:1:2:fdff:ffff:ffff:ff80",
    "2001:db8:1:2:fdff:ffff:ffff:fffe",
    "2001:db8:1:2:fdff:ffff:ffff:ffff",
    "2001:db8:1:2:fdff:ffff:ffff:ff7f",
    "2001:db8:1:2:fe00::",
    "2001:db8:1:2:fdff:ffff:fffe:ffff",
    "2001:db8:1:2::1",
    "2001:db8:1:2:1::",
    "::1",
    "192.0.2.0",
    "0.0.0.0",
]

# (target address, allow prefixes holding its protocol and port). The
# decision layer sees the canonical blocks, after aggregation (3.3.4), so
# each case lists the prefixes as written and the blocks they aggregate to.
ANYCAST_DECISIONS: List[Tuple[str, List[str]]] = [
    ("2001:db8:1:2::", ["2001:db8:1:2::/64"]),
    ("2001:db8:1:2::", []),
    ("2001:db8:1:2::", ["2001:db8:1:2::/127"]),
    ("2001:db8:1:2::", ["2001:db8:1:2::1/128"]),
    ("2001:db8:1:2:fdff:ffff:ffff:fffe", ["2001:db8:1:2::/64"]),
    # Round 7 W1: an allow /128 that names the address no longer lifts the
    # denial. The router anycast address is never a target.
    ("2001:db8:1:2:fdff:ffff:ffff:fffe", ["2001:db8:1:2:fdff:ffff:ffff:fffe/128"]),
    ("2001:db8:1:2::", ["2001:db8:1:2::/128"]),
    ("2001:db8:1:2::1", []),
    ("192.0.2.0", []),
    ("2001:db8:1:2::", ["2001:db8:1:2::/128", "2001:db8:1:2::1/128"]),
    ("2001:db8:1:2::", ["2001:db8::/32", "2001:db8:1:2::/128"]),
    ("2001:db8:1:2::", ["2001:db8:1:2::/128", "2001:db8:1:2::2/128"]),
]


def aggregated(prefixes: List[str]) -> List[str]:
    nets = [ipaddress.ip_network(p) for p in prefixes]
    out: List[str] = []
    for version in (4, 6):
        for n in ipaddress.collapse_addresses([x for x in nets if x.version == version]):
            out.append(
                str(n) if version == 4 else f"{canonical_v6(int(n.network_address))}/{n.prefixlen}"
            )
    return out


def anycast_decision(target: str, blocks: List[str]) -> Dict[str, Any]:
    """Round 7 W1: a router anycast target is always denied, whatever the
    grant allows; the allow blocks are kept in the vector to show that."""
    del blocks
    if anycast_kind(target) is None:
        return {"ok": True}
    return {"code": "address_reserved_anycast"}


# (input, nat64 prefixes, the code the address rules give, or None). In
# resolutions every refusal, not_canonical included, is resolutions_invalid
# (round 6 V8); expected.cause keeps the inner code.
RESOLUTION_ADDRESS_CASES: List[Tuple[str, List[str], Optional[str]]] = [
    ("203.0.113.30", [], None),
    ("2001:db8::1", [], None),
    ("2001:db8:1:2::", [], None),
    ("2001:db8:64::1:c633:6407", ["2001:db8:64::/96"], None),
    ("2001:db8:64::c633:6407", [], None),
    ("2001:db8:64::c633:6407", ["2001:db8:64::/96"], "address_embeds_ipv4"),
    ("::ffff:c000:201", [], "address_ipv4_mapped"),
    ("::c000:201", [], "address_embeds_ipv4"),
    ("::ffff:0:c000:201", [], "address_embeds_ipv4"),
    ("64:ff9b::c000:201", [], "address_embeds_ipv4"),
    ("64:ff9b:1:c000:2:100::", [], "address_embeds_ipv4"),
    ("2002:c000:201::1", [], "address_embeds_ipv4"),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:0:5efe:a14:2", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:200:5efe:a14:2", [], "address_embeds_ipv4"),
    ("2001:DB8::1", [], "not_canonical"),
    ("2001:db8::192.0.2.1", [], "not_canonical"),
    ("::ffff:192.0.2.1", [], "address_ipv4_mapped"),
    ("0300.0.2.1", [], "address_ipv4_nonstandard"),
    ("[2001:db8::1]", [], "address_bracketed"),
    ("", [], "address_invalid"),
]


def resolution_addresses() -> List[Dict[str, Any]]:
    out = []
    for text, nat64, cause in RESOLUTION_ADDRESS_CASES:
        case: Dict[str, Any] = {"input": text, "nat64Prefixes": nat64}
        if cause is None:
            assert canonical_address(text) == text, text
            case["expected"] = {"address": text}
        else:
            if cause == "not_canonical":
                assert canonical_address(text) != text, text
            case["expected"] = {"code": "resolutions_invalid", "path": "", "cause": cause}
        out.append(case)
    return out


def class_list(c: Any) -> List[str]:
    if c is None:
        return []
    return [c] if isinstance(c, str) else list(c)


def addresses_doc() -> Dict[str, Any]:
    out = []
    for text, nat64, code in ADDRESS_CASES:
        case: Dict[str, Any] = {"input": text}
        if nat64:
            case["nat64Prefixes"] = nat64
        if code is None:
            case["expected"] = {"address": canonical_address(text)}
        else:
            expected: Dict[str, Any] = {"code": code}
            if code == "address_ipv4_nonstandard":
                tail = text.rsplit(":", 1)[-1]
                expected["ipv4"] = inet_aton(tail)
            elif code in ("address_ipv4_mapped", "address_embeds_ipv4"):
                expected["ipv4"] = embedded(text, nat64)
            case["expected"] = expected
        out.append(case)
    return {
        "description": "IP addresses (3.3.3), read for a target or an entry under the grant's listed NAT64 prefixes. "
        "expected.address is the canonical text (dotted decimal, or RFC 5952 in hex), computed with Python's "
        "ipaddress module; the validator refuses any other spelling as not_canonical. expected.ipv4 is the IPv4 "
        "address the refusal's detail names: what C's inet_aton reads (computed with socket.inet_aton), or the "
        "address a carrying range holds (computed with ipaddress). classes: for canonical addresses, whether the "
        "address is always forbidden, its special-range classes in the record's order (3.3.5; classes nest) and whether "
        "it is a cloud metadata endpoint (3.3.6), written by hand. The canonical IPv6 text is RFC 5952 section 4 "
        "only: hex groups, never a dotted IPv4 tail (round 6 V9). anycast: whether an address is the Subnet-Router "
        "anycast address (interface identifier all zero) or an RFC 2526 reserved subnet anycast address (identifier "
        "fdff:ffff:ffff:ff80 to fdff:ffff:ffff:ffff, id in the low 7 bits), computed here; anycastDecisions: such a "
        "target is always denied (address_reserved_anycast, a decision reason), whatever the grant allows, an allow "
        "/128 that names it included (round 7 W1); allowBlocks are the allowPrefixes aggregated (RFC 4632, computed "
        "with ipaddress.collapse_addresses) and change nothing. resolutionAddresses: an address in an entry's resolutions; any "
        "refusal of the address rules, not_canonical and carrying ranges included, is resolutions_invalid, with the "
        "inner code as cause (round 6 V8).",
        "cases": out,
        "classes": [
            {"address": a, "forbidden": f, "classes": class_list(c), "metadata": m}
            for a, f, c, m in CLASS_CASES
        ],
        "anycast": [{"address": a, "expected": anycast_kind(a)} for a in ANYCAST_ADDRESSES],
        "anycastDecisions": [
            {
                "target": t,
                "allowPrefixes": b,
                "allowBlocks": aggregated(b),
                "expected": anycast_decision(t, aggregated(b)),
            }
            for t, b in ANYCAST_DECISIONS
        ],
        "resolutionAddresses": resolution_addresses(),
    }


# -----------------------------------------------------------------------------
# Prefixes (3.3.3 to 3.3.5)
# -----------------------------------------------------------------------------


def net(text: str) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(text, strict=True)


def net_key(n: ipaddress._BaseNetwork) -> Tuple[int, int, int]:
    return n.version, int(n.network_address), n.prefixlen


def canonical_prefix(text: str) -> str:
    n = net(text)
    addr = str(n.network_address) if n.version == 4 else canonical_v6(int(n.network_address))
    return f"{addr}/{n.prefixlen}"


def aggregate(entries: List[Tuple[str, Services]]) -> List[Dict[str, Any]]:
    """Every address gets the union of its inputs' services; then each run of
    one value is summarized into CIDR blocks. A plain sweep, written apart
    from the core's."""
    nets = [(net(p), s) for p, s in entries]
    out = []
    for version in (4, 6):
        members = [(n, s) for n, s in nets if n.version == version]
        points = sorted(
            {int(n.network_address) for n, _ in members}
            | {int(n.broadcast_address) + 1 for n, _ in members}
        )
        top = (1 << (32 if version == 4 else 128)) - 1
        runs: List[List[Any]] = []
        for i, lo in enumerate(points):
            if lo > top:
                continue
            hi = points[i + 1] - 1 if i + 1 < len(points) else top
            value: Optional[Services] = None
            for n, s in members:
                if int(n.network_address) <= lo and hi <= int(n.broadcast_address):
                    value = s if value is None else union(value, s)
            if value is None:
                continue
            if runs and runs[-1][1] + 1 == lo and runs[-1][2] == value:
                runs[-1][1] = hi
            else:
                runs.append([lo, hi, value])
        cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        for lo, hi, value in runs:
            for block in ipaddress.summarize_address_range(cls(lo), cls(hi)):
                sources = [k for k, (n, _) in enumerate(nets) if n.overlaps(block)]
                out.append((net_key(block), block, value, sources))
    out.sort(key=lambda x: x[0])
    return [
        {"prefix": canonical_prefix(str(b)), "services": services_json(v), "sources": src}
        for _, b, v, src in out
    ]


AGGREGATION_INPUTS: List[List[Tuple[str, List[Dict[str, Any]]]]] = [
    [("10.0.0.0/8", tcp("443")), ("10.1.0.0/16", tcp("443"))],
    [("10.0.0.0/8", tcp("443")), ("10.1.0.0/16", tcp("22"))],
    [("192.0.2.128/25", tcp("443")), ("192.0.2.0/25", tcp("443"))],
    [("10.0.0.128/25", tcp("443")), ("10.0.0.64/26", tcp("443"))],
    [("10.0.1.0/24", tcp("443")), ("10.0.2.0/24", tcp("443"))],
    [("169.254.169.254/32", tcp("80")), ("169.254.169.255/32", tcp("80"))],
    [("169.254.169.254/31", tcp("80")), ("169.254.169.255/32", tcp("443"))],
    [("0.0.0.0/1", tcp("443")), ("128.0.0.0/1", tcp("443"))],
    [
        ("2001:db8::/48", tcp("443")),
        ("2001:db8:0:1::/64", [{"protocol": "icmp"}]),
        ("192.0.2.0/24", tcp("22")),
    ],
    [
        ("2001:db8::/33", tcp("443")),
        ("2001:db8:8000::/33", tcp("443")),
        ("2001:db8::/32", tcp("443")),
    ],
]

OVERLAP_INPUTS = [
    [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "192.0.2.0/24",
        "10.1.2.0/24",
        "10.0.0.0/8",
        "::/0",
        "2001:db8::/32",
    ],
    ["10.0.0.0/25", "10.0.0.128/25", "10.0.0.0/24"],
    ["10.0.0.0/8", "11.0.0.0/8"],
]

PARSE_CASES: List[Tuple[str, Optional[str]]] = [
    ("203.0.113.0/24", None),
    ("2001:DB8::/32", None),
    ("0.0.0.0/0", None),
    ("::/0", None),
    ("192.0.2.7/32", None),
    ("2001:db8::/127", None),
    ("203.0.113.0", "prefix_invalid"),
    ("203.0.113.0/24/1", "prefix_invalid"),
    ("/24", "address_invalid"),
    ("0300.0.113.0/24", "address_ipv4_nonstandard"),
    ("[2001:db8::]/32", "address_bracketed"),
    ("fe80::%eth0/64", "address_zone_id"),
    ("203.0.113.0/33", "prefix_length_invalid"),
    ("203.0.113.0/024", "prefix_length_invalid"),
    ("203.0.113.0/", "prefix_length_invalid"),
    ("2001:db8::/129", "prefix_length_invalid"),
    ("192.0.2.1/24", "prefix_host_bits_set"),
    ("2001:db8::1/32", "prefix_host_bits_set"),
]

ROLE_CASES: List[Tuple[str, str, List[str], Optional[str]]] = [
    ("2000::/3", "deny", [], None),
    ("2000::/3", "allow", [], "address_embeds_ipv4"),
    ("64:ff9b::/96", "deny", [], "address_embeds_ipv4"),
    ("64:ff9b::/95", "deny", [], None),
    ("::ffff:0:0/96", "deny", [], "address_ipv4_mapped"),
    ("::ffff:c000:200/120", "criticalityBelowDefault", [], "address_ipv4_mapped"),
    ("::ffff:c000:200/120", "criticalityAtOrAboveDefault", [], "address_ipv4_mapped"),
    ("2000::/3", "criticalityAtOrAboveDefault", [], None),
    ("2000::/3", "criticalityBelowDefault", [], "address_embeds_ipv4"),
    ("::/96", "criticalityAtOrAboveDefault", [], None),
    ("2001:db8:1:2::/80", "criticalityAtOrAboveDefault", [], None),
    ("2001:db8:1:2::/80", "criticalityBelowDefault", [], "address_embeds_ipv4"),
    ("2002:c000:201:1::/80", "deny", [], "address_embeds_ipv4"),
    ("2002:c000:201:1::/80", "criticalityAtOrAboveDefault", [], "address_embeds_ipv4"),
    ("2002:c000:201:1::/80", "entryAddresses", [], "address_embeds_ipv4"),
    ("2001:0:4136:e378::/80", "deny", [], "address_embeds_ipv4"),
    ("2001::/23", "deny", [], None),
    ("2001::/23", "allow", [], "address_embeds_ipv4"),
    ("::/96", "deny", [], None),
    ("::/96", "allow", [], "address_embeds_ipv4"),
    ("::1/128", "deny", [], None),
    ("::/127", "allow", [], None),
    ("::2/127", "allow", [], "address_embeds_ipv4"),
    ("2002::/15", "entryAddresses", [], None),
    ("2002::/16", "entryAddresses", [], "address_embeds_ipv4"),
    ("2001:db8::/32", "allow", ["2001:db8:64::/96"], "address_embeds_ipv4"),
    # Round 10 R10-3: the strict-superset exception never covers a listed
    # translator prefix, so a deny block over one is refused.
    ("2001:db8::/32", "deny", ["2001:db8:64::/96"], "address_embeds_ipv4"),
    ("2001:db8::/32", "allow", [], None),
    ("2000::/3", "deny", ["2001:db8:64::/96"], "address_embeds_ipv4"),
    ("2001:db8:65::/48", "deny", ["2001:db8:64::/96"], None),
    # Bypass M2: the client's SIIT-DC prefix inside a denied /64, in each
    # role that keeps strict supersets of the table's ranges.
    ("2001:db8:a:64::/64", "deny", ["2001:db8:a:64::/96"], "address_embeds_ipv4"),
    (
        "2001:db8:a:64::/64",
        "criticalityAtOrAboveDefault",
        ["2001:db8:a:64::/96"],
        "address_embeds_ipv4",
    ),
    ("2001:db8:a:64::/64", "entryAddresses", ["2001:db8:a:64::/96"], "address_embeds_ipv4"),
    ("2001:db8:a:64::/64", "deny", [], None),
    ("2001:db8:1:2:0:5efe::/96", "allow", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:0:5efe::/96", "deny", [], "address_embeds_ipv4"),
    ("2001:db8:1:2::/80", "deny", [], None),
    ("2001:db8:1:2::/80", "allow", [], "address_embeds_ipv4"),
    ("2001:db8:1:2:1::/80", "allow", [], None),
    ("2001:db8:1:2::/64", "allow", [], None),
    ("192.0.2.0/24", "allow", [], None),
]

ALLOW_BLOCK_CASES: List[Tuple[str, List[str], Any]] = [
    ("0.0.0.0/0", [], "address_range_forbidden"),
    ("::/0", [], "address_range_forbidden"),
    ("224.0.0.0/4", [], "address_range_forbidden"),
    ("ff02::/16", [], "address_range_forbidden"),
    ("255.255.255.255/32", [], "address_range_forbidden"),
    # Round 21 F21-2: loopback is forbidden, like 0.0.0.0/8.
    ("127.0.0.0/8", [], "address_range_forbidden"),
    ("::1/128", [], "address_range_forbidden"),
    ("::ffff:0:0/96", [], "address_ipv4_mapped"),
    ("169.254.169.254/32", ["link_local"], "metadata_endpoint_in_scope"),
    ("fd00:ec2::254/128", ["unique_local"], "metadata_endpoint_in_scope"),
    ("100.100.100.200/32", ["shared_address"], "metadata_endpoint_in_scope"),
    ("168.63.129.16/32", [], "metadata_endpoint_in_scope"),
    ("169.254.0.0/16", [], "special_range_unacknowledged"),
    (
        "169.254.0.0/16",
        ["link_local"],
        {"metadataInSelector": True, "acknowledged": ["link_local"]},
    ),
    (
        "169.254.169.254/31",
        ["link_local"],
        {"metadataInSelector": True, "acknowledged": ["link_local"]},
    ),
    ("10.0.0.0/8", ["private_use"], {"metadataInSelector": False, "acknowledged": ["private_use"]}),
    ("192.0.0.0/8", ["ietf_protocol", "relay_anycast"], "special_range_unacknowledged"),
    (
        "192.0.0.0/8",
        ["ietf_protocol", "private_use", "relay_anycast"],
        {
            "metadataInSelector": False,
            "acknowledged": ["private_use", "ietf_protocol", "relay_anycast"],
        },
    ),
    ("192.0.2.0/24", [], {"metadataInSelector": False, "acknowledged": []}),
    ("2001:db8::/32", [], {"metadataInSelector": False, "acknowledged": []}),
    ("3fff::/20", [], {"metadataInSelector": False, "acknowledged": []}),
    ("100::/64", [], "special_range_unacknowledged"),
    ("100:0:0:1::/64", [], "special_range_unacknowledged"),
    ("100::/63", ["discard_only"], {"metadataInSelector": False, "acknowledged": ["discard_only"]}),
    ("2001:20::/28", [], "special_range_unacknowledged"),
    (
        "2001:20::/28",
        ["ietf_protocol"],
        {"metadataInSelector": False, "acknowledged": ["ietf_protocol"]},
    ),
    ("2001:2::/48", ["benchmarking"], "special_range_unacknowledged"),
    (
        "2001:2::/48",
        ["benchmarking", "ietf_protocol"],
        {"metadataInSelector": False, "acknowledged": ["ietf_protocol", "benchmarking"]},
    ),
]


def carve(block: str, nat64: List[str]) -> Optional[List[str]]:
    """Round 10 R10-3: the smallest set of CIDR blocks covering `block` less
    every listed prefix it strictly holds, computed with
    ipaddress.address_exclude, sorted; None when it strictly holds none."""
    b = net(block)
    inside = [
        net(n) for n in nat64 if net(n).version == b.version and net(n).subnet_of(b) and net(n) != b
    ]
    if not inside:
        return None
    pieces = [b]
    for n in inside:
        out = []
        for p in pieces:
            if n.subnet_of(p):
                out.extend(p.address_exclude(n))
            elif not p.overlaps(n):
                out.append(p)
        pieces = out
    return [canonical_prefix(str(p)) for p in sorted(pieces, key=net_key)]


# Round 10 R10-3: the 48 blocks of the bypass M2 /48 and of the university's
# /48 around their listed /96s, computed, never written by hand.
CARVED_A = carve("2001:db8:a::/48", ["2001:db8:a:64::/96"])
CARVED_UNI = carve("2001:db8:5000::/48", ["2001:db8:5000:64::/96"])
assert CARVED_A is not None and len(CARVED_A) == 48
assert CARVED_UNI is not None and len(CARVED_UNI) == 48

# Round 6 L1: the ISATAP test reads the union of all allow blocks, ignoring
# services; the other checks stay per block. Round 10 R10-3: the union holds
# the listed translator prefixes too. (blocks, acknowledged, expected: a
# refusal with the index of the first refused block, or ok; the listed
# translator prefixes.)
ALLOW_BLOCK_SETS: List[Tuple[List[str], List[str], Dict[str, Any]]] = [
    (["2001:db8:1:2::/65"], [], refused("address_embeds_ipv4", "/0")),
    (["2001:db8:1:2::/65", "2001:db8:1:2:8000::/65"], [], {"ok": True}),
    (["2001:db8:1:2:8000::/65", "2001:db8:1:2::/65"], [], {"ok": True}),
    (
        [
            "2001:db8:1:2::/66",
            "2001:db8:1:2:4000::/66",
            "2001:db8:1:2:8000::/66",
            "2001:db8:1:2:c000::/66",
        ],
        [],
        {"ok": True},
    ),
    (["2001:db8:1:2::/66", "2001:db8:1:2:8000::/65"], [], refused("address_embeds_ipv4", "/0")),
    (["2001:db8:1:3::/64", "2001:db8:1:2::/80"], [], refused("address_embeds_ipv4", "/1")),
    (["2001:db8:1:2::/64", "2001:db8:1:2::/80"], [], {"ok": True}),
    (
        ["2001:db8:1:2:100::/81", "2001:db8:1:2:100:8000::/81"],
        [],
        refused("address_embeds_ipv4", "/0"),
    ),
    (["2001:db8:1:2:400::/80", "2001:db8:1:2:400:8000::/81"], [], {"ok": True}),
    (["192.0.2.0/24", "10.0.0.0/8"], [], refused("special_range_unacknowledged", "/1")),
    (
        ["169.254.169.254/32", "169.254.169.255/32"],
        ["link_local"],
        refused("metadata_endpoint_in_scope", "/0"),
    ),
    ([], [], {"ok": True}),
]

# Round 10 R10-3: allow block sets read with listed translator prefixes.
ALLOW_BLOCK_SETS_LISTED: List[Tuple[List[str], List[str], Dict[str, Any], List[str]]] = [
    (CARVED_A, [], {"ok": True}, ["2001:db8:a:64::/96"]),
    (CARVED_UNI, [], {"ok": True}, ["2001:db8:5000:64::/96"]),
    (CARVED_UNI, [], refused("address_embeds_ipv4", "/17"), []),
    (
        ["2001:db8:5000:64::/96"],
        [],
        refused("address_embeds_ipv4", "/0"),
        ["2001:db8:5000:64::/96"],
    ),
    (
        ["2001:db8:5000:64::/112"],
        [],
        refused("address_embeds_ipv4", "/0"),
        ["2001:db8:5000:64::/96"],
    ),
]


# Round 11 F11-5 (canon R11-1): each written allow block is carved before
# the union by services. carve_first() carves every written block, then
# aggregate() unions the services; with no listed prefix it gives the cover
# before any carve. R2: the /48 on TCP 443 and a host on TCP 22 in the listed
# /96's sibling. The /64 case: a listed /64 and a host in its sibling /64.
def carve_first(written: List[Tuple[str, List[Dict[str, Any]]]], listed: List[str]) -> List[str]:
    entries: List[Tuple[str, Services]] = []
    for block, svc in written:
        pieces = carve(block, listed)
        for piece in pieces if pieces is not None else [canonical_prefix(block)]:
            entries.append((piece, services_from(svc)))
    return [b["prefix"] for b in aggregate(entries)]


R11_R2 = [("2001:db8:a::/48", tcp("443")), ("2001:db8:a:64:0:1:0:5/128", tcp("22"))]
R11_64 = [("2001:db8:a::/48", tcp("443")), ("2001:db8:a:65::10/128", tcp("22"))]
R11_R2_CARVED = carve_first(R11_R2, ["2001:db8:a:64::/96"])
R11_R2_UNCARVED = carve_first(R11_R2, [])
R11_64_CARVED = carve_first(R11_64, ["2001:db8:a:64::/64"])
assert len(R11_R2_CARVED) == 80 and len(R11_R2_UNCARVED) == 81 and len(R11_64_CARVED) == 80
ALLOW_BLOCK_SETS_LISTED += [
    (R11_R2_CARVED, [], {"ok": True}, ["2001:db8:a:64::/96"]),
    (
        R11_R2_UNCARVED,
        [],
        refused("address_embeds_ipv4", f"/{R11_R2_UNCARVED.index('2001:db8:a:64::/96')}"),
        ["2001:db8:a:64::/96"],
    ),
    (R11_64_CARVED, [], {"ok": True}, ["2001:db8:a:64::/64"]),
]

# Round 11 F11-5 (canon R11-2): an allow selector, as written, inside or
# equal to a listed prefix, or covered whole by listed prefixes side by side,
# is refused; the expectation is computed with ipaddress.
WRITTEN_ALLOW_CASES: List[Tuple[str, List[str]]] = [
    ("2001:db8:a::/48", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/96", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/112", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64:0:1::/96", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/95", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/95", ["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"]),
    ("2001:db8:a:64::/94", ["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"]),
    ("2001:db8:a:64::/64", ["2001:db8:a:64::/64"]),
    ("2001:db8:a:65::10/128", ["2001:db8:a:64::/64"]),
    ("192.0.2.0/24", ["2001:db8:a:64::/96"]),
    ("2001:db8:a::/48", []),
]


def written_allow_expected(block: str, listed: List[str]) -> Dict[str, Any]:
    b = net(block)
    inside = any(b.version == net(n).version and b.subnet_of(net(n)) for n in listed)
    pieces = carve(block, listed)
    if inside or pieces == []:
        return {"code": "address_embeds_ipv4"}
    return {"ok": True}


# Round 10 R10-3: carves, (block, listed prefixes). The expected pieces are
# computed by carve() above.
CARVE_CASES: List[Tuple[str, List[str]]] = [
    ("2001:db8:a::/48", ["2001:db8:a:64::/96"]),
    ("2001:db8:5000::/48", ["2001:db8:5000:64::/96"]),
    ("2001:db8::/32", ["2001:db8:64::/96"]),
    ("2001:db8:a:64::/64", ["2001:db8:a:64::/96"]),
    ("2000::/3", ["2001:db8:64::/96"]),
    ("2001:db8::/32", ["2001:db8::/96", "2001:db8:ffff:ffff:ffff:ffff::/96"]),
    ("2001:db8:a:64::/96", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/112", ["2001:db8:a:64::/96"]),
    ("2001:db8:b::/48", ["2001:db8:a:64::/96"]),
    ("192.0.2.0/24", ["2001:db8:a:64::/96"]),
    # Round 11 F11-5: the /48 around a listed /64 (16 pieces), the /95
    # around one /96 (its sibling) and around both (nothing left).
    ("2001:db8:a::/48", ["2001:db8:a:64::/64"]),
    ("2001:db8:a:64::/95", ["2001:db8:a:64::/96"]),
    ("2001:db8:a:64::/95", ["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"]),
]


def isatap_blocks(p: ipaddress.IPv6Network) -> List[ipaddress.IPv6Network]:
    """The ISATAP identifier /96 blocks under the /64s a prefix overlaps (the
    four values of the u and g bits)."""
    base = int(p.network_address) & ~(2**64 - 1)
    return [
        ipaddress.IPv6Network(((base | (high << 48) | (0x5EFE << 32)), 96))
        for high in (0x0000, 0x0100, 0x0200, 0x0300)
    ]


def isatap_check(blocks: List[str], nat64: Optional[List[str]] = None) -> Optional[int]:
    """The index of the first block whose union block (RFC 4632, services
    ignored) is longer than /64 and overlaps an ISATAP identifier block,
    computed with ipaddress.collapse_addresses. The union holds the listed
    translator prefixes too (round 10 R10-3). Used to check the hand-written
    expectations above."""
    nets = [ipaddress.ip_network(b) for b in blocks]
    v6 = [n for n in nets if n.version == 6] + [ipaddress.ip_network(n) for n in (nat64 or [])]
    union = list(ipaddress.collapse_addresses(v6))
    for i, n in enumerate(nets):
        if n.version != 6:
            continue
        holder = next(u for u in union if n.subnet_of(u))
        if holder.prefixlen > 64 and any(n.overlaps(x) for x in isatap_blocks(holder)):
            return i
    return None


NAT64_CASES: List[Tuple[Any, Dict[str, Any]]] = [
    ("none", {"prefixes": [], "dropped": []}),
    (["2001:db8:64::/96"], {"prefixes": ["2001:db8:64::/96"], "dropped": []}),
    (["2001:db8:64::/96", "2001:db8::/32"], {"prefixes": ["2001:db8::/32"], "dropped": [0]}),
    (
        ["2001:db9::/32", "2001:db8::/32", "2001:db8::/32"],
        {"prefixes": ["2001:db8::/32", "2001:db9::/32"], "dropped": [2]},
    ),
    (["192.0.2.0/24"], refused("nat64_prefix_invalid", "/0")),
    # Round 10 R10-3: a prefix equal to a table range is dropped, and with
    # nothing left the list is "none" (no prefixes). A sub-prefix of the
    # local-use /48 is still refused.
    (["2001:db8::/32", "64:ff9b::/96"], {"prefixes": ["2001:db8::/32"], "dropped": [1]}),
    (["64:ff9b::/96"], {"prefixes": [], "dropped": [0]}),
    (["64:ff9b:1::/48"], {"prefixes": [], "dropped": [0]}),
    (
        ["64:ff9b:1::/48", "64:ff9b::/96", "2001:db8::/32"],
        {"prefixes": ["2001:db8::/32"], "dropped": [0, 1]},
    ),
    (["64:ff9b:1:5::/96"], refused("nat64_prefix_invalid", "/0")),
    (["64:ff9b::/64"], refused("nat64_prefix_invalid", "/0")),
    (["2001:db8::/33"], refused("nat64_prefix_invalid", "/0")),
    (["2001:db8::1/96"], refused("prefix_host_bits_set", "/0")),
    (["2001:db8:1:2:0:5efe::/96"], refused("nat64_prefix_invalid", "/0")),
    ([], refused("missing_nat64_prefixes", "")),
    ("None", refused("nat64_prefix_invalid", "")),
]

ENTRY_ADDRESS_CASES: List[Tuple[List[str], List[str], Dict[str, Any]]] = [
    (["192.0.2.128/25", "192.0.2.0/25"], [], {"blocks": ["192.0.2.0/24"], "changed": True}),
    (
        ["192.0.2.0/24", "2001:db8::/32"],
        [],
        {"blocks": ["192.0.2.0/24", "2001:db8::/32"], "changed": False},
    ),
    (["2002::/16", "2003::/16"], [], {"blocks": ["2002::/15"], "changed": True}),
    (["2002:8000::/17", "2002::/17"], [], refused("address_embeds_ipv4", "/0")),
    (["2000::/3"], [], {"blocks": ["2000::/3"], "changed": False}),
    (["2001:db8:64::/96"], ["2001:db8:64::/96"], refused("address_embeds_ipv4", "/0")),
    # Round 10 R10-3: an entry's addresses block that holds a listed prefix.
    (["2001:db8:a:64::/64"], ["2001:db8:a:64::/96"], refused("address_embeds_ipv4", "/0")),
    (["192.0.2.0/24", "2001:db8::/32"], ["2001:db8:64::/96"], refused("address_embeds_ipv4", "/1")),
    ([], [], refused("missing_entry_addresses", "")),
    (["192.0.2.0/24", "192.0.2.1/24"], [], refused("prefix_host_bits_set", "/1")),
    # Round 15 F15-13 (conformance L9): 4096 blocks after merging.
    (spread_blocks(4096), [], {"blocks": collapsed(spread_blocks(4096)), "changed": False}),
    (spread_blocks(4097), [], refused("list_too_long", "")),
]


CONTAINS_INPUTS: List[Tuple[str, List[str]]] = [
    ("192.0.2.0/30", ["192.0.2.0", "192.0.2.3", "192.0.2.4", "192.0.1.255"]),
    ("192.0.2.0/31", ["192.0.2.0", "192.0.2.1", "192.0.2.2"]),
    ("192.0.2.7/32", ["192.0.2.7", "192.0.2.6"]),
    ("2001:db8::/127", ["2001:db8::", "2001:db8::1", "2001:db8::2"]),
    ("0.0.0.0/0", ["255.255.255.255", "::"]),
    ("10.0.0.0/8", ["::ffff:a00:1", "10.255.255.255"]),
]


def prefixes_doc() -> Dict[str, Any]:
    parse = []
    for text, code in PARSE_CASES:
        parse.append(
            {
                "input": text,
                "expected": {"prefix": canonical_prefix(text)} if code is None else {"code": code},
            }
        )
    roles = []
    for p, role, nat64, code in ROLE_CASES:
        roles.append(
            {
                "prefix": p,
                "role": role,
                "nat64Prefixes": nat64,
                "expected": {"ok": True} if code is None else {"code": code},
            }
        )
    blocks = []
    for p, ack, expected in ALLOW_BLOCK_CASES:
        blocks.append(
            {
                "prefix": p,
                "acknowledgedRanges": ack,
                "expected": {"code": expected}
                if isinstance(expected, str)
                else {"notes": expected},
            }
        )
    aggregation = []
    for entries in AGGREGATION_INPUTS:
        parsed = [(p, services_from(s)) for p, s in entries]
        aggregation.append({"input": [[p, s] for p, s in entries], "expected": aggregate(parsed)})
    overlaps = []
    for items in OVERLAP_INPUTS:
        nets = [net(x) for x in items]
        pairs = [
            [i, j]
            for i in range(len(nets))
            for j in range(i + 1, len(nets))
            if nets[i].version == nets[j].version and nets[i].overlaps(nets[j])
        ]
        overlaps.append({"input": items, "pairs": pairs})
    contains_cases = []
    for p, addresses in CONTAINS_INPUTS:
        n = net(p)
        for a in addresses:
            ip = ipaddress.ip_address(a)
            contains_cases.append(
                {"prefix": p, "address": a, "contains": ip.version == n.version and ip in n}
            )
    sets = []
    for blocks_in, ack, expected in ALLOW_BLOCK_SETS:
        first = isatap_check(blocks_in)
        if expected.get("code") == "address_embeds_ipv4":
            assert expected["path"] == f"/{first}", (blocks_in, first)
        elif "ok" in expected:
            assert first is None, blocks_in
        sets.append(
            {
                "prefixes": blocks_in,
                "acknowledgedRanges": ack,
                "nat64Prefixes": [],
                "expected": expected,
            }
        )
    for blocks_in, ack, expected, listed in ALLOW_BLOCK_SETS_LISTED:
        first = isatap_check(blocks_in, listed)
        inside = any(
            net(b).subnet_of(net(n))
            for b in blocks_in
            for n in listed
            if net(b).version == net(n).version
        )
        if expected.get("code") == "address_embeds_ipv4" and not inside:
            assert expected["path"] == f"/{first}", (blocks_in, first)
        elif "ok" in expected:
            assert first is None and not inside, blocks_in
        sets.append(
            {
                "prefixes": blocks_in,
                "acknowledgedRanges": ack,
                "nat64Prefixes": listed,
                "expected": expected,
            }
        )
    carves = []
    for block, listed in CARVE_CASES:
        pieces = carve(block, listed)
        if pieces is not None:
            # The pieces never overlap a listed prefix, never touch as
            # siblings, and with the carved prefixes give the block back.
            back = list(
                ipaddress.collapse_addresses(
                    [net(x) for x in pieces]
                    + [net(n) for n in listed if net(n).subnet_of(net(block))]
                )
            )
            assert back == [net(block)], (block, back)
            assert sorted(ipaddress.collapse_addresses([net(x) for x in pieces]), key=net_key) == [
                net(x) for x in pieces
            ], block
            assert all(not net(x).overlaps(net(n)) for x in pieces for n in listed)
        carves.append(
            {
                "prefix": block,
                "nat64Prefixes": listed,
                "expected": None if pieces is None else {"pieces": pieces, "count": len(pieces)},
            }
        )
    written_allow = [
        {
            "prefix": block,
            "nat64Prefixes": listed,
            "expected": written_allow_expected(block, listed),
        }
        for block, listed in WRITTEN_ALLOW_CASES
    ]
    nat64 = [{"input": v, "expected": e} for v, e in NAT64_CASES]
    entry = [
        compact({"input": v, "nat64Prefixes": n, "expected": e}) for v, n, e in ENTRY_ADDRESS_CASES
    ]
    return {
        "description": "Prefixes (3.3.3 to 3.3.5). parse: the prefix grammar, expected.prefix the canonical text. "
        "roles: the carrying-range rule for a prefix in a role (allow, deny, criticalityBelowDefault, "
        "criticalityAtOrAboveDefault, entryAddresses) under the grant's listed NAT64 prefixes; deny, raising "
        "criticality and entry prefixes may hold a carrying range only when every carrying range they overlap lies "
        "strictly inside them (round 6 L2). allowBlocks: the allow-prefix checks in order, with the report notes. "
        "allowBlockSets: the same checks for all of a grant's allow blocks, where the ISATAP test reads their union "
        "with services ignored (round 6 L1); the expectations are written by hand and the ISATAP ones checked here "
        "with ipaddress.collapse_addresses. "
        "aggregation: allow blocks with services aggregated by service set (RFC 4632), computed here by a plain "
        "sweep and ipaddress.summarize_address_range; sources are the inputs that share an address with a block. "
        "overlaps: pairs of inputs that share an address. contains: whether a prefix holds an address, computed with "
        "ipaddress. nat64Lists: the targets.nat64Prefixes member; a prefix equal to a table range is dropped "
        "(round 10 R10-3). "
        "entryAddresses: an entry's addresses, aggregated and then checked. "
        "carves: an allow block less the listed translator prefixes it strictly holds (round 10 R10-3), "
        "computed here with ipaddress.address_exclude; null when it holds none. allowBlockSets lists the "
        "translator prefixes in nat64Prefixes, and their ISATAP test reads the union with them. "
        "writtenAllowBlocks: an allow selector as the request writes it, refused when it lies inside or equals a "
        "listed translator prefix, or listed prefixes side by side cover it whole (round 11 F11-5); computed "
        "here with ipaddress. " + GENERATED_NOTE,
        "parse": parse,
        "roles": roles,
        "allowBlocks": blocks,
        "allowBlockSets": sets,
        "aggregation": aggregation,
        "overlaps": overlaps,
        "contains": contains_cases,
        "nat64Lists": nat64,
        "entryAddresses": entry,
        "carves": carves,
        "writtenAllowBlocks": written_allow,
    }


# -----------------------------------------------------------------------------
# Services (3.3.7, 3.3.8)
# -----------------------------------------------------------------------------

SERVICE_CASES: List[Tuple[Any, Optional[Tuple[str, str]]]] = [
    (
        [
            {"protocol": "icmp"},
            {"protocol": "tcp", "ports": ["22", "8000-8080"]},
            {"protocol": "udp", "ports": ["53"]},
        ],
        None,
    ),
    (
        [
            {"protocol": "udp", "ports": ["53"]},
            {"protocol": "tcp", "ports": ["8080", "22", "8000-8079"]},
            {"protocol": "icmp"},
            {"protocol": "tcp", "ports": ["443", "23"]},
        ],
        None,
    ),
    ([{"protocol": "tcp", "ports": ["443"]}, {"protocol": "tcp", "ports": ["443"]}], None),
    ([{"protocol": "tcp", "ports": ["1-65535"]}], None),
    ([{"protocol": "tcp", "ports": ["22", "23"]}], None),
    ([], ("missing_services", "")),
    ({"protocol": "tcp"}, ("wrong_type", "")),
    (["tcp"], ("wrong_type", "/0")),
    ([{"protocol": "tcp", "ports": ["443"], "port": 1}], ("unknown_member", "/0/port")),
    # Round 19 F19-6: of two unknown members, the byte-smallest is named,
    # whatever order the input wrote them in (zz is written before aa).
    (
        [{"protocol": "tcp", "ports": ["443"], "zz": 1, "aa": 1}],
        ("unknown_member", "/0/aa"),
    ),
    # Round 9 R9-4: an absent protocol is missing_member.
    ([{"ports": ["443"]}], ("missing_member", "/0/protocol")),
    ([{"protocol": "sctp"}], ("protocol_unknown", "/0/protocol")),
    ([{"protocol": "TCP", "ports": ["443"]}], ("protocol_unknown", "/0/protocol")),
    ([{"protocol": "icmp"}, {"protocol": "tcp"}], ("missing_ports", "/1/ports")),
    ([{"protocol": "udp", "ports": []}], ("missing_ports", "/0/ports")),
    ([{"protocol": "icmp", "ports": ["1"]}], ("ports_not_applicable", "/0/ports")),
    ([{"protocol": "tcp", "ports": "443"}], ("wrong_type", "/0/ports")),
    ([{"protocol": "tcp", "ports": ["443", 22]}], ("wrong_type", "/0/ports/1")),
    ([{"protocol": "tcp", "ports": ["0"]}], ("port_invalid", "/0/ports/0")),
    ([{"protocol": "tcp", "ports": ["65536"]}], ("port_invalid", "/0/ports/0")),
    ([{"protocol": "tcp", "ports": ["08"]}], ("port_invalid", "/0/ports/0")),
    ([{"protocol": "tcp", "ports": ["443-443"]}], ("port_invalid", "/0/ports/0")),
    ([{"protocol": "tcp", "ports": ["10-5"]}], ("port_invalid", "/0/ports/0")),
    (
        [{"protocol": "udp", "ports": [str(2 * i) for i in range(1, 258)]}],
        ("list_too_long", "/0/ports"),
    ),
    ([{"protocol": "udp", "ports": [str(i) for i in range(1, 301)]}], None),
]


def services_doc() -> Dict[str, Any]:
    out = []
    for value, code in SERVICE_CASES:
        if code is None:
            canonical = services_json(services_from(value))
            expected: Dict[str, Any] = {"services": canonical, "changed": canonical != value}
        else:
            expected = {"code": code[0], "path": code[1]}
        out.append({"input": value, "expected": expected})
    return {
        "description": "Services lists (3.3.7, 3.3.8) as a builder reads them. expected.services is the canonical "
        "form, computed here: one entry per protocol in order, ports sorted with overlapping and adjacent ranges "
        "merged. changed says the builder rewrote the input; the validator refuses such an input as not_canonical. "
        "Paths are relative to the list. The 256-range cap counts the canonical form. Of several unknown members "
        "in one entry, the refusal names the first in byte order of the member names, whatever order the input "
        "wrote them in (round 19 F19-6).",
        "cases": out,
    }


def main() -> int:
    recorded = VERSIONS["separators"]["unicodeVersion"]
    if unicodedata.unidata_version != recorded:
        raise SystemExit(
            f"Python's Unicode data is {unicodedata.unidata_version}; versions.json records {recorded}"
        )
    write("names.json", names_doc())
    write("selectors.json", selectors_doc())
    write("addresses.json", addresses_doc())
    write("prefixes.json", prefixes_doc())
    write("services.json", services_doc())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
