#!/usr/bin/env python3
"""
Write the engagement grant's record vectors, test-vectors/engagement-grant/grants.json
(design record docs/engagement/adr/001-engagement-grant.md, 3.1 to 3.6, 3.9,
section 11 and round 7).

    python -I scripts/gen_engagement_grant_vectors.py

Every expected grant is written here by hand, from the record, so the vectors
say what the record intends. What can be computed is computed here without
the core:

- the engagement digest (3.5), with a plain JCS writer (RFC 8785 for the
  float-free, ASCII-keyed values a grant holds) and hashlib;
- the UTC form of every bound, by datetime arithmetic on the written offset;
- U2's split allow blocks, with the ipaddress module;
- did:key identifiers and eddsa-jcs-2022 proofs, with the `cryptography`
  package's Ed25519 and a short base58 encoder.

The keys come from fixed seeds, SHA-256 of "vouch-engagement-grant-vector:"
and a name, so a rerun gives no diff. The core's unit tests
(core/vouch-core/src/engagement/record/vectors.rs) check that the core builds
every request to the grant written here, refuses every refusal with its code
and path, reaches every digest, and makes and checks every proof the same way.

Standard library plus `cryptography`.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-vectors/engagement-grant"
VERSIONS = json.loads((OUT / "versions.json").read_text(encoding="utf-8"))
TIME_VERSIONS = json.loads((OUT / "time/versions.json").read_text(encoding="utf-8"))

P = "/credentialSubject/engagement"
PROFILE = "vouch-engagement-grant/1"
CONTEXTS = [
    "https://www.w3.org/ns/credentials/v2",
    "https://vouch-protocol.com/contexts/v1",
    "https://vouch-protocol.com/contexts/engagement/v1",
]
TYPES = ["VerifiableCredential", "VouchEngagementGrant"]
DATA_VERSIONS = {
    "timeZone": TIME_VERSIONS["timeZone"],
    "publicSuffixList": VERSIONS["publicSuffixList"]["version"],
    "cloudMetadata": VERSIONS["cloudMetadata"]["version"],
}
CREATED = "2027-03-01T00:00:00Z"
NOW = "2027-03-02T00:00:00Z"

Json = Any

# -----------------------------------------------------------------------------
# JCS, digests, base58, keys and proofs
# -----------------------------------------------------------------------------


def _check_jcs_safe(value: Json, path: str = "") -> None:
    """The plain writer below is RFC 8785 only for values with no floats,
    integers inside 2^53, and ASCII member names: refuse anything else."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        assert -(2**53) < value < 2**53, path
        return
    if isinstance(value, list):
        for i, v in enumerate(value):
            _check_jcs_safe(v, f"{path}/{i}")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            assert isinstance(k, str) and k.isascii(), f"{path}/{k}"
            _check_jcs_safe(v, f"{path}/{k}")
        return
    raise AssertionError(f"{path}: {type(value).__name__} is not JCS-safe here")


def jcs(value: Json) -> bytes:
    _check_jcs_safe(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def multihash_text(data: bytes) -> str:
    raw = b"\x12\x20" + hashlib.sha256(data).digest()
    return "u" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def digest_of_text(text: str) -> str:
    return multihash_text(text.encode("utf-8"))


def engagement_digest(grant: Json) -> str:
    content = {k: v for k, v in grant.items() if k != "proof"}
    return multihash_text(jcs(content))


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


class Key:
    def __init__(self, name: str) -> None:
        self.seed = hashlib.sha256(f"vouch-engagement-grant-vector:{name}".encode()).digest()
        self.private = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.did = "did:key:z" + b58(b"\xed\x01" + self.public)
        self.vm = f"{self.did}#{self.did[len('did:key:'):]}"

    def to_json(self) -> Json:
        return {
            "seedHex": self.seed.hex(),
            "publicKeyHex": self.public.hex(),
            "did": self.did,
            "verificationMethod": self.vm,
        }


CLIENT = Key("client")
OPERATOR = Key("operator")


def sign(grant: Json, key: Key, vm: str, created: Optional[str]) -> Json:
    """An eddsa-jcs-2022 proof: SHA-256 of the JCS proof configuration (the
    proof without proofValue, with the document's @context), joined with
    SHA-256 of the JCS document without its proof, signed with Ed25519."""
    document = {k: v for k, v in grant.items() if k != "proof"}
    proof: Dict[str, Json] = {
        "@context": document["@context"],
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
    }
    if created is not None:
        proof["created"] = created
    proof["verificationMethod"] = vm
    proof["proofPurpose"] = "assertionMethod"
    signing_input = hashlib.sha256(jcs(proof)).digest() + hashlib.sha256(jcs(document)).digest()
    proof["proofValue"] = "z" + b58(key.private.sign(signing_input))
    signed = copy.deepcopy(document)
    signed["proof"] = proof
    return signed


# -----------------------------------------------------------------------------
# Small helpers
# -----------------------------------------------------------------------------


def utc(text: str) -> str:
    """The UTC form of an RFC 3339 time written with a numeric offset."""
    t = datetime.fromisoformat(text)
    assert t.utcoffset() is not None, text
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_instants(text: str, zone: str) -> List[datetime]:
    """Every UTC instant a local time with no offset names in a zone: one,
    two (the zone repeats it) or none (the zone skips it)."""
    naive = datetime.fromisoformat(text)
    assert naive.tzinfo is None, text
    out = []
    for fold in (0, 1):
        t = naive.replace(tzinfo=ZoneInfo(zone), fold=fold)
        u = t.astimezone(timezone.utc)
        # A skipped time does not round-trip to the same wall clock.
        if u.astimezone(ZoneInfo(zone)).replace(tzinfo=None) == naive and u not in out:
            out.append(u)
    return out


def local_utc(text: str, zone: str) -> str:
    """The UTC form of a local time the zone names exactly once."""
    found = local_instants(text, zone)
    assert len(found) == 1, (text, zone, found)
    return found[0].strftime("%Y-%m-%dT%H:%M:%SZ")


def zone_offsets(zone: str, start: str, end: str) -> List[Json]:
    """window.offsets: the zone's offset at start and at each change before
    end, found to the second."""
    tz = ZoneInfo(zone)

    def offset_at(t: datetime) -> timedelta:
        off = t.astimezone(tz).utcoffset()
        assert off is not None
        return off

    def text(off: timedelta) -> str:
        total = int(off.total_seconds())
        sign = "-" if total < 0 else "+"
        h, m = divmod(abs(total) // 60, 60)
        return f"{sign}{h:02}:{m:02}"

    a = datetime.fromisoformat(start.replace("Z", "+00:00"))
    b = datetime.fromisoformat(end.replace("Z", "+00:00"))
    out = [{"from": utc(start.replace("Z", "+00:00")), "offset": text(offset_at(a))}]
    t = a
    while t < b:
        n = min(t + timedelta(hours=1), b)
        if offset_at(n) != offset_at(t):
            lo, hi = t, n
            while hi - lo > timedelta(seconds=1):
                mid = lo + (hi - lo) / 2
                mid = mid.replace(microsecond=0)
                if offset_at(mid) == offset_at(lo):
                    lo = mid
                else:
                    hi = mid
            if hi < b:
                out.append({"from": hi.strftime("%Y-%m-%dT%H:%M:%SZ"), "offset": text(offset_at(hi))})
        t = n
    return out


def tcp(*ports: str) -> Json:
    return [{"protocol": "tcp", "ports": list(ports)}]


def domain(name: str, policy: str, **extra: Json) -> Json:
    d: Dict[str, Json] = {"kind": "domain", "name": name, "wildcardPolicy": policy}
    d.update(extra)
    return d


def ip_range(prefix: str, **extra: Json) -> Json:
    d: Dict[str, Json] = {"kind": "ipRange", "prefix": prefix}
    d.update(extra)
    return d


def ptr_get(doc: Json, pointer: str) -> Json:
    cur = doc
    for part in pointer.split("/")[1:]:
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def ptr_set(doc: Json, pointer: str, value: Json) -> Json:
    out = copy.deepcopy(doc)
    parent_ptr, _, last = pointer.rpartition("/")
    parent = ptr_get(out, parent_ptr) if parent_ptr else out
    if isinstance(parent, list):
        i = int(last)
        if i == len(parent):
            parent.append(value)
        else:
            parent[i] = value
    else:
        parent[last] = value
    return out


def ptr_remove(doc: Json, pointer: str) -> Json:
    out = copy.deepcopy(doc)
    parent_ptr, _, last = pointer.rpartition("/")
    parent = ptr_get(out, parent_ptr) if parent_ptr else out
    if isinstance(parent, list):
        del parent[int(last)]
    else:
        del parent[last]
    return out


NONE_IN_SCOPE = {
    "control_system": "none_in_scope",
    "critical_infrastructure": "none_in_scope",
    "financial_transaction": "none_in_scope",
    "identity_provider": "none_in_scope",
    "pii_phi_datastore": "none_in_scope",
    "production_database": "none_in_scope",
}
TIMEOUTS = {"lowRisk": "deny", "mediumRisk": "deny", "highRisk": "deny", "criticalRisk": "deny"}
# Round 9 R9-6: what a builder fills where a request gives no level.
PAUSE_ALL = {level: "pause_and_escalate" for level in TIMEOUTS}
# U1's shared-address mark (round 7 W5, round 8 X1): the IdP's front end
# also serves api.example.com on TCP 443, at 203.0.113.10.
MARK = {"hosts": ["api.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32"]}

# -----------------------------------------------------------------------------
# The usability grants (section 11), as requests and as the record's grants
# -----------------------------------------------------------------------------


def u1_request() -> Json:
    return {
        "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": CLIENT.did,
        "validFrom": "2027-03-08T09:00:00-05:00",
        "validUntil": "2027-03-19T17:00:00-04:00",
        "credentialSubject": {
            "id": OPERATOR.did,
            "engagement": {
                "engagementId": "eng-2027-001",
                "roeVersion": 1,
                "engagementModel": "one_time",
                "authorization": {"customer": "Example Corp", "approvalReference": "SOW #31"},
                "window": {
                    "timeZone": "America/New_York",
                    "start": "2027-03-08T09:00:00-05:00",
                    "end": "2027-03-19T17:00:00-04:00",
                    "weekly": [
                        {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}
                    ],
                },
                "targets": {
                    "assets": [
                        domain("app.example.com", "exact_only", services=tcp("80", "443")),
                        domain("api.example.com", "exact_only", services=tcp("443")),
                    ],
                    "nat64Prefixes": "none",
                },
                "hardDeny": [
                    {
                        "target": domain(
                            "idp.example.com",
                            "name_and_subdomains",
                            sharedAddress=dict(MARK),
                        ),
                        "reason": "identity provider",
                        "categories": ["identity_provider", "critical_infrastructure"],
                        "addresses": ["203.0.113.10/32"],
                    },
                    {
                        "target": "db.example.com",
                        "reason": "customer database",
                        "categories": ["production_database", "pii_phi_datastore"],
                        "addresses": ["203.0.113.30/32"],
                    },
                ],
                "hardDenyCategories": {
                    "control_system": "none_in_scope",
                    "critical_infrastructure": "listed",
                    "financial_transaction": "none_in_scope",
                    "identity_provider": "listed",
                    "pii_phi_datastore": "listed",
                    "production_database": "listed",
                },
                "assetCriticality": {"default": "production"},
                "actions": {
                    "allowed": [
                        "passive_reconnaissance",
                        "bounded_exploitation_attempts",
                        "authenticated_read_only_checks",
                    ],
                    "prohibited": ["destructive_testing"],
                    "classes": {
                        "exploitation": ["bounded_exploitation_attempts"],
                        "dataModification": [],
                        "denialOfService": [],
                        "noImpact": ["passive_reconnaissance", "authenticated_read_only_checks"],
                    },
                },
                "autonomyLevel": "L2",
                "rateLimits": {"perTargetRps": 10, "globalRps": 50},
                "escalation": {
                    "contacts": [{"role": "escalation", "contact": "soc@example.com"}],
                    "timeoutBehavior": dict(TIMEOUTS),
                },
            },
        },
    }


def envelope(request: Json, engagement: Json) -> Json:
    """The grant's envelope around a hand-written body: fixed @context and
    type, the profile, UTC validity bounds."""
    return {
        "@context": CONTEXTS,
        "type": TYPES,
        "id": request["id"],
        "issuer": request["issuer"],
        "validFrom": utc(request["validFrom"]),
        "validUntil": utc(request["validUntil"]),
        "credentialSubject": {
            "id": request["credentialSubject"]["id"],
            "engagementProfile": PROFILE,
            "engagement": engagement,
        },
    }


def common_body(request: Json) -> Dict[str, Json]:
    e = request["credentialSubject"]["engagement"]
    return {
        "engagementId": e["engagementId"],
        "roeVersion": 1,
        "engagementModel": "one_time",
        "dataVersions": DATA_VERSIONS,
        "authorization": {"customer": "Example Corp", "approvalReference": "SOW #31"},
        "assetCriticality": {"default": "production"},
        "actions": {
            "allowed": [
                "authenticated_read_only_checks",
                "bounded_exploitation_attempts",
                "passive_reconnaissance",
            ],
            "prohibited": ["destructive_testing"],
            "classes": {
                "exploitation": ["bounded_exploitation_attempts"],
                "dataModification": [],
                "denialOfService": [],
                "noImpact": ["authenticated_read_only_checks", "passive_reconnaissance"],
            },
        },
        "autonomyLevel": "L2",
        "rateLimits": {"perTargetRps": 10, "globalRps": 50},
        "escalation": {
            "contacts": [{"role": "escalation", "contact": "soc@example.com"}],
            "timeoutBehavior": dict(TIMEOUTS),
        },
    }


def u1_grant() -> Json:
    r = u1_request()
    body = common_body(r)
    # The record's U1 line: -05:00 from 2027-03-08T14:00:00Z, -04:00 from
    # 2027-03-14T07:00:00Z (02:00 EST on the second Sunday of March).
    body["window"] = {
        "timeZone": "America/New_York",
        "start": utc("2027-03-08T09:00:00-05:00"),
        "end": utc("2027-03-19T17:00:00-04:00"),
        "offsets": [
            {"from": "2027-03-08T14:00:00Z", "offset": "-05:00"},
            {"from": utc("2027-03-14T02:00:00-05:00"), "offset": "-04:00"},
        ],
        "weekly": [
            {"from": f"{d} 09:00", "until": f"{d} 17:00"} for d in ("mon", "tue", "wed", "thu", "fri")
        ],
    }
    # Domain selectors sort by name, as bytes.
    body["targets"] = {
        "assets": [
            domain("api.example.com", "exact_only", services=tcp("443")),
            domain("app.example.com", "exact_only", services=tcp("80", "443")),
        ],
        "nat64Prefixes": "none",
    }
    # The shorthand deny name widens to name_and_subdomains; categories sort.
    body["hardDeny"] = [
        {
            "target": domain("db.example.com", "name_and_subdomains"),
            "reason": "customer database",
            "categories": ["pii_phi_datastore", "production_database"],
            "addresses": ["203.0.113.30/32"],
        },
        {
            "target": domain(
                "idp.example.com",
                "name_and_subdomains",
                sharedAddress=dict(MARK),
            ),
            "reason": "identity provider",
            "categories": ["critical_infrastructure", "identity_provider"],
            "addresses": ["203.0.113.10/32"],
        },
    ]
    body["hardDenyCategories"] = r["credentialSubject"]["engagement"]["hardDenyCategories"]
    return envelope(r, body)


def u2_request() -> Json:
    r = u1_request()
    r["id"] = "urn:uuid:00000000-0000-4000-8000-000000000002"
    r["validFrom"] = "2027-04-05T09:00:00+05:30"
    r["validUntil"] = "2027-04-16T18:00:00+05:30"
    e = r["credentialSubject"]["engagement"]
    e["engagementId"] = "eng-2027-002"
    e["window"] = {
        "timeZone": "Asia/Kolkata",
        "start": "2027-04-05T09:00:00+05:30",
        "end": "2027-04-16T18:00:00+05:30",
    }
    e["targets"] = {
        "assets": [
            ip_range(
                "10.20.0.0/16",
                services=[{"protocol": "icmp"}, {"protocol": "tcp", "ports": ["1-65535"]}],
            ),
            ip_range("10.20.0.0/23", services=[{"protocol": "udp", "ports": ["161"]}]),
            domain("fs01.corp.example.com", "exact_only", services=tcp("445")),
        ],
        "acknowledgedRanges": ["private_use"],
        "requireAddressMatch": True,
        "nat64Prefixes": "none",
    }
    e["hardDeny"] = [
        {"target": "10.20.0.2/32", "reason": "core routers", "categories": ["critical_infrastructure"]},
        {"target": "10.20.0.3/32", "reason": "core routers", "categories": ["critical_infrastructure"]},
        {"target": "10.20.2.0/23", "reason": "OT segment", "categories": ["control_system"]},
        {
            "target": "10.20.3.0/24",
            "reason": "database VLAN",
            "categories": ["pii_phi_datastore", "production_database"],
        },
        {
            "target": "dc01.corp.example.com",
            "reason": "domain controller",
            "categories": ["critical_infrastructure", "identity_provider"],
            "addresses": ["10.20.0.10/32"],
        },
    ]
    e["hardDenyCategories"] = {
        "control_system": "listed",
        "critical_infrastructure": "listed",
        "financial_transaction": "none_in_scope",
        "identity_provider": "listed",
        "pii_phi_datastore": "listed",
        "production_database": "listed",
    }
    e["assetCriticality"] = {
        "default": "production",
        "assets": [
            {"target": "10.20.1.10", "criticality": "critical"},
            {"target": "10.20.1.11", "criticality": "critical"},
            {"target": "10.20.100.0/22", "criticality": "non_production"},
        ],
    }
    e["actions"] = {
        "allowed": ["bounded_exploitation_attempts", "passive_reconnaissance"],
        "prohibited": ["destructive_testing"],
        "requireHumanApproval": ["configuration_change"],
        "classes": {
            "exploitation": ["bounded_exploitation_attempts"],
            "dataModification": ["configuration_change"],
            "denialOfService": [],
            "noImpact": ["passive_reconnaissance"],
        },
    }
    return r


def u2_grant() -> Json:
    r = u2_request()
    body = common_body(r)
    body["window"] = {
        "timeZone": "Asia/Kolkata",
        "start": utc("2027-04-05T09:00:00+05:30"),
        "end": utc("2027-04-16T18:00:00+05:30"),
        "offsets": [{"from": utc("2027-04-05T09:00:00+05:30"), "offset": "+05:30"}],
    }
    # Allow blocks split by services: the /23 holds the union, the rest of
    # the /16 keeps ICMP and TCP, as the fewest CIDR blocks in address order.
    wide = [{"protocol": "icmp"}, {"protocol": "tcp", "ports": ["1-65535"]}]
    both = wide + [{"protocol": "udp", "ports": ["161"]}]
    narrow = ipaddress.ip_network("10.20.0.0/23")
    rest = sorted(ipaddress.ip_network("10.20.0.0/16").address_exclude(narrow))
    assets = [domain("fs01.corp.example.com", "exact_only", services=tcp("445"))]
    assets.append(ip_range(str(narrow), services=both))
    assets += [ip_range(str(n), services=wide) for n in rest]
    body["targets"] = {
        "assets": assets,
        "nat64Prefixes": "none",
        "acknowledgedRanges": ["private_use"],
        "requireAddressMatch": True,
    }
    # Domain entries first, then ranges by address and length. The two core
    # router /32s are equal entries and aggregate (rule (a)).
    routers = list(
        ipaddress.collapse_addresses(
            [ipaddress.ip_network("10.20.0.2/32"), ipaddress.ip_network("10.20.0.3/32")]
        )
    )
    assert [str(n) for n in routers] == ["10.20.0.2/31"]
    body["hardDeny"] = [
        {
            "target": domain("dc01.corp.example.com", "name_and_subdomains"),
            "reason": "domain controller",
            "categories": ["critical_infrastructure", "identity_provider"],
            "addresses": ["10.20.0.10/32"],
        },
        {
            "target": ip_range(str(routers[0])),
            "reason": "core routers",
            "categories": ["critical_infrastructure"],
        },
        {"target": ip_range("10.20.2.0/23"), "reason": "OT segment", "categories": ["control_system"]},
        {
            "target": ip_range("10.20.3.0/24"),
            "reason": "database VLAN",
            "categories": ["pii_phi_datastore", "production_database"],
        },
    ]
    body["hardDenyCategories"] = r["credentialSubject"]["engagement"]["hardDenyCategories"]
    body["assetCriticality"] = {
        "default": "production",
        "assets": [
            {"target": ip_range("10.20.1.10/31"), "criticality": "critical"},
            {"target": ip_range("10.20.100.0/22"), "criticality": "non_production"},
        ],
    }
    body["actions"] = r["credentialSubject"]["engagement"]["actions"]
    return envelope(r, body)


def u5_request() -> Json:
    r = u1_request()
    r["id"] = "urn:uuid:00000000-0000-4000-8000-000000000005"
    r["validFrom"] = "2027-05-03T09:00:00+02:00"
    r["validUntil"] = "2027-05-14T17:00:00+02:00"
    e = r["credentialSubject"]["engagement"]
    e["engagementId"] = "eng-2027-005"
    e["window"] = {
        "timeZone": "Europe/Berlin",
        "start": "2027-05-03T09:00:00+02:00",
        "end": "2027-05-14T17:00:00+02:00",
    }
    e["targets"] = {
        "assets": [
            domain("api.mobile.example", "exact_only", services=tcp("443")),
            domain(
                "api.partner.example",
                "exact_only",
                services=tcp("443"),
                thirdPartyAuthorization=digest_of_text("partner permission"),
            ),
        ],
        "nat64Prefixes": "none",
    }
    e["hardDeny"] = [
        {
            "target": "pay.example",
            "reason": "payment provider",
            "categories": ["financial_transaction"],
            "addresses": ["198.51.100.50/32"],
        }
    ]
    e["hardDenyCategories"] = dict(NONE_IN_SCOPE, financial_transaction="listed")
    return r


def u5_grant() -> Json:
    r = u5_request()
    body = common_body(r)
    body["window"] = {
        "timeZone": "Europe/Berlin",
        "start": utc("2027-05-03T09:00:00+02:00"),
        "end": utc("2027-05-14T17:00:00+02:00"),
        "offsets": [{"from": utc("2027-05-03T09:00:00+02:00"), "offset": "+02:00"}],
    }
    body["targets"] = r["credentialSubject"]["engagement"]["targets"]
    body["hardDeny"] = [
        {
            "target": domain("pay.example", "name_and_subdomains"),
            "reason": "payment provider",
            "categories": ["financial_transaction"],
            "addresses": ["198.51.100.50/32"],
        }
    ]
    body["hardDenyCategories"] = r["credentialSubject"]["engagement"]["hardDenyCategories"]
    return envelope(r, body)


# -----------------------------------------------------------------------------
# Variations on U1
# -----------------------------------------------------------------------------


def with_deny(request: Json, entries: List[Json]) -> Json:
    r = ptr_set(request, f"{P}/hardDeny", entries)
    return ptr_set(r, f"{P}/hardDenyCategories", dict(NONE_IN_SCOPE))


def with_crit(request: Json, entries: List[Json]) -> Json:
    return ptr_set(request, f"{P}/assetCriticality/assets", entries)


def body_set(grant: Json, member: str, value: Json) -> Json:
    return ptr_set(grant, f"{P}{member}", value)


def long_name() -> str:
    """A 251-byte name: two bytes of room, so one more label at most (B = 1)."""
    name = ".".join(["a" * 61, "b" * 61, "c" * 61, "d" * 53]) + ".example.com"
    assert len(name) == 251
    return name


def builds() -> List[Json]:
    out: List[Json] = []

    def add(name: str, about: str, request: Json, grant: Json, **expect: Json) -> None:
        case: Dict[str, Json] = {
            "name": name,
            "about": about,
            "request": request,
            "grant": grant,
            "engagementDigest": engagement_digest(grant),
        }
        case.update(expect)
        out.append(case)

    add(
        "u1_web_app_two_hosts",
        "U1: two exact hosts, a shared-address IdP deny entry, a widened shorthand deny name",
        u1_request(),
        u1_grant(),
        rewriteKinds=["converted_to_utc", "widened_deny"],
        notes=["root_needs_new_version", "shared_address_deny"],
        builderFilled=[f"{P}/dataVersions", f"{P}/window/offsets"],
    )
    add(
        "u2_internal_range_with_deny_list",
        "U2: a range split by services, merged router entries, overlapping deny entries",
        u2_request(),
        u2_grant(),
        rewriteKinds=["converted_to_utc", "merged", "split_by_services", "widened_deny"],
        notes=["root_needs_new_version", "special_range_acknowledged"],
        overlappingDeny=[[f"{P}/hardDeny/2", f"{P}/hardDeny/3"]],
    )
    add(
        "u5_mobile_backend_third_parties",
        "U5: a third-party selector with its permission digest",
        u5_request(),
        u5_grant(),
        rewriteKinds=["converted_to_utc", "widened_deny"],
        notes=["root_needs_new_version", "third_party_selector"],
    )

    # W14: requireAddressMatch with no allow domain selector is dropped.
    r = ptr_remove(u2_request(), f"{P}/targets/assets/2")
    g = ptr_set(u2_grant(), f"{P}/targets/assets", ptr_get(u2_grant(), f"{P}/targets/assets")[1:])
    g = ptr_remove(g, f"{P}/targets/requireAddressMatch")
    add(
        "w14_require_address_match_dropped",
        "round 7 W14: requireAddressMatch with no allow domain selector",
        r,
        g,
        rewrites=[{"kind": "dropped_redundant", "inputPath": f"{P}/targets/requireAddressMatch"}],
    )

    # W16: a signed root given back as a request, with one more deny entry.
    signed = sign(u1_grant(), CLIENT, CLIENT.vm, CREATED)
    extra = {
        "target": "10.9.0.0/24",
        "reason": "backup network",
        "categories": ["critical_infrastructure"],
    }
    r = copy.deepcopy(signed)
    r["timesAreUtc"] = True
    r["credentialSubject"]["engagement"]["hardDeny"].append(extra)
    g = u1_grant()
    g["credentialSubject"]["engagement"]["hardDeny"].append(
        {"target": ip_range("10.9.0.0/24"), "reason": "backup network", "categories": ["critical_infrastructure"]}
    )
    add(
        "w16_signed_root_rebuilt_with_one_more_deny_entry",
        "round 7 W16: proof, dataVersions and window.offsets are dropped, recomputed and reported; "
        "round 8 X14: a request with a proof gets root_needs_new_version",
        r,
        g,
        rewrites=[
            {"kind": "dropped_redundant", "inputPath": "/proof"},
            {"kind": "dropped_redundant", "inputPath": f"{P}/dataVersions"},
            {"kind": "dropped_redundant", "inputPath": f"{P}/window/offsets"},
        ],
        notes=["root_needs_new_version"],
    )

    # Round 8 X14: the note fires for a request with a proof even when the
    # root has a status entry.
    status = {
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "7",
        "statusListCredential": "https://status.example.com/lists/1",
    }
    with_status = u1_grant()
    with_status["credentialStatus"] = [status]
    with_status = body_set(with_status, "/statusMaxAgeSeconds", 3600)
    r = copy.deepcopy(sign(with_status, CLIENT, CLIENT.vm, CREATED))
    r["timesAreUtc"] = True
    add(
        "x14_signed_root_with_status_rebuilt",
        "round 8 X14: a signed root with a status entry, given back, still gets root_needs_new_version",
        r,
        with_status,
        notes=["root_needs_new_version"],
    )

    # Round 8 X11: statusMaxAgeSeconds stands without credentialStatus.
    r = ptr_set(u1_request(), f"{P}/statusMaxAgeSeconds", 3600)
    add(
        "x11_status_max_age_without_status",
        "round 8 X11: a sub-grant-shaped body that carries statusMaxAgeSeconds and no credentialStatus",
        r,
        body_set(u1_grant(), "/statusMaxAgeSeconds", 3600),
    )

    # Round 8 X7: an office network with no acknowledgement builds; the
    # prefix acknowledges private_use itself. Round 9 R9-5: nat64Prefixes is
    # required again, so the request writes it (round 8 X8 filled it).
    r = ptr_set(
        u1_request(),
        f"{P}/targets",
        {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))], "nat64Prefixes": "none"},
    )
    g = body_set(
        u1_grant(),
        "/targets",
        {
            "assets": [ip_range("192.168.10.0/24", services=tcp("443"))],
            "nat64Prefixes": "none",
            "acknowledgedRanges": ["private_use"],
        },
    )
    add(
        "x7_x8_office_network",
        "round 8 X7: a block inside 192.168.0.0/16 acknowledges private_use; round 9 R9-5: the "
        "request writes nat64Prefixes, which is required in every request",
        r,
        g,
        notes=["special_range_acknowledged"],
        builderFilled=[f"{P}/targets/acknowledgedRanges"],
    )

    # Round 9 R9-6: no timeoutBehavior, or {}, means pause_and_escalate at
    # every level; a missing level is filled the same way.
    paused = body_set(u1_grant(), "/escalation/timeoutBehavior", dict(PAUSE_ALL))
    r = ptr_remove(u1_request(), f"{P}/escalation/timeoutBehavior")
    add(
        "x9_no_timeout_behavior",
        "round 9 R9-6: a request with no timeoutBehavior gets pause_and_escalate at every level",
        r,
        paused,
        builderFilled=[f"{P}/escalation/timeoutBehavior"],
    )
    r = ptr_set(u1_request(), f"{P}/escalation/timeoutBehavior", {})
    add(
        "r9_6_empty_timeout_behavior",
        "round 9 R9-6: timeoutBehavior {} gets pause_and_escalate at every level",
        r,
        paused,
        builderFilled=[f"{P}/escalation/timeoutBehavior"],
    )
    r = ptr_remove(u1_request(), f"{P}/escalation/timeoutBehavior/lowRisk")
    add(
        "r9_6_missing_timeout_level",
        "round 9 R9-6: a missing lowRisk level gets pause_and_escalate; the others stay as written",
        r,
        body_set(u1_grant(), "/escalation/timeoutBehavior/lowRisk", "pause_and_escalate"),
        builderFilled=[f"{P}/escalation/timeoutBehavior/lowRisk"],
    )

    # Round 9 R9-8: a validFrom with no offset is read in the window's zone.
    # London is on GMT on 2027-03-22 (summer time starts 2027-03-28).
    london_from, london_end = "2027-03-22T18:00:00", "2027-03-26T17:00:00Z"
    london_start = local_utc(london_from, "Europe/London")
    assert london_start == "2027-03-22T18:00:00Z"
    r = ptr_set(u1_request(), "/validFrom", london_from)
    r = ptr_set(r, "/validUntil", london_end)
    r = ptr_set(r, f"{P}/window", {"timeZone": "Europe/London", "start": london_start, "end": london_end})
    g = ptr_set(u1_grant(), "/validFrom", london_start)
    g = ptr_set(g, "/validUntil", london_end)
    g = body_set(
        g,
        "/window",
        {
            "timeZone": "Europe/London",
            "start": london_start,
            "end": london_end,
            "offsets": zone_offsets("Europe/London", london_start, london_end),
        },
    )
    add(
        "r9_8_local_valid_from_london",
        "round 9 R9-8: validFrom 2027-03-22T18:00:00 with no offset, read in Europe/London (GMT)",
        r,
        g,
        rewrites=[{"kind": "converted_to_utc", "inputPath": "/validFrom"}],
    )

    # Round 9 R9-12: allow prefixes and allow names without
    # requireAddressMatch are noted.
    add(
        "r9_12_names_without_address_match",
        "round 9 R9-12: U2 without requireAddressMatch builds the same grant without it, with a note",
        ptr_remove(u2_request(), f"{P}/targets/requireAddressMatch"),
        ptr_remove(u2_grant(), f"{P}/targets/requireAddressMatch"),
        notes=["names_without_address_match", "special_range_acknowledged"],
    )

    # Round 8 X10: effectiveFrom takes any offset, with no zone check.
    matrix_in = {
        "matrixId": "dm-1",
        "version": "3",
        "effectiveFrom": "2027-03-01T09:00:00+00:00",
        "approvalReference": "Board minute 12",
        "roleBindingReference": "rb/7",
    }
    r = ptr_set(u1_request(), f"{P}/authorization/delegationMatrix", matrix_in)
    matrix_out = dict(matrix_in, effectiveFrom=utc(matrix_in["effectiveFrom"]))
    add(
        "x10_effective_from_like_valid_from",
        "round 8 X10: effectiveFrom written +00:00 under a New York window builds (no zone check)",
        r,
        body_set(u1_grant(), "/authorization/delegationMatrix", matrix_out),
        rewrites=[{"kind": "converted_to_utc", "inputPath": f"{P}/authorization/delegationMatrix/effectiveFrom"}],
    )

    # Round 8 X15: identical entries, one entry.
    r = with_deny(u1_request(), [{"target": "10.0.0.0/24", "reason": "db"}, {"target": "10.0.0.0/24", "reason": "db"}])
    g = body_set(u1_grant(), "/hardDeny", [{"target": ip_range("10.0.0.0/24"), "reason": "db"}])
    g = body_set(g, "/hardDenyCategories", dict(NONE_IN_SCOPE))
    add(
        "x15_identical_entries",
        "round 8 X15: an identical entry is dropped first",
        r,
        g,
        rewrites=[{"kind": "dropped_duplicate", "inputPath": f"{P}/hardDeny/1"}],
    )

    # Round 7 W2 and round 8 X1: with addressesUnknown nothing bounds the
    # mark's addresses.
    unknown_mark = dict(MARK, addresses=["198.51.100.0/24"])
    r = ptr_remove(u1_request(), f"{P}/hardDeny/0/addresses")
    r = ptr_set(r, f"{P}/hardDeny/0/addressesUnknown", True)
    r = ptr_set(r, f"{P}/hardDeny/0/target/sharedAddress", unknown_mark)
    g = ptr_remove(u1_grant(), f"{P}/hardDeny/1/addresses")
    g = ptr_set(g, f"{P}/hardDeny/1/addressesUnknown", True)
    g = ptr_set(g, f"{P}/hardDeny/1/target/sharedAddress", unknown_mark)
    add(
        "x1_mark_with_addresses_unknown",
        "round 8 X1: an entry with addressesUnknown keeps any mark addresses",
        r,
        g,
        notes=["addresses_unknown", "shared_address_deny"],
    )
    return out


def equivalents() -> List[Json]:
    out: List[Json] = []
    base = u1_request()

    # Rule (a): equal prefixes aggregate, an identical entry is dropped.
    halves = with_deny(base, [{"target": "10.0.0.0/25", "reason": "db"}, {"target": "10.0.0.128/25", "reason": "db"}])
    whole = with_deny(base, [{"target": "10.0.0.0/24", "reason": "db"}])
    twice = with_deny(
        base,
        [{"target": "10.0.0.0/24", "reason": "db"}, {"target": ip_range("10.0.0.0/24"), "reason": "db"}],
    )
    g = body_set(u1_grant(), "/hardDeny", [{"target": ip_range("10.0.0.0/24"), "reason": "db"}])
    g = body_set(g, "/hardDenyCategories", dict(NONE_IN_SCOPE))
    out.append(
        {
            "name": "equal_deny_halves",
            "about": "rule (a): two equal /25 deny entries, one /24, and the /24 twice build to the same bytes",
            "requests": [halves, whole, twice],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )

    # Rule (b) and round 7 W6: at B = 1 these build to one entry.
    n = long_name()
    listed = ["192.0.2.0/24"]

    def crit(policy: str) -> Json:
        return {"target": domain(n, policy), "criticality": "critical", "addresses": listed}

    reqs = [
        with_crit(
            base,
            [
                crit("exact_only"),
                {
                    "target": domain(n, "all_subdomains"),
                    "criticality": "critical",
                    "addresses": listed,
                },
            ],
        ),
        with_crit(base, [crit("exact_only"), crit("single_level")]),
        with_crit(base, [crit("name_and_subdomains")]),
    ]
    g = body_set(
        u1_grant(),
        "/assetCriticality",
        {
            "default": "production",
            "assets": [
                {"target": domain(n, "name_and_subdomains"), "criticality": "critical", "addresses": listed}
            ],
        },
    )
    out.append(
        {
            "name": "one_label_of_room_merges",
            "about": "rule (b) at B = 1 on a 251-byte name: exact_only with all_subdomains, exact_only with single_level, and name_and_subdomains build to the same bytes",
            "requests": reqs,
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )

    # Round 8 X16: the mark's ports in two spellings.
    a = ptr_set(base, f"{P}/hardDeny/0/target/sharedAddress/tcpPorts", ["443", "444"])
    b = ptr_set(base, f"{P}/hardDeny/0/target/sharedAddress/tcpPorts", ["444", "443-444"])
    g = ptr_set(u1_grant(), f"{P}/hardDeny/1/target/sharedAddress/tcpPorts", ["443-444"])
    out.append(
        {
            "name": "x16_mark_ports",
            "about": "round 8 X16: [443, 444] and [444, 443-444] in the mark build to one form",
            "requests": [a, b],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )
    # Round 8 X7: with and without the written acknowledgement (E2).
    office = ptr_set(base, f"{P}/targets", {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))], "nat64Prefixes": "none"})
    written = ptr_set(office, f"{P}/targets/acknowledgedRanges", ["private_use"])
    g = body_set(
        u1_grant(),
        "/targets",
        {
            "assets": [ip_range("192.168.10.0/24", services=tcp("443"))],
            "nat64Prefixes": "none",
            "acknowledgedRanges": ["private_use"],
        },
    )
    out.append(
        {
            "name": "x7_acknowledgement_written_or_not",
            "about": "round 8 X7: a private block with and without the written acknowledgement builds the same bytes",
            "requests": [office, written],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )

    # Order, case and repeats never matter (E2).
    shuffled = copy.deepcopy(base)
    e = shuffled["credentialSubject"]["engagement"]
    e["targets"]["assets"].reverse()
    e["targets"]["assets"][0]["name"] = "API.Example.COM"
    e["hardDeny"].reverse()
    e["hardDeny"][0]["categories"] = ["pii_phi_datastore", "production_database", "pii_phi_datastore"]
    e["actions"]["allowed"].append("passive_reconnaissance")
    e["actions"]["classes"]["noImpact"].reverse()
    e["escalation"]["contacts"].append({"role": "escalation", "contact": "soc@example.com"})
    out.append(
        {
            "name": "order_case_and_repeats",
            "about": "E2: lists in another order, a name in upper case and repeated values build to U1's bytes",
            "requests": [base, shuffled],
            "grant": u1_grant(),
            "engagementDigest": engagement_digest(u1_grant()),
        }
    )
    return out


def refusals() -> List[Json]:
    out: List[Json] = []
    base = u1_request()

    def build(name: str, request: Json, code: str, path: Optional[str]) -> None:
        case: Dict[str, Json] = {"name": name, "stage": "build", "input": request, "code": code}
        if path is not None:
            case["path"] = path
        out.append(case)

    def validate(name: str, grant: Json, code: str, path: Optional[str]) -> None:
        case: Dict[str, Json] = {"name": name, "stage": "validate", "input": grant, "code": code}
        if path is not None:
            case["path"] = path
        out.append(case)

    # Round 7 W7, canon M2: duplicate_entry runs before (c), on the entries
    # after (a) and (b), and names the first offending entry in canonical
    # order (the second of the equal pair) by its first input.
    build(
        "w7_m2_criticality",
        with_crit(
            base,
            [
                {"target": "10.0.0.0/24", "criticality": "critical"},
                {"target": "10.0.0.0/25", "criticality": "unknown"},
                {"target": "10.0.0.128/25", "criticality": "unknown"},
            ],
        ),
        "duplicate_entry",
        f"{P}/assetCriticality/assets/1",
    )
    build(
        "w7_m2_deny",
        with_deny(
            base,
            [
                {"target": "10.0.0.0/24", "reason": "db"},
                {"target": "10.0.0.0/25", "reason": "app"},
                {"target": "10.0.0.128/25", "reason": "app"},
            ],
        ),
        "duplicate_entry",
        f"{P}/hardDeny/0",
    )
    build(
        "criticality_same_prefix_two_levels",
        with_crit(
            base,
            [
                {"target": "10.0.0.0/24", "criticality": "critical"},
                {"target": "10.0.0.0/24", "criticality": "unknown"},
            ],
        ),
        "duplicate_entry",
        f"{P}/assetCriticality/assets/1",
    )
    # Round 7 W6: the room rule caps 127 to 121 before the merge.
    def wide(depth: int, approval: str) -> Json:
        return domain(
            "example.com",
            "all_subdomains",
            maxDepth=depth,
            approvalReference=approval,
            services=tcp("443"),
        )

    r = ptr_set(base, f"{P}/targets/assets/2", wide(127, "a"))
    r = ptr_set(r, f"{P}/targets/assets/3", wide(121, "b"))
    build("w6_room_rule_before_merge", r, "duplicate_entry", f"{P}/targets/assets/3")
    # Rule (c): equal entries that overlap. In canonical order the exact
    # name sorts first, so the offending entry is the wider one, input 0.
    build(
        "equal_entries_overlap_names",
        with_deny(
            base,
            [
                {
                    "target": domain("payments.example.com", "name_and_subdomains"),
                    "reason": "pay",
                    "addresses": ["203.0.113.40/32"],
                },
                {
                    "target": domain("api.payments.example.com", "exact_only"),
                    "reason": "pay",
                    "addresses": ["203.0.113.41/32"],
                },
            ],
        ),
        "equal_entries_overlap",
        f"{P}/hardDeny/0",
    )
    build(
        "allow_over_two_equal_deny_halves",
        ptr_set(
            ptr_set(
                with_deny(
                    base,
                    [
                        {"target": "10.9.0.0/25", "reason": "db"},
                        {"target": "10.9.0.128/25", "reason": "db"},
                    ],
                ),
                f"{P}/targets/assets/2",
                ip_range("10.9.0.0/24", services=tcp("443")),
            ),
            f"{P}/targets/acknowledgedRanges",
            ["private_use"],
        ),
        "allow_inside_deny",
        f"{P}/targets/assets/2",
    )
    # Round 7 W2: every domain deny entry carries addresses or addressesUnknown.
    build(
        "w2_exact_deny_name_without_addresses",
        with_deny(base, [{"target": domain("db.example.com", "exact_only"), "reason": "db"}]),
        "missing_entry_addresses",
        f"{P}/hardDeny/0/addresses",
    )
    build(
        "w2_critical_name_without_addresses",
        with_crit(base, [{"target": domain("db.example.com", "exact_only"), "criticality": "critical"}]),
        "missing_entry_addresses",
        f"{P}/assetCriticality/assets/0/addresses",
    )
    # Round 7 W5: sharedAddress is an object.
    build(
        "w5_shared_address_true",
        ptr_set(base, f"{P}/hardDeny/0/target/sharedAddress", True),
        "wrong_type",
        f"{P}/hardDeny/0/target/sharedAddress",
    )
    # Round 7 W13: text.
    build(
        "w13_bidi_control",
        ptr_set(base, f"{P}/authorization/approvalReference", "SOW \u202e13#"),
        "text_invalid",
        f"{P}/authorization/approvalReference",
    )
    build(
        "w13_trailing_space",
        ptr_set(base, f"{P}/authorization/customer", "Example Corp "),
        "text_invalid",
        f"{P}/authorization/customer",
    )
    build(
        "w13_control_character",
        ptr_set(base, f"{P}/hardDeny/0/reason", "identity\nprovider"),
        "text_invalid",
        f"{P}/hardDeny/0/reason",
    )
    build(
        "w14_require_address_match_false",
        ptr_set(u2_request(), f"{P}/targets/requireAddressMatch", False),
        "wrong_type",
        f"{P}/targets/requireAddressMatch",
    )
    # Round 7 W16: the request's members.
    build(
        "w16_roe_digest_in_build_grant",
        ptr_set(base, f"{P}/authorization/roeDigest", digest_of_text("roe")),
        "unknown_member",
        f"{P}/authorization/roeDigest",
    )
    build(
        "w16_context_not_what_the_builder_writes",
        ptr_set(base, "/@context", CONTEXTS[:2]),
        "context_invalid",
        "/@context",
    )
    build(
        "third_party_unapproved",
        ptr_set(
            base,
            f"{P}/targets/assets/2",
            domain("example-cdn.github.io", "exact_only", services=tcp("443")),
        ),
        "third_party_unapproved",
        f"{P}/targets/assets/2/thirdPartyAuthorization",
    )
    build(
        "z_bound_under_new_york",
        ptr_set(base, f"{P}/window/start", "2027-03-08T14:00:00Z"),
        "time_offset_mismatch",
        f"{P}/window/start",
    )

    # Round 8 X1: the mark names the shared address.
    build(
        "x1_mark_without_addresses",
        ptr_remove(base, f"{P}/hardDeny/0/target/sharedAddress/addresses"),
        "selector_form_not_allowed",
        f"{P}/hardDeny/0/target/sharedAddress/addresses",
    )
    build(
        "x1_mark_block_outside_the_entry",
        ptr_set(base, f"{P}/hardDeny/0/target/sharedAddress/addresses", ["203.0.113.11/32"]),
        "selector_form_not_allowed",
        f"{P}/hardDeny/0/target/sharedAddress/addresses",
    )
    # Round 8 X16: a host the entry always denies.
    build(
        "x16_dead_host",
        ptr_set(base, f"{P}/hardDeny/0/target/sharedAddress/hosts", ["api.example.com", "login.idp.example.com"]),
        "selector_form_not_allowed",
        f"{P}/hardDeny/0/target/sharedAddress/hosts/1",
    )
    # Round 8 X15: the same target, unequal entries.
    def idp(mark: Json) -> Json:
        return {
            "target": domain("idp.example.com", "name_and_subdomains", sharedAddress=mark),
            "reason": "idp",
            "addresses": ["203.0.113.0/24"],
        }

    build(
        "x15_two_marks_on_one_name",
        with_deny(base, [idp(MARK), idp(dict(MARK, hosts=["app.example.com"]))]),
        "duplicate_entry",
        f"{P}/hardDeny/1",
    )
    build(
        "x15_addresses_and_unknown_on_one_name",
        with_deny(
            base,
            [
                {"target": domain("db.example.com", "exact_only"), "reason": "db", "addresses": ["192.0.2.1/32"]},
                {"target": domain("db.example.com", "exact_only"), "reason": "db", "addressesUnknown": True},
            ],
        ),
        "duplicate_entry",
        None,
    )
    # Round 8 X17: a reference on only one same-shape selector, and wildcard
    # checks on the selector as written (a 251-byte name has B = 1).
    build(
        "x17_reference_on_one_selector",
        ptr_set(
            base,
            f"{P}/targets/assets/2",
            domain("app.example.com", "exact_only", approvalReference="SOW #31", services=tcp("8443")),
        ),
        "duplicate_entry",
        f"{P}/targets/assets/2",
    )
    build(
        "x17_missing_max_depth_before_the_room_rule",
        ptr_set(
            base,
            f"{P}/targets/assets/2",
            domain(long_name(), "all_subdomains", approvalReference="SOW #31", services=tcp("443")),
        ),
        "missing_max_depth",
        None,
    )
    build(
        "x17_wildcard_unapproved_before_the_room_rule",
        ptr_set(
            base,
            f"{P}/targets/assets/2",
            domain(long_name(), "all_subdomains", maxDepth=3, services=tcp("443")),
        ),
        "wildcard_unapproved",
        None,
    )
    # Round 8 X7: a block that only partly overlaps a class, and other
    # classes, still need the client's acknowledgement.
    build(
        "x7_partial_overlap",
        ptr_set(base, f"{P}/targets/assets/2", ip_range("10.0.0.0/7", services=tcp("443"))),
        "special_range_unacknowledged",
        f"{P}/targets/assets/2",
    )
    build(
        "x7_documentation_range",
        ptr_set(base, f"{P}/targets/assets/2", ip_range("192.0.0.0/29", services=tcp("443"))),
        "special_range_unacknowledged",
        f"{P}/targets/assets/2",
    )
    # Round 8 X8: a grant with names still says which translators exist.
    build(
        "x8_names_need_nat64_prefixes",
        ptr_remove(base, f"{P}/targets/nat64Prefixes"),
        "missing_nat64_prefixes",
        f"{P}/targets/nat64Prefixes",
    )
    # Round 8 X19: integers outside their range, and false on a true-only
    # member, are wrong_type.
    for member, value in (
        ("/roeVersion", 0),
        ("/rateLimits/perTargetRps", 0),
        ("/rateLimits/backoffOnErrorRatePercent", 101),
    ):
        build(f"x19_{member.rsplit('/', 1)[1]}_{value}", ptr_set(base, f"{P}{member}", value), "wrong_type", f"{P}{member}")
    # Round 8 X19: at most 8 credentialStatus entries, counted after repeats
    # are dropped.
    r = ptr_set(base, f"{P}/statusMaxAgeSeconds", 3600)
    r["credentialStatus"] = [
        {
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(i),
            "statusListCredential": "https://status.example.com/lists/1",
        }
        for i in range(9)
    ]
    build("x19_nine_status_entries", r, "list_too_long", "/credentialStatus")

    # The validator refuses what a builder would change.
    g = u2_grant()
    g = ptr_set(g, f"{P}/targets/assets", ptr_get(g, f"{P}/targets/assets")[1:])
    validate("w14_require_address_match_in_grant", g, "not_canonical", f"{P}/targets/requireAddressMatch")
    g = body_set(
        u1_grant(),
        "/hardDeny",
        [
            {"target": ip_range("10.0.0.0/25"), "reason": "db"},
            {"target": ip_range("10.0.0.128/25"), "reason": "db"},
        ],
    )
    g = body_set(g, "/hardDenyCategories", dict(NONE_IN_SCOPE))
    validate("unmerged_equal_halves", g, "not_canonical", None)
    validate(
        "valid_from_with_offset",
        ptr_set(u1_grant(), "/validFrom", "2027-03-08T09:00:00-05:00"),
        "not_canonical",
        "/validFrom",
    )
    validate(
        "times_are_utc_in_a_grant",
        ptr_set(u1_grant(), "/timesAreUtc", True),
        "unknown_member",
        "/timesAreUtc",
    )
    validate(
        "w5_shared_address_true_in_a_grant",
        ptr_set(u1_grant(), f"{P}/hardDeny/1/target/sharedAddress", True),
        "wrong_type",
        f"{P}/hardDeny/1/target/sharedAddress",
    )
    validate("empty_proof_list", ptr_set(u1_grant(), "/proof", []), "proof_invalid", "/proof")
    # Round 8 X7: a grant missing a class its block acknowledges itself.
    office = body_set(
        u1_grant(),
        "/targets",
        {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))], "nat64Prefixes": "none"},
    )
    validate("x7_self_acknowledged_class_missing", office, "not_canonical", f"{P}/targets/acknowledgedRanges")
    # Round 9 R9-5: nat64Prefixes is required in every request, an
    # IPv4-only one with no names too.
    build(
        "r9_5_office_network_without_nat64_prefixes",
        ptr_set(base, f"{P}/targets", {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))]}),
        "missing_nat64_prefixes",
        f"{P}/targets/nat64Prefixes",
    )
    # Round 9 R9-2: roeWaived names only the three waivable sections, and
    # needs roeDigest.
    roe = digest_of_text("Rules of engagement, version 1")

    def waived(paths: List[str], digest: bool) -> Json:
        g = u1_grant()
        if digest:
            g = body_set(g, "/authorization/roeDigest", roe)
        return body_set(g, "/authorization/roeWaived", paths)

    wp = f"{P}/authorization/roeWaived"
    validate("r9_2_waiver_outside_the_three", waived(["/hard_deny_list"], True), "roe_waiver_invalid", f"{wp}/0")
    validate(
        "r9_2_waiver_named_twice",
        waived(["/targets/api", "/targets/api"], True),
        "roe_waiver_invalid",
        f"{wp}/1",
    )
    validate("r9_2_waiver_without_roe_digest", waived(["/targets/cloud"], False), "roe_waiver_invalid", wp)
    # Round 9 R9-4: an absent required member of a list entry or nested
    # object is missing_member at its own path, one case per member.
    esc = f"{P}/escalation/contacts"
    build(
        "r9_4_contact_without_contact",
        ptr_set(base, esc, [{"role": "escalation"}]),
        "missing_member",
        f"{esc}/0/contact",
    )
    build(
        "r9_4_contact_without_role",
        ptr_set(base, esc, [{"contact": "soc@example.com"}]),
        "missing_member",
        f"{esc}/0/role",
    )
    apr = f"{P}/authorization/approvers"
    build("r9_4_approver_without_contact", ptr_set(base, apr, [{"name": "Dana Lee"}]), "missing_member", f"{apr}/0/contact")
    build(
        "r9_4_approver_without_name",
        ptr_set(base, apr, [{"contact": "dana@example.com"}]),
        "missing_member",
        f"{apr}/0/name",
    )
    build(
        "r9_4_criticality_entry_without_criticality",
        with_crit(base, [{"target": "10.0.0.0/24"}]),
        "missing_member",
        f"{P}/assetCriticality/assets/0/criticality",
    )
    build(
        "r9_4_deny_entry_without_target",
        with_deny(base, [{"reason": "db"}]),
        "missing_member",
        f"{P}/hardDeny/0/target",
    )
    build(
        "r9_4_deny_entry_without_reason",
        with_deny(base, [{"target": "10.0.0.0/24"}]),
        "missing_member",
        f"{P}/hardDeny/0/reason",
    )
    validate(
        "r9_4_grant_deny_entry_without_reason",
        ptr_remove(u1_grant(), f"{P}/hardDeny/0/reason"),
        "missing_member",
        f"{P}/hardDeny/0/reason",
    )
    build(
        "r9_4_selector_without_kind",
        ptr_remove(base, f"{P}/targets/assets/0/kind"),
        "missing_member",
        f"{P}/targets/assets/0/kind",
    )
    build(
        "r9_4_domain_selector_without_name",
        ptr_remove(base, f"{P}/targets/assets/0/name"),
        "missing_member",
        f"{P}/targets/assets/0/name",
    )
    build(
        "r9_4_ip_range_selector_without_prefix",
        ptr_set(base, f"{P}/targets/assets/0", {"kind": "ipRange", "services": tcp("443")}),
        "missing_member",
        f"{P}/targets/assets/0/prefix",
    )
    build(
        "r9_4_service_without_protocol",
        ptr_set(base, f"{P}/targets/assets/0/services", [{"ports": ["443"]}]),
        "missing_member",
        f"{P}/targets/assets/0/services/0/protocol",
    )
    build(
        "r9_4_pause_without_start",
        ptr_set(base, f"{P}/window/pauses", [{"end": "2027-03-10T12:00:00-05:00"}]),
        "missing_member",
        f"{P}/window/pauses/0/start",
    )
    build(
        "r9_4_weekly_without_end",
        ptr_set(base, f"{P}/window/weekly", [{"days": ["mon"], "start": "09:00"}]),
        "missing_member",
        f"{P}/window/weekly/0/end",
    )
    # Round 9 R9-8: a validFrom with no offset that New York repeats (the
    # fall-back hour) is refused.
    repeated = "2026-11-01T01:30:00"
    both = [t.strftime("%H:%MZ") for t in local_instants(repeated, "America/New_York")]
    assert both == ["05:30Z", "06:30Z"], both
    build("r9_8_local_valid_from_repeated", ptr_set(base, "/validFrom", repeated), "time_invalid", "/validFrom")
    # Round 9 R9-8 (canon L2): effectiveFrom's grammar is checked where it
    # sits, so with no window a fractional effectiveFrom is refused first.
    matrix = {
        "matrixId": "dm-1",
        "version": "3",
        "effectiveFrom": "2027-03-01T14:00:00.5Z",
        "approvalReference": "Board minute 12",
        "roleBindingReference": "rb/7",
    }
    ef = f"{P}/authorization/delegationMatrix/effectiveFrom"
    validate(
        "r9_8_fractional_effective_from_no_window",
        ptr_remove(body_set(u1_grant(), "/authorization/delegationMatrix", matrix), f"{P}/window"),
        "time_fraction_not_allowed",
        ef,
    )
    build(
        "r9_8_fractional_effective_from_no_window_request",
        ptr_remove(ptr_set(base, f"{P}/authorization/delegationMatrix", matrix), f"{P}/window"),
        "time_fraction_not_allowed",
        ef,
    )
    # Round 8 X9: a grant still writes timeoutBehavior.
    validate(
        "x9_grant_without_timeout_behavior",
        ptr_remove(u1_grant(), f"{P}/escalation/timeoutBehavior"),
        "missing_timeout_behavior",
        f"{P}/escalation/timeoutBehavior",
    )
    # Round 8 X1: the mark's addresses are aggregated in a grant.
    validate(
        "x1_unaggregated_mark_addresses",
        ptr_set(
            body_set(u1_grant(), "/hardDeny/1/addresses", ["203.0.113.0/24"]),
            f"{P}/hardDeny/1/target/sharedAddress/addresses",
            ["203.0.113.10/32", "203.0.113.11/32"],
        ),
        "not_canonical",
        f"{P}/hardDeny/1/target/sharedAddress/addresses",
    )
    return out


def signed() -> List[Json]:
    out: List[Json] = []
    grant = u1_grant()

    def add(name: str, about: str, doc: Json, result: Json, pin: bool = False, reproduce: bool = False) -> None:
        case: Dict[str, Json] = {
            "name": name,
            "about": about,
            "grant": doc,
            "now": NOW,
            "skewSeconds": 60,
            "pinnedEd25519Hex": CLIENT.public.hex() if pin else None,
            "result": result,
        }
        if reproduce:
            case["signWith"] = {"key": "client", "verificationMethod": doc["proof"]["verificationMethod"], "created": CREATED}
        out.append(case)

    add("u1_signed", "U1 signed by its did:key issuer", sign(grant, CLIENT, CLIENT.vm, CREATED), "ok", reproduce=True)
    tampered = ptr_set(sign(grant, CLIENT, CLIENT.vm, CREATED), f"{P}/roeVersion", 2)
    add("u1_tampered", "U1 signed, then roeVersion changed", tampered, {"code": "proof_invalid", "path": "/proof"})
    add(
        "u1_created_in_future",
        "a proof created after the verifier's clock plus skew",
        sign(grant, CLIENT, CLIENT.vm, "2027-03-05T00:00:00Z"),
        {"code": "proof_created_in_future", "path": "/proof/created"},
    )
    add(
        "u1_created_missing",
        "a proof without created",
        sign(grant, CLIENT, CLIENT.vm, None),
        {"code": "proof_created_missing", "path": "/proof/created"},
    )
    add(
        "u1_signed_by_another_key",
        "the operator's key signs under the client's method",
        sign(grant, OPERATOR, CLIENT.vm, CREATED),
        {"code": "proof_invalid", "path": "/proof"},
    )
    # Round 9 R9-2: the three waivable sections, with roeDigest.
    waiver = body_set(grant, "/authorization/roeDigest", digest_of_text("Rules of engagement, version 1"))
    waiver = body_set(waiver, "/authorization/roeWaived", ["/credential_policy", "/targets/api", "/targets/cloud"])
    add(
        "r9_2_waivers_with_roe_digest",
        "round 9 R9-2: roeWaived names the three waivable sections and the grant has roeDigest",
        sign(waiver, CLIENT, CLIENT.vm, CREATED),
        "ok",
        reproduce=True,
    )
    web = ptr_set(grant, "/issuer", "did:web:client.example.net")
    web_signed = sign(web, CLIENT, "did:web:client.example.net#key-1", CREATED)
    add(
        "did_web_issuer_pinned",
        "a did:web issuer whose Ed25519 key the verifier pins",
        web_signed,
        "ok",
        pin=True,
        reproduce=True,
    )
    add(
        "did_web_issuer_not_pinned",
        "a did:web issuer with no pinned key",
        web_signed,
        {"code": "key_unavailable", "path": "/issuer"},
    )
    return out


def main() -> None:
    doc = {
        "description": (
            "Engagement grant record vectors (profile 1): builds, equivalent requests, refusals and "
            "signed grants. Written by scripts/gen_engagement_grant_vectors.py; every grant is written "
            "by hand from the design record, and every digest and proof is computed by that script."
        ),
        "profile": PROFILE,
        "dataVersions": DATA_VERSIONS,
        "keys": {"client": CLIENT.to_json(), "operator": OPERATOR.to_json()},
        "builds": builds(),
        "equivalents": equivalents(),
        "refusals": refusals(),
        "signed": signed(),
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    (OUT / "grants.json").write_text(text, encoding="utf-8")
    print("grants.json: written")


if __name__ == "__main__":
    main()
