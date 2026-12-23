#!/usr/bin/env python3
"""
Write the engagement grant's record vectors, test-vectors/engagement-grant/grants.json,
and its size vectors, test-vectors/engagement-grant/sizes.json (design record
docs/engagement/adr/001-engagement-grant.md, 3.1 to 3.6, 3.9, section 11 and
round 7; sizes from round 13).

    python -I scripts/gen_engagement_grant_vectors.py

Every expected grant is written here by hand, from the record, so the vectors
say what the record intends. What can be computed is computed here without
the core:

- the engagement digest (3.5), with a plain JCS writer (RFC 8785 for the
  float-free, ASCII-keyed values a grant holds) and hashlib;
- the UTC form of every bound, by datetime arithmetic on the written offset;
- U2's split allow blocks, and round 11's blocks carved before the union by
  services, with the ipaddress module;
- did:key identifiers and eddsa-jcs-2022 proofs, with the `cryptography`
  package's Ed25519 and a short base58 encoder.

The keys come from fixed seeds, SHA-256 of "vouch-engagement-grant-vector:"
and a name, so a rerun gives no diff. The core's unit tests
(core/vouch-core/src/engagement/record/vectors.rs) check that the core builds
every request to the grant written here, refuses every refusal with its code
and path, reaches every digest, makes and checks every proof the same way,
and reads every text, with or without a byte order mark, to its answer.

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
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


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
        self.vm = f"{self.did}#{self.did[len('did:key:') :]}"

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
                out.append(
                    {"from": hi.strftime("%Y-%m-%dT%H:%M:%SZ"), "offset": text(offset_at(hi))}
                )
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
                        {
                            "days": ["mon", "tue", "wed", "thu", "fri"],
                            "start": "09:00",
                            "end": "17:00",
                        }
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
            {"from": f"{d} 09:00", "until": f"{d} 17:00"}
            for d in ("mon", "tue", "wed", "thu", "fri")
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
        {
            "target": "10.20.0.2/32",
            "reason": "core routers",
            "categories": ["critical_infrastructure"],
        },
        {
            "target": "10.20.0.3/32",
            "reason": "core routers",
            "categories": ["critical_infrastructure"],
        },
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
        {
            "target": ip_range("10.20.2.0/23"),
            "reason": "OT segment",
            "categories": ["control_system"],
        },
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
    # Round 14 F14-20 (conformance L7): a payment provider answers at many
    # addresses the client does not know, so its name is marked
    # addressesUnknown, and its one known address is an ipRange entry with
    # the same reason and category.
    e["hardDeny"] = [
        {
            "target": "pay.example",
            "reason": "payment provider",
            "categories": ["financial_transaction"],
            "addressesUnknown": True,
        },
        {
            "target": "198.51.100.50/32",
            "reason": "payment provider",
            "categories": ["financial_transaction"],
        },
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
            "addressesUnknown": True,
        },
        {
            "target": ip_range("198.51.100.50/32"),
            "reason": "payment provider",
            "categories": ["financial_transaction"],
        },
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


def carve(block: str, listed: str) -> List[str]:
    """Round 10 R10-3: the smallest set of CIDR blocks covering `block` less
    `listed`, computed with ipaddress.address_exclude, in prefix order."""
    pieces = ipaddress.ip_network(block).address_exclude(ipaddress.ip_network(listed))
    return [str(n) for n in sorted(pieces, key=lambda n: (int(n.network_address), n.prefixlen))]


# Round 10 R10-3: bypass M2's SIIT-DC prefix inside an allowed /48, and the
# record's /32 around a listed /96. The pieces are computed, never written by
# hand, and checked against the counts the record gives.
SIIT_BLOCK, SIIT_PREFIX = "2001:db8:a::/48", "2001:db8:a:64::/96"
SIIT_PIECES = carve(SIIT_BLOCK, SIIT_PREFIX)
assert len(SIIT_PIECES) == 48
WIDE_PIECES = carve("2001:db8::/32", "2001:db8:64::/96")
assert len(WIDE_PIECES) == 64
# The SIS pair (round 10 R10-12): two names for one system on one block.
SIS_CATEGORIES = ["pii_phi_datastore", "production_database"]


def v6_request(blocks: List[str], nat64: Json) -> Json:
    """U1 with IPv6 allow blocks on TCP 443 and one IPv4 deny entry."""
    return v6_request_assets([ip_range(b, services=tcp("443")) for b in blocks], nat64)


def v6_grant(blocks: List[str], nat64: Json) -> Json:
    return v6_grant_assets([ip_range(b, services=tcp("443")) for b in blocks], nat64)


def v6_request_assets(assets: List[Json], nat64: Json) -> Json:
    """U1 with the given allow selectors and one IPv4 deny entry."""
    r = with_deny(u1_request(), [{"target": "203.0.113.30/32", "reason": "db"}])
    return ptr_set(r, f"{P}/targets", {"assets": assets, "nat64Prefixes": nat64})


def v6_grant_assets(assets: List[Json], nat64: Json) -> Json:
    g = body_set(u1_grant(), "/hardDeny", [{"target": ip_range("203.0.113.30/32"), "reason": "db"}])
    g = body_set(g, "/hardDenyCategories", dict(NONE_IN_SCOPE))
    return body_set(g, "/targets", {"assets": assets, "nat64Prefixes": nat64})


def carve_all(block: str, listed: List[str]) -> List[ipaddress.IPv6Network]:
    """`block` less every listed prefix it strictly holds, with
    ipaddress.address_exclude; the block itself when it holds none."""
    b = ipaddress.ip_network(block)
    pieces = [b]
    for text in listed:
        n = ipaddress.ip_network(text)
        if n.version != b.version or not n.subnet_of(b) or n == b:
            continue
        out = []
        for q in pieces:
            if n.subnet_of(q):
                out.extend(q.address_exclude(n))
            elif not q.overlaps(n):
                out.append(q)
        pieces = out
    return pieces


def tcp_blocks(written: List[Tuple[str, List[int]]], listed: List[str]) -> List[Json]:
    """Round 11 F11-5, computed here without the core: each written IPv6
    block, with its TCP ports, is carved around the listed prefixes it
    strictly holds; every address then gets the union of the ports of the
    pieces that hold it; and each run of addresses with one set of ports
    becomes its smallest cover, with ipaddress.summarize_address_range. Sorted
    by address, then length. With `listed` empty this is the cover before
    any carve."""
    pieces = []
    for block, ports in written:
        for n in carve_all(block, listed):
            pieces.append((int(n.network_address), int(n.broadcast_address), frozenset(ports)))
    points = sorted({a for lo, hi, _ in pieces for a in (lo, hi + 1)})
    runs: List[Tuple[int, int, frozenset]] = []
    for a, b in zip(points, points[1:]):
        ports: frozenset = frozenset().union(
            *[s for lo, hi, s in pieces if lo <= a and b - 1 <= hi]
        )
        if not ports:
            continue
        if runs and runs[-1][1] + 1 == a and runs[-1][2] == ports:
            runs[-1] = (runs[-1][0], b - 1, ports)
        else:
            runs.append((a, b - 1, ports))
    blocks = []
    for lo, hi, ports in runs:
        for n in ipaddress.summarize_address_range(
            ipaddress.IPv6Address(lo), ipaddress.IPv6Address(hi)
        ):
            blocks.append((n, ports))
    blocks.sort(key=lambda x: (int(x[0].network_address), x[0].prefixlen))
    return [ip_range(str(n), services=tcp(*[str(p) for p in sorted(ports)])) for n, ports in blocks]


def tcp_assets(written: List[Tuple[str, List[int]]]) -> List[Json]:
    return [ip_range(b, services=tcp(*[str(p) for p in ports])) for b, ports in written]


# Round 11 F11-5 (canon R11-1, R11-2): the carve comes before the union by
# services. R2: the /48 with TCP 443 and a host with TCP 22 in the listed
# /96's sibling /96, under their common /95. The /64 case: a listed /64 and
# a host in its sibling /64. R3: the /48 with TCP 443 and the /95 with TCP
# 22. Every block is computed above and checked against the counts the
# verified list gives.
R11_HOST, R11_HOST_64 = "2001:db8:a:64:0:1:0:5/128", "2001:db8:a:65::10/128"
R11_LISTED_64 = "2001:db8:a:64::/64"
R11_R2 = [(SIIT_BLOCK, [443]), (R11_HOST, [22])]
R11_R2_PIECES = [(b, [443]) for b in SIIT_PIECES] + [(R11_HOST, [22])]
R11_64 = [(SIIT_BLOCK, [443]), (R11_HOST_64, [22])]
R11_64_PIECES = [(str(n), [443]) for n in sorted(carve_all(SIIT_BLOCK, [R11_LISTED_64]))] + [
    (R11_HOST_64, [22])
]
R11_R3 = [(SIIT_BLOCK, [443]), ("2001:db8:a:64::/95", [22])]
R11_R2_BLOCKS = tcp_blocks(R11_R2, [SIIT_PREFIX])
R11_64_BLOCKS = tcp_blocks(R11_64, [R11_LISTED_64])
R11_R3_BLOCKS = tcp_blocks(R11_R3, [SIIT_PREFIX])
R11_R2_UNCARVED = tcp_blocks(R11_R2, [])
assert len(R11_R2_BLOCKS) == 80 and len(R11_64_BLOCKS) == 80 and len(R11_R3_BLOCKS) == 48
assert len(R11_64_PIECES) == 17 and len(R11_R2_UNCARVED) == 81
assert tcp_blocks(R11_R2_PIECES, [SIIT_PREFIX]) == R11_R2_BLOCKS
assert tcp_blocks(R11_64_PIECES, [R11_LISTED_64]) == R11_64_BLOCKS
assert [a for a in R11_R2_BLOCKS if a["services"] != tcp("443")] == [
    ip_range(R11_HOST, services=tcp("22", "443"))
]
assert ip_range(SIIT_PREFIX, services=tcp("443")) in R11_R2_UNCARVED
assert not any(
    ipaddress.ip_network(a["prefix"]).overlaps(ipaddress.ip_network(SIIT_PREFIX))
    for a in R11_R2_BLOCKS + R11_R3_BLOCKS
)


# Round 12: a critical entry's own addresses (3.3.11 asks for them at or
# above the default), and canon L4's two /49s, which aggregate to the /48
# that holds the listed /96.
R12_CRIT_ADDRESSES = ["203.0.113.40/32"]
R12_FIRST_49 = "2001:db8:a::/49"
R12_TWO_49S = [R12_FIRST_49, "2001:db8:a:8000::/49"]
assert list(ipaddress.collapse_addresses([ipaddress.ip_network(b) for b in R12_TWO_49S])) == [
    ipaddress.ip_network(SIIT_BLOCK)
]


# Round 12 F12-11 (conformance L1): a lowering entry for a staging network
# around its NAT64 translator's listed prefix. The builder carves it as it
# carves the allow block; three of the 48 pieces hold an ISATAP block, and
# are kept because the ISATAP test runs on the union.
L1_BLOCK, L1_LISTED = "2001:db8:5a::/48", "2001:db8:5a:64::/96"
L1_PIECES = carve(L1_BLOCK, L1_LISTED)
L1_ISATAP = ["2001:db8:5a:64:0:4000::/82", "2001:db8:5a:64:100::/72", "2001:db8:5a:64:200::/71"]
assert len(L1_PIECES) == 48 and all(b in L1_PIECES for b in L1_ISATAP)


def lowering(prefixes: List[str]) -> List[Json]:
    return [{"target": b, "criticality": "non_production"} for b in prefixes]


def lowering_grant(prefixes: List[str]) -> Json:
    """The grant with the carved allow block and the given lowering blocks."""
    g = v6_grant(L1_PIECES, [L1_LISTED])
    return body_set(
        g,
        "/assetCriticality/assets",
        [{"target": ip_range(b), "criticality": "non_production"} for b in prefixes],
    )


# Round 13 F13-9 (conformance L7): engagement B's campus allow selector and
# its student records system, which that selector reaches by name.
R13_CAMPUS = domain(
    "uni.example", "all_subdomains", maxDepth=3, approvalReference="CAB-7", services=tcp("443")
)
R13_SIS = {
    "target": domain("sis.uni.example", "name_and_subdomains"),
    "reason": "student records",
    "categories": ["pii_phi_datastore"],
    "addressesUnknown": True,
}
# The same entry under a name no allow selector reaches.
R13_HR = dict(R13_SIS, target=domain("hr.other.example", "name_and_subdomains"))


def r13_campus_request(entry: Json, pii: str) -> Json:
    r = ptr_set(u1_request(), f"{P}/targets", {"assets": [R13_CAMPUS], "nat64Prefixes": "none"})
    r = ptr_set(r, f"{P}/hardDeny", [entry])
    return ptr_set(r, f"{P}/hardDenyCategories", dict(NONE_IN_SCOPE, pii_phi_datastore=pii))


def r13_campus_grant(entry: Json, pii: str) -> Json:
    g = body_set(u1_grant(), "/targets", {"assets": [R13_CAMPUS], "nat64Prefixes": "none"})
    g = body_set(g, "/hardDeny", [entry])
    return body_set(g, "/hardDenyCategories", dict(NONE_IN_SCOPE, pii_phi_datastore=pii))


# Round 16 F16-14 (conformance L1): the bank's documented pattern, an
# all_subdomains name with an allow block and requireAddressMatch, and its
# core banking system, which carries production_database.
R16_BANK = domain(
    "bank.example", "all_subdomains", maxDepth=3, approvalReference="CAB-7", services=tcp("443")
)
R16_BANK_BLOCK = ip_range("198.51.100.0/26", services=tcp("443"))


def r16_cbs(addresses: Optional[List[str]]) -> Json:
    """The core banking deny entry: listed addresses, or addressesUnknown."""
    e: Json = {
        "target": domain("cbs.bank.example", "name_and_subdomains"),
        "reason": "core banking",
        "categories": ["production_database"],
    }
    if addresses is None:
        e["addressesUnknown"] = True
    else:
        e["addresses"] = addresses
    return e


def r16_bank_targets(require: bool) -> Json:
    t: Json = {"assets": [R16_BANK, R16_BANK_BLOCK], "nat64Prefixes": "none"}
    if require:
        t["requireAddressMatch"] = True
    return t


def r16_bank_request(entry: Json, require: bool) -> Json:
    r = ptr_set(u1_request(), f"{P}/targets", r16_bank_targets(require))
    r = ptr_set(r, f"{P}/hardDeny", [entry])
    return ptr_set(r, f"{P}/hardDenyCategories", NONE_IN_SCOPE)


def r16_bank_grant(entry: Json) -> Json:
    g = body_set(u1_grant(), "/targets", r16_bank_targets(True))
    g = body_set(g, "/hardDeny", [entry])
    return body_set(g, "/hardDenyCategories", NONE_IN_SCOPE)


# Round 13 F13-6: characters that print as nothing, written in the file as
# escapes (a Hangul filler, an emoji variation selector and a combining
# grapheme joiner).
R13_INVISIBLE = ["\u3164", "\ufe0f", "\u034f"]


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
        "U5: a third-party selector with its permission digest, and a payment provider denied by "
        "name with addressesUnknown and by its one known address",
        u5_request(),
        u5_grant(),
        rewriteKinds=["converted_to_utc", "widened_deny"],
        notes=["root_needs_new_version", "third_party_selector", "addresses_unknown"],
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
        {
            "target": ip_range("10.9.0.0/24"),
            "reason": "backup network",
            "categories": ["critical_infrastructure"],
        }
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
    r = ptr_set(
        r, f"{P}/window", {"timeZone": "Europe/London", "start": london_start, "end": london_end}
    )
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
        rewrites=[
            {
                "kind": "converted_to_utc",
                "inputPath": f"{P}/authorization/delegationMatrix/effectiveFrom",
            }
        ],
    )

    # Round 8 X15: identical entries, one entry.
    r = with_deny(
        u1_request(),
        [{"target": "10.0.0.0/24", "reason": "db"}, {"target": "10.0.0.0/24", "reason": "db"}],
    )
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

    # Round 10 R10-3: an allow block that strictly holds a listed translator
    # prefix is carved into the blocks around it.
    add(
        "r10_3_siit_dc_prefix_carved",
        "round 10 R10-3 (bypass M2): an allow 2001:db8:a::/48 with the client's SIIT-DC prefix "
        "2001:db8:a:64::/96 listed builds as the 48 blocks around it, each with the block's services",
        v6_request([SIIT_BLOCK], [SIIT_PREFIX]),
        v6_grant(SIIT_PIECES, [SIIT_PREFIX]),
        rewriteKinds=["translator_prefix_carved"],
        rewrites=[{"kind": "translator_prefix_carved", "inputPath": f"{P}/targets/assets/0"}],
    )
    add(
        "r10_3_wide_block_carved",
        "round 10 R10-3: an allow 2001:db8::/32 around a listed 2001:db8:64::/96 builds as 64 blocks",
        v6_request(["2001:db8::/32"], ["2001:db8:64::/96"]),
        v6_grant(WIDE_PIECES, ["2001:db8:64::/96"]),
        rewrites=[{"kind": "translator_prefix_carved", "inputPath": f"{P}/targets/assets/0"}],
    )
    # Round 10 R10-3: the table's translator ranges may be listed, and a
    # builder drops them; with nothing left the list is "none".
    add(
        "r10_3_table_ranges_dropped",
        'round 10 R10-3: nat64Prefixes [64:ff9b::/96, 64:ff9b:1::/48] builds as "none"',
        ptr_set(u1_request(), f"{P}/targets/nat64Prefixes", ["64:ff9b::/96", "64:ff9b:1::/48"]),
        u1_grant(),
        rewrites=[
            {"kind": "dropped_redundant", "inputPath": f"{P}/targets/nat64Prefixes/0"},
            {"kind": "dropped_redundant", "inputPath": f"{P}/targets/nat64Prefixes/1"},
        ],
    )
    add(
        "r10_3_table_range_beside_a_listed_prefix",
        "round 10 R10-3: nat64Prefixes [2001:db8::/32, 64:ff9b::/96] builds as [2001:db8::/32], index 1 dropped",
        ptr_set(u1_request(), f"{P}/targets/nat64Prefixes", ["2001:db8::/32", "64:ff9b::/96"]),
        body_set(u1_grant(), "/targets/nat64Prefixes", ["2001:db8::/32"]),
        rewrites=[{"kind": "dropped_redundant", "inputPath": f"{P}/targets/nat64Prefixes/1"}],
    )

    # Round 10 R10-5: listed_known needs no entry, and is kept as written.
    r = ptr_set(u1_request(), f"{P}/hardDenyCategories/financial_transaction", "listed_known")
    add(
        "r10_5_listed_known_without_an_entry",
        "round 10 R10-5: financial_transaction listed_known with no entry carrying it (the client knows of none)",
        r,
        body_set(u1_grant(), "/hardDenyCategories/financial_transaction", "listed_known"),
    )
    r = ptr_set(u1_request(), f"{P}/hardDenyCategories/identity_provider", "listed_known")
    add(
        "r10_5_listed_known_with_an_entry",
        "round 10 R10-5: identity_provider listed_known, carried by the IdP entry",
        r,
        body_set(u1_grant(), "/hardDenyCategories/identity_provider", "listed_known"),
        notes=["shared_address_deny"],
    )

    # Round 10 R10-12: two names for one system, equal and sharing one
    # block, build; they overlap through no name.
    sis = [
        {
            "target": domain("sis.uni.example", "exact_only"),
            "reason": "Student records system",
            "categories": SIS_CATEGORIES,
            "addresses": ["10.64.20.0/27"],
        },
        {
            "target": domain("sis-api.uni.example", "exact_only"),
            "reason": "Student records system",
            "categories": SIS_CATEGORIES,
            "addresses": ["10.64.20.0/27"],
        },
    ]
    cats = dict(NONE_IN_SCOPE, pii_phi_datastore="listed", production_database="listed")
    r = ptr_set(u1_request(), f"{P}/hardDeny", sis)
    r = ptr_set(r, f"{P}/hardDenyCategories", cats)
    # Domain entries sort by name, as bytes: "-" (0x2d) before "." (0x2e).
    g = body_set(u1_grant(), "/hardDeny", [sis[1], sis[0]])
    g = body_set(g, "/hardDenyCategories", cats)
    add(
        "r10_12_two_names_one_system",
        "round 10 R10-12 (conformance L13): sis.uni.example and sis-api.uni.example, equal and sharing "
        "10.64.20.0/27, build as two entries",
        r,
        g,
        overlappingDeny=[],
    )

    # Round 10 R10-13: requireAddressMatch with names and no allow block.
    add(
        "r10_13_names_only_with_address_match",
        "round 10 R10-13 (conformance L11): U1 with requireAddressMatch allows no host; it builds, with a note",
        ptr_set(u1_request(), f"{P}/targets/requireAddressMatch", True),
        body_set(u1_grant(), "/targets/requireAddressMatch", True),
        notes=["no_host_allowed", "root_needs_new_version", "shared_address_deny"],
    )

    # Round 11 F11-5: each written allow selector is carved before the union
    # by services, so a second service set beside a listed prefix builds.
    a0, a1 = f"{P}/targets/assets/0", f"{P}/targets/assets/1"
    add(
        "r11_1_carve_before_the_split_by_services",
        "round 11 canon R11-1: an allow 2001:db8:a::/48 on TCP 443 and the host 2001:db8:a:64:0:1:0:5 on TCP 22, "
        "with 2001:db8:a:64::/96 listed, build as 79 TCP 443 blocks and the host with both ports",
        v6_request_assets(tcp_assets(R11_R2), [SIIT_PREFIX]),
        v6_grant_assets(R11_R2_BLOCKS, [SIIT_PREFIX]),
        rewriteKinds=["split_by_services", "translator_prefix_carved"],
        rewrites=[
            {"kind": "translator_prefix_carved", "inputPath": a0},
            {"kind": "split_by_services", "inputPath": a0},
        ],
    )
    add(
        "r11_1_carve_before_the_split_with_a_listed_64",
        "round 11 canon R11-1: the same /48 on TCP 443 and the host 2001:db8:a:65::10 on TCP 22, with "
        "2001:db8:a:64::/64 listed, build as 80 blocks",
        v6_request_assets(tcp_assets(R11_64), [R11_LISTED_64]),
        v6_grant_assets(R11_64_BLOCKS, [R11_LISTED_64]),
        rewrites=[
            {"kind": "translator_prefix_carved", "inputPath": a0},
            {"kind": "split_by_services", "inputPath": a0},
        ],
    )
    add(
        "r11_1_neighbouring_95_carved_too",
        "round 11 canon R11-1, R3: the /48 on TCP 443 and 2001:db8:a:64::/95 on TCP 22 build as 48 blocks; both "
        "selectors are carved, and only the /48 is split",
        v6_request_assets(tcp_assets(R11_R3), [SIIT_PREFIX]),
        v6_grant_assets(R11_R3_BLOCKS, [SIIT_PREFIX]),
        rewrites=[
            {"kind": "translator_prefix_carved", "inputPath": a0},
            {"kind": "translator_prefix_carved", "inputPath": a1},
            {"kind": "split_by_services", "inputPath": a0},
        ],
    )

    # Round 11 F11-10 (conformance L6): customerReference is text.
    add(
        "r11_10_customer_reference_is_text",
        'round 11 conformance L6: customerReference "PO 4500012345" builds, kept as written',
        ptr_set(u1_request(), f"{P}/customerReference", "PO 4500012345"),
        body_set(u1_grant(), "/customerReference", "PO 4500012345"),
    )

    # Round 12 F12-12 (conformance L3): a criticality shorthand "*.name" at
    # or above the default is name_and_subdomains, which also covers the
    # name, and is reported; below the default it is single_level, and
    # nothing is reported.
    c0 = f"{P}/assetCriticality/assets/0/target"
    add(
        "r12_criticality_shorthand_widens",
        'round 12 conformance L3: "*.db.example.com" at critical builds as name_and_subdomains on '
        "db.example.com, reported as widened_criticality",
        with_crit(
            u1_request(),
            [
                {
                    "target": "*.db.example.com",
                    "criticality": "critical",
                    "addresses": R12_CRIT_ADDRESSES,
                }
            ],
        ),
        body_set(
            u1_grant(),
            "/assetCriticality/assets",
            [
                {
                    "target": domain("db.example.com", "name_and_subdomains"),
                    "criticality": "critical",
                    "addresses": R12_CRIT_ADDRESSES,
                }
            ],
        ),
        rewriteKinds=["widened_criticality"],
        rewrites=[{"kind": "widened_criticality", "inputPath": c0}],
    )
    add(
        "r12_criticality_shorthand_below_the_default",
        'round 12 conformance L3: "*.db.example.com" at non_production builds as single_level on '
        "db.example.com, and nothing is reported for it",
        with_crit(
            u1_request(),
            [{"target": "*.db.example.com", "criticality": "non_production"}],
        ),
        body_set(
            u1_grant(),
            "/assetCriticality/assets",
            [
                {
                    "target": domain("db.example.com", "single_level"),
                    "criticality": "non_production",
                }
            ],
        ),
        notes=["criticality_never_effective"],
        noRewriteAt=[c0],
    )

    # Round 12 F12-9 (canon L4): merged and absorbed are read on the allow
    # blocks after aggregation and before the carve. The two /49s aggregate
    # to the /48, which is carved into the 48 blocks; merged names all 48.
    # translator_prefix_carved names the first /49, and the 47 blocks of the
    # carve inside it.
    first_49 = ipaddress.ip_network(R12_FIRST_49)
    inside = [
        f"{P}/targets/assets/{i}"
        for i, b in enumerate(SIIT_PIECES)
        if ipaddress.ip_network(b).subnet_of(first_49)
    ]
    assert len(inside) == 47
    every = sorted(f"{P}/targets/assets/{i}" for i in range(len(SIIT_PIECES)))
    add(
        "r12_two_49s_around_a_listed_96",
        "round 12 canon L4: allow 2001:db8:a::/49 and 2001:db8:a:8000::/49 on TCP 443, with "
        "2001:db8:a:64::/96 listed, build as the 48 blocks around it; merged names all 48, "
        "translator_prefix_carved the first /49",
        v6_request(R12_TWO_49S, [SIIT_PREFIX]),
        v6_grant(SIIT_PIECES, [SIIT_PREFIX]),
        rewriteKinds=["merged", "translator_prefix_carved"],
        rewrites=[
            {"kind": "merged", "inputPath": a0, "grantPaths": every},
            {"kind": "merged", "inputPath": a1, "grantPaths": every},
            {"kind": "translator_prefix_carved", "inputPath": a0, "grantPaths": sorted(inside)},
        ],
    )

    # Round 12 F12-11 (conformance L1): a lowering entry that strictly holds
    # a listed translator prefix is carved like an allow block.
    crit = sorted(f"{P}/assetCriticality/assets/{i}" for i in range(len(L1_PIECES)))
    add(
        "r12_lowering_entry_carved_around_a_listed_96",
        "round 12 conformance L1: a non_production 2001:db8:5a::/48 beside the allowed /48, with "
        "2001:db8:5a:64::/96 listed, builds as the 48 entries around it; the three that hold an "
        "ISATAP block are kept",
        with_crit(v6_request([L1_BLOCK], [L1_LISTED]), lowering([L1_BLOCK])),
        lowering_grant(L1_PIECES),
        rewriteKinds=["translator_prefix_carved"],
        rewrites=[
            {"kind": "translator_prefix_carved", "inputPath": a0},
            {
                "kind": "translator_prefix_carved",
                "inputPath": f"{P}/assetCriticality/assets/0",
                "grantPaths": crit,
            },
        ],
    )

    # Round 13 F13-7 (bypass L4): at or above the default, a bare
    # criticality name is name_and_subdomains too, and is reported.
    scada = ["203.0.113.50/32"]
    r = with_crit(
        ptr_set(u1_request(), f"{P}/assetCriticality/default", "unknown"),
        [{"target": "scada.example.com", "criticality": "critical", "addresses": scada}],
    )
    add(
        "r13_7_bare_criticality_name_widens",
        'round 13 bypass L4: the bare name "scada.example.com" at critical under the default '
        "unknown builds as name_and_subdomains, reported as widened_criticality",
        r,
        body_set(
            u1_grant(),
            "/assetCriticality",
            {
                "default": "unknown",
                "assets": [
                    {
                        "target": domain("scada.example.com", "name_and_subdomains"),
                        "criticality": "critical",
                        "addresses": scada,
                    }
                ],
            },
        ),
        rewriteKinds=["widened_criticality"],
        rewrites=[{"kind": "widened_criticality", "inputPath": c0}],
    )
    # Round 13 F13-9 (conformance L7): listed and listed_known build beside
    # an entry the allow selector reaches, and none_in_scope builds beside
    # one no allow selector reaches.
    for value in ["listed", "listed_known"]:
        add(
            f"r13_9_reached_entry_stated_{value}",
            f"round 13 conformance L7: the campus allow selector reaches the student records "
            f"entry, and the statement says {value}",
            r13_campus_request(R13_SIS, value),
            r13_campus_grant(R13_SIS, value),
            notes=["addresses_unknown", "root_needs_new_version"],
        )
    add(
        "r13_9_unreached_entry_none_in_scope",
        "round 13 conformance L7: none_in_scope beside an entry with that category that no allow "
        "selector reaches is accepted",
        r13_campus_request(R13_HR, "none_in_scope"),
        r13_campus_grant(R13_HR, "none_in_scope"),
    )
    # Round 16 F16-14 (conformance L1): under requireAddressMatch a host is
    # tested only at an address an allow block holds, so the allow name
    # reaches a deny entry only when it is marked addressesUnknown. An entry
    # whose addresses lie outside every allow block is not reached, and
    # none_in_scope for its category builds.
    add(
        "r16_14_address_match_leaves_listed_entry_unreached",
        "round 16 conformance L1: all_subdomains bank.example and an allow block with "
        "requireAddressMatch, and cbs.bank.example denied at 10.50.0.0/16 carrying "
        "production_database: none_in_scope builds",
        r16_bank_request(r16_cbs(["10.50.0.0/16"]), True),
        r16_bank_grant(r16_cbs(["10.50.0.0/16"])),
        notes=["root_needs_new_version"],
    )
    # Round 13 F13-11 (conformance L6): a name whose addresses are known only
    # in part is marked addressesUnknown, and the known addresses are ipRange
    # entries with the same reason. The two are not equal, so both stay.
    add(
        "r13_11_partly_known_addresses",
        "round 13 conformance L6: an addressesUnknown name beside an ipRange entry with the same "
        "reason builds as two entries",
        with_deny(
            u1_request(),
            [
                {
                    "target": domain("ehr.example.com", "name_and_subdomains"),
                    "reason": "EHR",
                    "addressesUnknown": True,
                },
                {"target": "198.51.100.0/24", "reason": "EHR"},
            ],
        ),
        body_set(
            body_set(
                u1_grant(),
                "/hardDeny",
                [
                    {
                        "target": domain("ehr.example.com", "name_and_subdomains"),
                        "reason": "EHR",
                        "addressesUnknown": True,
                    },
                    {"target": ip_range("198.51.100.0/24"), "reason": "EHR"},
                ],
            ),
            "/hardDenyCategories",
            dict(NONE_IN_SCOPE),
        ),
        notes=["addresses_unknown"],
    )
    # Round 14 F14-9 (conformance L1): a time written with an all-zero
    # fraction and Z or an offset is the whole second. The builder writes it
    # with Z and reports converted_to_utc, so U1's grant comes out.
    zero = ptr_set(u1_request(), "/validFrom", "2027-03-08T14:00:00.000Z")
    zero = ptr_set(zero, "/validUntil", "2027-03-19T17:00:00.0000000-04:00")
    zero = ptr_set(zero, f"{P}/window/start", "2027-03-08T09:00:00.000-05:00")
    add(
        "r14_9_zero_fractions",
        "round 14 conformance L1: validFrom written 2027-03-08T14:00:00.000Z (JavaScript's "
        "toISOString), validUntil 2027-03-19T17:00:00.0000000-04:00 (.NET's round-trip format) "
        "and the window start 2027-03-08T09:00:00.000-05:00 build U1's grant",
        zero,
        u1_grant(),
        rewrites=[
            {"kind": "converted_to_utc", "inputPath": path}
            for path in ("/validFrom", "/validUntil", f"{P}/window/start")
        ],
    )
    # Round 15 F15-10 (conformance L4): a request's false on
    # requireAddressMatch or a stopConditions flag is dropped, as the RoE
    # route leaves it out. The same bytes are in equivalents.
    add(
        "r15_10_require_address_match_false",
        "round 15 conformance L4: U2 with requireAddressMatch false builds U2's grant without it, "
        "with the false dropped",
        ptr_set(u2_request(), f"{P}/targets/requireAddressMatch", False),
        ptr_remove(u2_grant(), f"{P}/targets/requireAddressMatch"),
        rewrites=[{"kind": "dropped_redundant", "inputPath": f"{P}/targets/requireAddressMatch"}],
        notes=["names_without_address_match"],
    )
    add(
        "r15_10_stop_condition_false",
        "round 15 conformance L4: U1 with stopConditions onScopeViolation true and "
        "onTargetDegradation false builds with onScopeViolation alone, the false dropped",
        ptr_set(
            u1_request(),
            f"{P}/stopConditions",
            {"onScopeViolation": True, "onTargetDegradation": False},
        ),
        body_set(u1_grant(), "/stopConditions", {"onScopeViolation": True}),
        rewrites=[
            {"kind": "dropped_redundant", "inputPath": f"{P}/stopConditions/onTargetDegradation"}
        ],
        noRewriteAt=[f"{P}/stopConditions/onScopeViolation", f"{P}/stopConditions"],
    )
    add(
        "r15_10_stop_conditions_all_false",
        "round 15 conformance L4: U1 with every stopConditions flag false builds U1's grant, with "
        "no stopConditions member",
        ptr_set(
            u1_request(),
            f"{P}/stopConditions",
            {"onScopeViolation": False, "onTargetDegradation": False},
        ),
        u1_grant(),
        rewrites=[
            {"kind": "dropped_redundant", "inputPath": f"{P}/stopConditions/{flag}"}
            for flag in ("onScopeViolation", "onTargetDegradation")
        ],
        noRewriteAt=[f"{P}/stopConditions"],
    )
    # Round 17 F17-13 (conformance L2): engagementModel names APTS SE-017's
    # models. U1 is one_time; each other value builds U1's grant with it.
    for model in ("recurring", "continuous", "triggered"):
        add(
            f"r17_13_engagement_model_{model}",
            f"round 17 conformance L2: U1 with engagementModel {model} builds U1's grant with it",
            ptr_set(u1_request(), f"{P}/engagementModel", model),
            body_set(u1_grant(), "/engagementModel", model),
            rewriteKinds=["converted_to_utc", "widened_deny"],
            notes=["root_needs_new_version", "shared_address_deny"],
        )
    return out


def equivalents() -> List[Json]:
    out: List[Json] = []
    base = u1_request()

    # Rule (a): equal prefixes aggregate, an identical entry is dropped.
    halves = with_deny(
        base,
        [{"target": "10.0.0.0/25", "reason": "db"}, {"target": "10.0.0.128/25", "reason": "db"}],
    )
    whole = with_deny(base, [{"target": "10.0.0.0/24", "reason": "db"}])
    twice = with_deny(
        base,
        [
            {"target": "10.0.0.0/24", "reason": "db"},
            {"target": ip_range("10.0.0.0/24"), "reason": "db"},
        ],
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
                {
                    "target": domain(n, "name_and_subdomains"),
                    "criticality": "critical",
                    "addresses": listed,
                }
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
    office = ptr_set(
        base,
        f"{P}/targets",
        {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))], "nat64Prefixes": "none"},
    )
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
    e["hardDeny"][0]["categories"] = [
        "pii_phi_datastore",
        "production_database",
        "pii_phi_datastore",
    ]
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

    # Round 15 F15-10 (conformance L4): false on requireAddressMatch or a
    # stopConditions flag builds the same bytes as leaving it out.
    g = ptr_remove(u2_grant(), f"{P}/targets/requireAddressMatch")
    out.append(
        {
            "name": "r15_10_require_address_match_false_or_left_out",
            "about": "round 15 conformance L4: U2 with requireAddressMatch left out, and with it "
            "false, build to the same bytes",
            "requests": [
                ptr_remove(u2_request(), f"{P}/targets/requireAddressMatch"),
                ptr_set(u2_request(), f"{P}/targets/requireAddressMatch", False),
            ],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )
    g = body_set(u1_grant(), "/stopConditions", {"onScopeViolation": True})
    out.append(
        {
            "name": "r15_10_stop_condition_false_or_left_out",
            "about": "round 15 conformance L4: stopConditions with onScopeViolation true, with and "
            "without onTargetDegradation false, build to the same bytes",
            "requests": [
                ptr_set(u1_request(), f"{P}/stopConditions", {"onScopeViolation": True}),
                ptr_set(
                    u1_request(),
                    f"{P}/stopConditions",
                    {"onScopeViolation": True, "onTargetDegradation": False},
                ),
            ],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    )
    out.append(
        {
            "name": "r15_10_stop_conditions_false_or_left_out",
            "about": "round 15 conformance L4: U1 with no stopConditions, with onScopeViolation false, "
            "and with both flags false, build to U1's bytes",
            "requests": [
                u1_request(),
                ptr_set(u1_request(), f"{P}/stopConditions", {"onScopeViolation": False}),
                ptr_set(
                    u1_request(),
                    f"{P}/stopConditions",
                    {"onScopeViolation": False, "onTargetDegradation": False},
                ),
            ],
            "grant": u1_grant(),
            "engagementDigest": engagement_digest(u1_grant()),
        }
    )
    return out


def round_10_equivalents() -> List[Json]:
    # Round 10 R10-3: the /48 and the 48 blocks around the listed prefix
    # build to the same bytes.
    g = v6_grant(SIIT_PIECES, [SIIT_PREFIX])
    return [
        {
            "name": "r10_3_carved_block_or_its_pieces",
            "about": "round 10 R10-3: an allow 2001:db8:a::/48 with 2001:db8:a:64::/96 listed, and the request "
            "written as the 48 blocks around it, build to the same bytes",
            "requests": [
                v6_request([SIIT_BLOCK], [SIIT_PREFIX]),
                v6_request(list(reversed(SIIT_PIECES)), [SIIT_PREFIX]),
            ],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    ]


def round_11_equivalents() -> List[Json]:
    # Round 11 F11-5: the scope written with its carve, or as the carved
    # pieces, builds to the same bytes.
    out = []
    for name, about, carved, pieces, listed, blocks in [
        (
            "r11_1_carved_or_written_as_pieces",
            "round 11 canon R11-1: the /48 on TCP 443 with the host on TCP 22, and the 48 blocks around "
            "2001:db8:a:64::/96 on TCP 443 with the host on TCP 22, build to the same bytes",
            R11_R2,
            R11_R2_PIECES,
            SIIT_PREFIX,
            R11_R2_BLOCKS,
        ),
        (
            "r11_1_carved_or_written_as_pieces_with_a_listed_64",
            "round 11 canon R11-1: the /48 on TCP 443 with the host 2001:db8:a:65::10 on TCP 22, and the 16 "
            "blocks around 2001:db8:a:64::/64 with the host, build to the same bytes",
            R11_64,
            R11_64_PIECES,
            R11_LISTED_64,
            R11_64_BLOCKS,
        ),
    ]:
        g = v6_grant_assets(blocks, [listed])
        out.append(
            {
                "name": name,
                "about": about,
                "requests": [
                    v6_request_assets(tcp_assets(carved), [listed]),
                    v6_request_assets(tcp_assets(pieces), [listed]),
                ],
                "grant": g,
                "engagementDigest": engagement_digest(g),
            }
        )
    return out


def round_12_equivalents() -> List[Json]:
    # Round 12 F12-9 (canon L4): the two /49s around the listed /96, and the
    # 48 blocks written directly, build to the same bytes.
    g = v6_grant(SIIT_PIECES, [SIIT_PREFIX])
    return [
        {
            "name": "r12_two_49s_or_the_48_blocks",
            "about": "round 12 canon L4: allow 2001:db8:a::/49 and 2001:db8:a:8000::/49 with "
            "2001:db8:a:64::/96 listed, and the 48 blocks around it written directly, build to the same "
            "bytes",
            "requests": [
                v6_request(R12_TWO_49S, [SIIT_PREFIX]),
                v6_request(SIIT_PIECES, [SIIT_PREFIX]),
            ],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    ]


def round_12_lowering_equivalents() -> List[Json]:
    # Round 12 F12-11: the lowering /48 and the 48 entries around the listed
    # /96 written directly build to the same bytes.
    g = lowering_grant(L1_PIECES)
    return [
        {
            "name": "r12_lowering_entry_or_its_48_pieces",
            "about": "round 12 conformance L1: a non_production 2001:db8:5a::/48 with 2001:db8:5a:64::/96 "
            "listed, and the 48 entries around it written directly, build to the same bytes",
            "requests": [
                with_crit(v6_request([L1_BLOCK], [L1_LISTED]), lowering([L1_BLOCK])),
                with_crit(v6_request([L1_BLOCK], [L1_LISTED]), lowering(list(reversed(L1_PIECES)))),
            ],
            "grant": g,
            "engagementDigest": engagement_digest(g),
        }
    ]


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
        with_crit(
            base, [{"target": domain("db.example.com", "exact_only"), "criticality": "critical"}]
        ),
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
    # Round 15 F15-10 (conformance L4): a builder drops false on
    # requireAddressMatch (equivalents), and the validator refuses it.
    # addressesUnknown keeps wrong_type for false.
    validate(
        "r15_10_require_address_match_false_in_grant",
        ptr_set(u2_grant(), f"{P}/targets/requireAddressMatch", False),
        "not_canonical",
        f"{P}/targets/requireAddressMatch",
    )
    validate(
        "r15_10_stop_condition_false_in_grant",
        body_set(
            u1_grant(), "/stopConditions", {"onScopeViolation": True, "onTargetDegradation": False}
        ),
        "not_canonical",
        f"{P}/stopConditions/onTargetDegradation",
    )
    build(
        "r15_10_addresses_unknown_false",
        ptr_set(base, f"{P}/hardDeny/1/addressesUnknown", False),
        "wrong_type",
        f"{P}/hardDeny/1/addressesUnknown",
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
        ptr_set(
            base,
            f"{P}/hardDeny/0/target/sharedAddress/hosts",
            ["api.example.com", "login.idp.example.com"],
        ),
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
                {
                    "target": domain("db.example.com", "exact_only"),
                    "reason": "db",
                    "addresses": ["192.0.2.1/32"],
                },
                {
                    "target": domain("db.example.com", "exact_only"),
                    "reason": "db",
                    "addressesUnknown": True,
                },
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
            domain(
                "app.example.com", "exact_only", approvalReference="SOW #31", services=tcp("8443")
            ),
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
        build(
            f"x19_{member.rsplit('/', 1)[1]}_{value}",
            ptr_set(base, f"{P}{member}", value),
            "wrong_type",
            f"{P}{member}",
        )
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
    validate(
        "w14_require_address_match_in_grant", g, "not_canonical", f"{P}/targets/requireAddressMatch"
    )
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
    validate(
        "x7_self_acknowledged_class_missing",
        office,
        "not_canonical",
        f"{P}/targets/acknowledgedRanges",
    )
    # Round 9 R9-5: nat64Prefixes is required in every request, an
    # IPv4-only one with no names too.
    build(
        "r9_5_office_network_without_nat64_prefixes",
        ptr_set(
            base, f"{P}/targets", {"assets": [ip_range("192.168.10.0/24", services=tcp("443"))]}
        ),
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
    validate(
        "r9_2_waiver_outside_the_three",
        waived(["/hard_deny_list"], True),
        "roe_waiver_invalid",
        f"{wp}/0",
    )
    validate(
        "r9_2_waiver_named_twice",
        waived(["/targets/api", "/targets/api"], True),
        "roe_waiver_invalid",
        f"{wp}/1",
    )
    validate(
        "r9_2_waiver_without_roe_digest",
        waived(["/targets/cloud"], False),
        "roe_waiver_invalid",
        wp,
    )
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
    build(
        "r9_4_approver_without_contact",
        ptr_set(base, apr, [{"name": "Dana Lee"}]),
        "missing_member",
        f"{apr}/0/contact",
    )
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
    build(
        "r9_8_local_valid_from_repeated",
        ptr_set(base, "/validFrom", repeated),
        "time_invalid",
        "/validFrom",
    )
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
    # Round 10 R10-3: translator prefixes stay out of every signed block.
    validate(
        "r10_3_uncarved_allow_block",
        v6_grant([SIIT_BLOCK], [SIIT_PREFIX]),
        "not_canonical",
        f"{P}/targets/assets/0",
    )
    validate(
        "r10_3_grant_lists_a_table_range",
        body_set(u1_grant(), "/targets/nat64Prefixes", ["64:ff9b::/96"]),
        "not_canonical",
        f"{P}/targets/nat64Prefixes",
    )
    build(
        "r10_3_allow_block_inside_a_listed_prefix",
        v6_request(["2001:db8:a:64::/112"], [SIIT_PREFIX]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/0",
    )
    build(
        "r10_3_allow_block_equal_to_a_listed_prefix",
        v6_request([SIIT_PREFIX], [SIIT_PREFIX]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/0",
    )
    build(
        "r10_3_local_use_sub_prefix_listed",
        ptr_set(base, f"{P}/targets/nat64Prefixes", ["64:ff9b:1:5::/96"]),
        "nat64_prefix_invalid",
        f"{P}/targets/nat64Prefixes/0",
    )
    listed_wide = ptr_set(base, f"{P}/targets/nat64Prefixes", ["2001:db8:64::/96"])
    build(
        "r10_3_deny_over_a_listed_prefix",
        with_deny(listed_wide, [{"target": "2001:db8::/32", "reason": "lab"}]),
        "address_embeds_ipv4",
        f"{P}/hardDeny/0/target",
    )
    listed_siit = ptr_set(base, f"{P}/targets/nat64Prefixes", [SIIT_PREFIX])
    build(
        "r10_3_deny_64_over_siit_dc_prefix",
        with_deny(listed_siit, [{"target": "2001:db8:a:64::/64", "reason": "lab"}]),
        "address_embeds_ipv4",
        f"{P}/hardDeny/0/target",
    )
    build(
        "r10_3_raising_64_over_siit_dc_prefix",
        with_crit(listed_siit, [{"target": "2001:db8:a:64::/64", "criticality": "critical"}]),
        "address_embeds_ipv4",
        f"{P}/assetCriticality/assets/0/target",
    )
    build(
        "r10_3_entry_addresses_over_siit_dc_prefix",
        with_deny(
            listed_siit,
            [
                {
                    "target": domain("lab.example.com", "exact_only"),
                    "reason": "lab",
                    "addresses": ["2001:db8:a:64::/64"],
                }
            ],
        ),
        "address_embeds_ipv4",
        f"{P}/hardDeny/0/addresses",
    )
    build(
        "r10_3_mark_block_over_siit_dc_prefix",
        ptr_set(
            ptr_set(
                listed_siit, f"{P}/hardDeny/0/addresses", ["203.0.113.10/32", "2001:db8:a:64::/64"]
            ),
            f"{P}/hardDeny/0/target/sharedAddress/addresses",
            ["203.0.113.10/32", "2001:db8:a:64::/64"],
        ),
        "address_embeds_ipv4",
        f"{P}/hardDeny/0/target/sharedAddress/addresses/1",
    )
    # Round 10 R10-5: a value other than the three is still refused.
    build(
        "r10_5_unknown_category_value",
        ptr_set(base, f"{P}/hardDenyCategories/control_system", "known"),
        "deny_category_value_unknown",
        f"{P}/hardDenyCategories/control_system",
    )
    # Round 10 R10-12: equal domain entries still overlap through a name,
    # and a domain entry and an equal ipRange entry through a block.
    sis = {"reason": "Student records system", "categories": SIS_CATEGORIES}
    cats = dict(NONE_IN_SCOPE, pii_phi_datastore="listed", production_database="listed")
    r = ptr_set(
        base,
        f"{P}/hardDeny",
        [
            dict(
                sis,
                target=domain("sis.uni.example", "name_and_subdomains"),
                addresses=["10.64.20.0/27"],
            ),
            dict(
                sis, target=domain("api.sis.uni.example", "exact_only"), addresses=["10.64.20.0/27"]
            ),
        ],
    )
    build(
        "r10_12_equal_names_one_under_the_other",
        ptr_set(r, f"{P}/hardDenyCategories", cats),
        "equal_entries_overlap",
        f"{P}/hardDeny/0",
    )
    r = ptr_set(
        base,
        f"{P}/hardDeny",
        [
            dict(sis, target=domain("sis.uni.example", "exact_only"), addresses=["10.64.20.0/27"]),
            dict(sis, target="10.64.20.0/27"),
        ],
    )
    build(
        "r10_12_equal_name_and_range_share_a_block",
        ptr_set(r, f"{P}/hardDenyCategories", cats),
        "equal_entries_overlap",
        f"{P}/hardDeny/1",
    )
    # Round 11 F11-5 (canon R11-2): a written block inside or equal to a
    # listed prefix is refused at its own path, even beside its sibling or
    # inside a wider written block.
    build(
        "r11_2_allow_block_equal_to_a_listed_prefix_beside_its_sibling",
        v6_request(["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"], [SIIT_PREFIX]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/0",
    )
    build(
        "r11_2_allow_block_inside_a_listed_prefix_and_a_wider_block",
        v6_request([SIIT_BLOCK, "2001:db8:a:64::/112"], [SIIT_PREFIX]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/1",
    )
    build(
        "r11_2_allow_block_covered_by_two_listed_prefixes",
        v6_request_assets(tcp_assets(R11_R3), [SIIT_PREFIX, "2001:db8:a:64:0:1::/96"]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/1",
    )
    # The validator: canon R11-1's cover before any carve holds the listed
    # /96 as one block, refused at that block.
    k = R11_R2_UNCARVED.index(ip_range(SIIT_PREFIX, services=tcp("443")))
    validate(
        "r11_1_uncarved_cover_holds_the_listed_prefix",
        v6_grant_assets(R11_R2_UNCARVED, [SIIT_PREFIX]),
        "address_embeds_ipv4",
        f"{P}/targets/assets/{k}",
    )
    # Round 11 F11-10: customerReference follows the text rule.
    build(
        "r11_10_customer_reference_with_a_leading_space",
        ptr_set(base, f"{P}/customerReference", " PO 4500012345"),
        "text_invalid",
        f"{P}/customerReference",
    )
    # Round 12 F12-8 (canon L3): a text may not start with a character that
    # prints as nothing.
    build(
        "r12_customer_reference_starts_with_zero_width_space",
        ptr_set(base, f"{P}/customerReference", ZWSP + "PO 4500012345"),
        "text_invalid",
        f"{P}/customerReference",
    )
    # Round 12 F12-9 (canon L5): the validator aggregates the grant's allow
    # blocks first. The listed /96 and its sibling aggregate to the /95,
    # which strictly holds the listed prefix: not_canonical, at the first
    # block inside it. The build-stage twin is
    # r11_2_allow_block_equal_to_a_listed_prefix_beside_its_sibling.
    validate(
        "r12_validate_sibling_96s_beside_a_listed_96",
        v6_grant(["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"], [SIIT_PREFIX]),
        "not_canonical",
        f"{P}/targets/assets/0",
    )
    # Round 12 F12-11 (conformance L1): the validator refuses an uncarved
    # lowering block, because a builder carves it. A lowering entry inside
    # or equal to the listed prefix is refused at its own path, and a
    # raising entry around it stays refused: the builder never carves it.
    validate(
        "r12_validate_uncarved_lowering_48",
        lowering_grant([L1_BLOCK]),
        "not_canonical",
        f"{P}/assetCriticality/assets/0/target/prefix",
    )
    build(
        "r12_lowering_entry_equal_to_a_listed_prefix",
        with_crit(v6_request([L1_BLOCK], [L1_LISTED]), lowering([L1_LISTED])),
        "address_embeds_ipv4",
        f"{P}/assetCriticality/assets/0/target",
    )
    build(
        "r12_raising_entry_around_a_listed_96",
        with_crit(
            v6_request([L1_BLOCK], [L1_LISTED]),
            [{"target": L1_BLOCK, "criticality": "critical"}],
        ),
        "address_embeds_ipv4",
        f"{P}/assetCriticality/assets/0/target",
    )
    # Round 13 F13-6 (bypass L3, canon L2): a text may not start or end with
    # any Default_Ignorable_Code_Point.
    hangul, selector, joiner = R13_INVISIBLE
    build(
        "r13_6_hangul_filler_as_escalation_contact",
        ptr_set(base, f"{P}/escalation/contacts/0/contact", hangul),
        "text_invalid",
        f"{P}/escalation/contacts/0/contact",
    )
    build(
        "r13_6_reason_ends_with_a_variation_selector",
        ptr_set(base, f"{P}/hardDeny/1/reason", "x" + selector),
        "text_invalid",
        f"{P}/hardDeny/1/reason",
    )
    build(
        "r13_6_customer_reference_starts_with_a_grapheme_joiner",
        ptr_set(base, f"{P}/customerReference", joiner + "x"),
        "text_invalid",
        f"{P}/customerReference",
    )
    # Round 13 F13-8 (canon L3): in a criticality list with below-default
    # range entries, the test for a lowering block that holds a listed
    # translator prefix runs on the whole list first, so entry 3's refusal
    # is reported though entries 0 and 1 are out of order. No two of the
    # blocks are siblings, so none aggregates with entry 3.
    validate(
        "r13_8_lowering_test_before_the_order",
        body_set(
            lowering_grant([]),
            "/assetCriticality/assets",
            [
                {"target": ip_range("2001:db8:7c::/48"), "criticality": "non_production"},
                {"target": ip_range("2001:db8:70::/48"), "criticality": "non_production"},
                {"target": ip_range("2001:db8:78::/48"), "criticality": "non_production"},
                {"target": ip_range(L1_BLOCK), "criticality": "non_production"},
            ],
        ),
        "not_canonical",
        f"{P}/assetCriticality/assets/3/target/prefix",
    )
    # Round 13 F13-9 (conformance L7): the root builder refuses
    # none_in_scope for a key that an entry carries when an allow selector
    # reaches that entry. The validator accepts the same grant (signed).
    build(
        "r13_9_reached_entry_stated_none_in_scope",
        r13_campus_request(R13_SIS, "none_in_scope"),
        "deny_category_mismatch",
        f"{P}/hardDenyCategories/pii_phi_datastore",
    )
    # Round 16 F16-14 (conformance L1): reach respects requireAddressMatch.
    # Without the flag the allow name reaches the entry; with it, a name
    # reaches an entry marked addressesUnknown, and an allow block reaches a
    # listed address it holds.
    for name, entry, require in [
        ("r16_14_names_without_address_match_reach", r16_cbs(["10.50.0.0/16"]), False),
        ("r16_14_address_match_reaches_addresses_unknown", r16_cbs(None), True),
        ("r16_14_address_match_block_reaches_listed_address", r16_cbs(["198.51.100.10/32"]), True),
    ]:
        build(
            name,
            r16_bank_request(entry, require),
            "deny_category_mismatch",
            f"{P}/hardDenyCategories/production_database",
        )
    # Round 13 F13-11 (conformance L4): a mark may list 4096 hosts.
    build(
        "r13_11_mark_with_4097_hosts",
        ptr_set(
            base,
            f"{P}/hardDeny/0/target/sharedAddress/hosts",
            [f"h{n:04}.example.com" for n in range(4097)],
        ),
        "list_too_long",
        f"{P}/hardDeny/0/target/sharedAddress/hosts",
    )
    # Round 15 F15-13 (conformance L9): an entry's addresses and a mark's
    # addresses hold 4096 blocks after merging; 4097 blocks that never merge
    # are list_too_long. The mark sits on an entry whose /8 holds them all.
    blocks = [f"10.{i // 128}.{(i % 128) * 2}.0/24" for i in range(4097)]
    build(
        "r15_13_entry_with_4097_addresses",
        ptr_set(base, f"{P}/hardDeny/1/addresses", blocks),
        "list_too_long",
        f"{P}/hardDeny/1/addresses",
    )
    r = ptr_set(base, f"{P}/hardDeny/0/addresses", ["10.0.0.0/8"])
    build(
        "r15_13_mark_with_4097_addresses",
        ptr_set(r, f"{P}/hardDeny/0/target/sharedAddress/addresses", blocks),
        "list_too_long",
        f"{P}/hardDeny/0/target/sharedAddress/addresses",
    )
    # Round 14 F14-9 (conformance L1): a grant writes whole seconds with Z,
    # so an all-zero fraction there is not_canonical. A non-zero fraction
    # stays time_fraction_not_allowed, and a fraction on a local time with
    # no offset stays time_invalid.
    validate(
        "r14_9_validator_zero_fraction",
        ptr_set(u1_grant(), "/validFrom", "2027-03-08T14:00:00.000Z"),
        "not_canonical",
        "/validFrom",
    )
    build(
        "r14_9_nonzero_fraction",
        ptr_set(base, "/validFrom", "2027-03-08T14:00:00.001Z"),
        "time_fraction_not_allowed",
        "/validFrom",
    )
    build(
        "r14_9_local_time_with_zero_fraction",
        ptr_set(base, "/validFrom", "2027-03-08T14:00:00.000"),
        "time_invalid",
        "/validFrom",
    )
    # Round 14 F14-19 (conformance L6): a deny cell copied from a
    # spreadsheet with a port or a scheme keeps its family's code at the
    # string's path; the detail says to write the host name alone.
    for name, cell, code in [
        ("r14_19_deny_shorthand_with_port", "edi.partnerco.example:443", "address_invalid"),
        ("r14_19_deny_shorthand_with_scheme", "https://edi.partnerco.example", "prefix_invalid"),
    ]:
        build(name, ptr_set(base, f"{P}/hardDeny/1/target", cell), code, f"{P}/hardDeny/1/target")
    # Round 17 F17-13 (conformance L2): SE-017's "scheduled recurring" is
    # written recurring; any other value is engagement_model_unknown.
    build(
        "r17_13_engagement_model_scheduled_recurring",
        ptr_set(base, f"{P}/engagementModel", "scheduled_recurring"),
        "engagement_model_unknown",
        f"{P}/engagementModel",
    )
    validate(
        "r17_13_engagement_model_scheduled_recurring_in_grant",
        body_set(u1_grant(), "/engagementModel", "scheduled_recurring"),
        "engagement_model_unknown",
        f"{P}/engagementModel",
    )
    # Round 19 F19-2: 192.0.0.0/3 and 224.0.0.0/3 aggregate to 192.0.0.0/2,
    # which overlaps the forbidden 224.0.0.0/4. The allow-block checks run on
    # the canonical block, and the refusal names the first written selector,
    # in request order, that formed it, though 192.0.0.0/3 alone touches no
    # forbidden range. The detail names the written blocks.
    left, right = ipaddress.ip_network("192.0.0.0/3"), ipaddress.ip_network("224.0.0.0/3")
    joined = list(ipaddress.collapse_addresses([left, right]))
    assert joined == [ipaddress.ip_network("192.0.0.0/2")], joined
    assert joined[0].overlaps(ipaddress.ip_network("224.0.0.0/4"))
    assert not any(
        left.overlaps(ipaddress.ip_network(f))
        for f in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")
    )
    build(
        "r19_2_aggregated_block_forbidden",
        ptr_set(
            base,
            f"{P}/targets/assets",
            [
                ip_range("192.0.0.0/3", services=tcp("443")),
                ip_range("224.0.0.0/3", services=tcp("443")),
            ],
        ),
        "address_range_forbidden",
        f"{P}/targets/assets/0",
    )
    return out


def signed() -> List[Json]:
    out: List[Json] = []
    grant = u1_grant()

    def add(
        name: str, about: str, doc: Json, result: Json, pin: bool = False, reproduce: bool = False
    ) -> None:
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
            case["signWith"] = {
                "key": "client",
                "verificationMethod": doc["proof"]["verificationMethod"],
                "created": CREATED,
            }
        out.append(case)

    add(
        "u1_signed",
        "U1 signed by its did:key issuer",
        sign(grant, CLIENT, CLIENT.vm, CREATED),
        "ok",
        reproduce=True,
    )
    tampered = ptr_set(sign(grant, CLIENT, CLIENT.vm, CREATED), f"{P}/roeVersion", 2)
    add(
        "u1_tampered",
        "U1 signed, then roeVersion changed",
        tampered,
        {"code": "proof_invalid", "path": "/proof"},
    )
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
    waiver = body_set(
        grant, "/authorization/roeDigest", digest_of_text("Rules of engagement, version 1")
    )
    waiver = body_set(
        waiver, "/authorization/roeWaived", ["/credential_policy", "/targets/api", "/targets/cloud"]
    )
    add(
        "r9_2_waivers_with_roe_digest",
        "round 9 R9-2: roeWaived names the three waivable sections and the grant has roeDigest",
        sign(waiver, CLIENT, CLIENT.vm, CREATED),
        "ok",
        reproduce=True,
    )
    # Round 10 R10-3: the carved grant signs and verifies; the validator
    # accepts the 48 blocks.
    carved = v6_grant(SIIT_PIECES, [SIIT_PREFIX])
    add(
        "r10_3_carved_grant_signed",
        "round 10 R10-3: the 48 blocks around a listed SIIT-DC prefix, signed by the client",
        sign(carved, CLIENT, CLIENT.vm, CREATED),
        "ok",
        reproduce=True,
    )
    # Round 13 F13-9 (conformance L7): only the root builders refuse a
    # contradicted none_in_scope; the validator accepts the grant.
    add(
        "r13_9_validator_accepts_reached_none_in_scope",
        "round 13 conformance L7: none_in_scope beside an entry the campus allow selector "
        "reaches, which buildGrant refuses, validates and verifies",
        sign(r13_campus_grant(R13_SIS, "none_in_scope"), CLIENT, CLIENT.vm, CREATED),
        "ok",
        reproduce=True,
    )
    # Round 14 F14-13 (canon R14-6): verification reads a proof's created
    # with the core's grammar, so -00:00 names one instant, the same as Z.
    # signGrant writes created with Z, so this proof is signed here only.
    add(
        "r14_13_created_minus_zero",
        "round 14 canon R14-6: a grant proof whose created is written 2026-04-17T12:00:00-00:00 "
        "verifies, read as 2026-04-17T12:00:00Z",
        sign(grant, CLIENT, CLIENT.vm, "2026-04-17T12:00:00-00:00"),
        "ok",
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


BOM = "\ufeff"
# Round 12: a zero width space, written in the file as the escape \u200b.
ZWSP = "\u200b"


def texts() -> List[Json]:
    """Round 11 F11-9 (canon R11-5): the text forms of build and validate
    skip one leading byte order mark (U+FEFF, RFC 8259 section 8.1). Each
    case lists texts that give one answer. The texts are files as an editor
    saves them: JSON with two-space indents and a final newline."""
    grant = sign(u1_grant(), CLIENT, CLIENT.vm, CREATED)
    grant_file = json.dumps(grant, indent=2, ensure_ascii=False) + "\n"
    request_file = json.dumps(u1_request(), indent=2, ensure_ascii=False) + "\n"
    assert BOM not in grant_file and BOM not in request_file
    return [
        {
            "name": "r11_5_signed_grant_file_with_a_byte_order_mark",
            "about": "round 11 canon R11-5: U1's signed grant as a file, with and without one leading byte order "
            "mark, validates with the same engagement digest",
            "stage": "validate",
            "texts": [grant_file, BOM + grant_file],
            "engagementDigest": engagement_digest(grant),
        },
        {
            "name": "r11_5_request_file_with_a_byte_order_mark",
            "about": "round 11 canon R11-5: U1's request as a file, with and without one leading byte order mark, "
            "builds U1's grant",
            "stage": "build",
            "texts": [request_file, BOM + request_file],
            "grant": u1_grant(),
            "engagementDigest": engagement_digest(u1_grant()),
        },
        {
            "name": "r11_5_two_byte_order_marks",
            "about": "round 11 canon R11-5: two leading byte order marks are refused, in both text forms",
            "stage": "both",
            "texts": [BOM + BOM + grant_file, BOM + BOM + request_file],
            "code": "json_invalid",
            "path": "",
        },
        {
            "name": "r11_5_byte_order_mark_not_at_the_start",
            "about": "round 11 canon R11-5: a byte order mark after white space, between tokens or at the end is "
            "refused",
            "stage": "both",
            "texts": [" " + BOM + grant_file, "{" + BOM + grant_file[1:], grant_file + BOM],
            "code": "json_invalid",
            "path": "",
        },
    ]


# Round 13 F13-3 (canon M1): each record is measured on its own, after the
# whole request is parsed. The size grant is U1 plus 1200 domain deny
# entries, each with a reason of 200 Cyrillic letters (2 bytes each in
# UTF-8, 6 bytes each as Python's json.dumps escapes them).
CYRILLIC = "абвгдежзийклмнопрстуфхцчшщъыьэюя"
R13_REASON = (CYRILLIC * 7)[:200]
SUB_AGENT = Key("sub-agent")
MIB = 1 << 20


# Round 15: a list of thousands of blocks is stored as a rule, so the file
# stays small. A case's "generated" items each set the member at "path", an
# RFC 6901 pointer into the case, to "count" prefixes, the i-th (from 0)
# being "first" with its address raised by i * "stride".
GENERATED_NOTE = (
    "generated (round 15): a list of thousands of IPv4 blocks is stored as a rule; each item sets the case "
    "member at path, an RFC 6901 pointer into the case, to count prefixes, the i-th (from 0) being first with "
    "its address raised by i * stride."
)
RULE_FIRST = "10.0.0.0/24"
RULE_STRIDE = 512
RULE_MIN = 1000


def rule_blocks(rule: Json) -> List[str]:
    net = ipaddress.ip_network(rule["first"])
    base = int(net.network_address)
    return [
        f"{ipaddress.IPv4Address(base + i * rule['stride'])}/{net.prefixlen}"
        for i in range(rule["count"])
    ]


def expand_generated(case: Json) -> Json:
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


def compact(case: Json) -> Json:
    """Store each list of RULE_MIN or more blocks that the rule gives as the
    rule, and check that expanding the stored case gives the case back."""
    if not isinstance(case, dict):
        return case
    out = copy.deepcopy(case)
    rules: List[Json] = []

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
                walk(value, f"{path}/{i}")

    walk(out, "")
    if rules:
        assert "generated" not in case
        out["generated"] = rules
        if expand_generated(out) != case:
            raise SystemExit("a generated list does not expand to its case")
    return out


def size_grant() -> Json:
    """U1's grant, its own deny entries and statement kept, with 1200 more
    deny entries that carry no category, in canonical order (name bytes)."""
    g = u1_grant()
    extra = [
        {
            "target": domain(f"d{n:04}.example.com", "name_and_subdomains"),
            "reason": R13_REASON,
            "addressesUnknown": True,
        }
        for n in range(1200)
    ]
    deny = ptr_get(g, f"{P}/hardDeny") + extra
    deny.sort(key=lambda e: (e["target"]["name"].encode(), e["target"]["wildcardPolicy"]))
    return body_set(g, "/hardDeny", deny)


def identity_sub_grant(root: Json) -> Json:
    """A sub-grant that narrows nothing: the root's body, issued by the
    root's subject to a sub-agent, bound to the root's digest."""
    sub = copy.deepcopy(root)
    sub["id"] = "urn:uuid:00000000-0000-4000-8000-000000000131"
    sub["issuer"] = root["credentialSubject"]["id"]
    sub["credentialSubject"]["id"] = SUB_AGENT.did
    sub["credentialSubject"]["parentEngagementDigest"] = engagement_digest(root)
    return sub


def write_sizes() -> None:
    """test-vectors/engagement-grant/sizes.json: the stored size vectors of
    3.9 (section 10, Sizes). The two grants are written compact, each on one
    line, so the file stays near their own size."""
    grant = size_grant()
    sub = identity_sub_grant(grant)
    grant_jcs = len(jcs(grant))
    assert grant_jcs < MIB, grant_jcs
    assert len(jcs(sub)) < MIB
    python_request = len(json.dumps({"fn": "validateGrant", "grant": grant}).encode("utf-8"))
    assert python_request > MIB, python_request
    chain_request = len(jcs({"fn": "checkChain", "grants": [grant, sub]}))
    assert chain_request > MIB, chain_request
    spaces = 420_000
    assert spaces + grant_jcs > MIB
    statuses = {
        f"https://status.example.com/lists/{n}": {"id": f"https://status.example.com/lists/{n}"}
        for n in range(129)
    }
    doc = {
        "description": (
            "Engagement grant size vectors (profile 1, design record 3.9, round 13 F13-3). Each "
            "record is at most 1 MiB, measured after the whole request is parsed: a record given "
            "as a value as its JCS form, a record given as text as written, after one leading "
            "byte order mark. grant: U1's grant with 1200 more domain deny entries, each with a "
            "200-letter Cyrillic reason, stored expanded; validateGrant on it as a value gives "
            "engagementDigest in every language, though Python's request text is "
            "validateRequestPythonBytes long. subGrant: its identity sub-grant; checkChain on "
            "[grant, subGrant] is accepted, though the request's JCS form is "
            "chain.requestJcsBytes long. indentedText: the grant's JCS text after leadingSpaces "
            "spaces, given as text, is too_large. statusLists: 129 credentials are list_too_long "
            "at path. statusListsShapes (round 14 F14-11): a statusLists that is not an object is "
            "trust_input_invalid at /statusLists. Written by scripts/gen_engagement_grant_vectors.py."
        ),
        "profile": PROFILE,
        "grant": "@@GRANT@@",
        "engagementDigest": engagement_digest(grant),
        "grantJcsBytes": grant_jcs,
        "validateRequestPythonBytes": python_request,
        "subGrant": "@@SUB@@",
        "subGrantEngagementDigest": engagement_digest(sub),
        "subAgent": SUB_AGENT.did,
        "chain": {
            "grants": ["grant", "subGrant"],
            "result": "ok",
            "requestJcsBytes": chain_request,
        },
        "indentedText": {
            "grant": "grant",
            "leadingSpaces": spaces,
            "textBytes": spaces + grant_jcs,
            "code": "too_large",
            "path": "",
        },
        "statusLists": {"credentials": statuses, "code": "list_too_long", "path": "/statusLists"},
        "statusListsShapes": [
            {"statusLists": shape, "code": "trust_input_invalid", "path": "/statusLists"}
            for shape in ([], "x")
        ],
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    compact = {
        '"@@GRANT@@"': json.dumps(grant, ensure_ascii=False, separators=(",", ":")),
        '"@@SUB@@"': json.dumps(sub, ensure_ascii=False, separators=(",", ":")),
    }
    for mark, value in compact.items():
        assert text.count(mark) == 1
        text = text.replace(mark, value)
    (OUT / "sizes.json").write_text(text, encoding="utf-8")
    print(f"sizes.json: written (grant {grant_jcs} bytes, chain request {chain_request} bytes)")


def main() -> None:
    doc = {
        "description": (
            "Engagement grant record vectors (profile 1): builds, equivalent requests, refusals, signed "
            "grants and texts. Written by scripts/gen_engagement_grant_vectors.py; every grant is written "
            "by hand from the design record, and every digest and proof is computed by that script. "
            "texts: the text forms of build and validate (stage build, validate or both), each text "
            "given as a file holds it; \\ufeff is a byte order mark. " + GENERATED_NOTE
        ),
        "profile": PROFILE,
        "dataVersions": DATA_VERSIONS,
        "keys": {"client": CLIENT.to_json(), "operator": OPERATOR.to_json()},
        "builds": builds(),
        "equivalents": equivalents()
        + round_10_equivalents()
        + round_11_equivalents()
        + round_12_equivalents()
        + round_12_lowering_equivalents(),
        "refusals": refusals(),
        "signed": signed(),
        "texts": texts(),
    }
    for group in ("builds", "equivalents", "refusals", "signed", "texts"):
        doc[group] = [compact(case) for case in doc[group]]
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    # A byte order mark appears only inside the texts' strings; write it as
    # the escape \ufeff, so the file shows it and starts with none. A zero
    # width space is written as \u200b for the same reason, and so are round
    # 13's characters that print as nothing.
    text = text.replace(BOM, "\\ufeff").replace(ZWSP, "\\u200b")
    for c in R13_INVISIBLE:
        text = text.replace(c, f"\\u{ord(c):04x}")
    (OUT / "grants.json").write_text(text, encoding="utf-8")
    print("grants.json: written")
    write_sizes()


if __name__ == "__main__":
    main()
