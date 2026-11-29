#!/usr/bin/env python3
"""
Generate test-vectors/delegation-chain/vector.json.

These vectors pin delegation chain verification (Specification 9.3) across every
SDK. Each case is a signed Vouch Credential whose `delegationChain` links embed
the signed grant they came from (`parentCredential`), an evaluation time, and
the expected verdict of `verify_delegation_chain`: null for a valid chain, or
the reason code a verifier must return.

Every identity is a did:key derived from a fixed seed, every timestamp and id is
fixed, and eddsa-jcs-2022 is deterministic, so the file is byte-for-byte
reproducible. Python is the reference: the expected codes are computed by
`vouch.verifier.verify_delegation_chain` and also asserted against the intended
code for each case, so a generator run cannot silently change a verdict.

Run: python scripts/gen_delegation_chain_vectors.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import data_integrity, multikey, vc  # noqa: E402
from vouch.signer import Signer, _clamp_to_parent_window  # noqa: E402
from vouch.verifier import verify_delegation_chain  # noqa: E402

OUT = ROOT / "test-vectors" / "delegation-chain" / "vector.json"

T0 = datetime(2026, 11, 10, 0, 0, 0, tzinfo=timezone.utc)
NOW = "2026-11-10T12:00:00Z"
CAL = "https://calendar.example.com/team"


def _signer(name: str) -> Signer:
    seed = hashlib.sha256(f"vouch-delegation-chain-vector:{name}".encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    did = "did:key:" + multikey.encode_ed25519_public(raw_pub)
    return Signer(private_key=jwk.JWK.from_pyca(priv).export_private(), did=did)


def _issue(
    signer: Signer,
    intent: Dict[str, Any],
    cid: str,
    *,
    valid_seconds: int = 86400,
    valid_from: datetime = T0,
    parent: Optional[Dict[str, Any]] = None,
    chain: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Sign exactly as Signer.sign does, with a fixed proof `created`."""
    if parent is not None:
        chain = signer._extend_delegation_chain_from_parent(parent, intent)
        valid_from, valid_seconds = _clamp_to_parent_window(parent, valid_from, valid_seconds)
    cred = vc.build_vouch_credential(
        issuer_did=signer.did,
        intent=intent,
        valid_seconds=valid_seconds,
        delegation_chain=chain or None,
        credential_id=cid,
        valid_from=valid_from,
    )
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id(), created=valid_from
    )
    return cred


def _link(parent: Dict[str, Any], subject: str, child_intent: Dict[str, Any]) -> Dict[str, Any]:
    """A link in the exact shape Signer builds, for hand-built (attack) chains."""
    return {
        "issuer": parent["issuer"],
        "subject": subject,
        "intent": child_intent,
        "validFrom": parent.get("validFrom"),
        "validUntil": parent.get("validUntil"),
        "parentProofValue": parent["proof"]["proofValue"][:64],
        "parentCredential": parent,
    }


def build() -> Dict[str, Any]:
    root, a, b, mallory = (_signer(n) for n in ("root", "a", "b", "mallory"))

    root_grant = _issue(
        root,
        {
            "action": ["read", "update"],
            "target": "calendar",
            "resource": CAL,
            "delegatee": a.did,
            "rate": {"limit": 10, "window": "PT1H"},
        },
        "urn:uuid:00000000-0000-4000-8000-000000000001",
    )
    a_grant = _issue(
        a,
        {
            "action": "read",
            "target": "calendar",
            "resource": CAL,
            "delegatee": b.did,
            "rate": {"limit": 5, "window": "PT1H"},
        },
        "urn:uuid:00000000-0000-4000-8000-000000000002",
        parent=root_grant,
    )
    read_events = {"action": "read", "target": "calendar", "resource": CAL + "/events"}
    leaf = _issue(
        b, dict(read_events), "urn:uuid:00000000-0000-4000-8000-000000000003", parent=a_grant
    )
    links = leaf["credentialSubject"]["delegationChain"]

    def forged(signer, intent, chain, cid, **kw):
        return _issue(signer, intent, cid, chain=chain, **kw)

    cases: List[Dict[str, Any]] = []
    default_roots = [root.did]

    def case(name, credential, expected, now=NOW, note="", roots=None):
        roots = roots or default_roots
        got = verify_delegation_chain(
            credential,
            now=datetime.fromisoformat(now.replace("Z", "+00:00")),
            trusted_roots=roots,
        )
        if got != expected:
            raise SystemExit(f"{name}: reference returned {got!r}, intended {expected!r}")
        cases.append(
            {
                "name": name,
                "note": note,
                "now": now,
                "trustedRoots": roots,
                "credential": credential,
                "expected": expected,
            }
        )

    case("valid_two_hop", leaf, None, note="root -> a -> b, each step narrows")

    t = copy.deepcopy(links)
    t[0]["parentCredential"]["proof"]["proofValue"] = a_grant["proof"]["proofValue"]
    case(
        "forged_grant_signature",
        forged(b, dict(read_events), t, "urn:uuid:00000000-0000-4000-8000-000000000010"),
        "delegation_signature_invalid",
        note="the root grant carries a signature that is not the root's",
    )

    t = copy.deepcopy(links)
    t[0]["parentCredential"]["credentialSubject"]["intent"]["action"] = ["read", "update", "delete"]
    case(
        "tampered_root_grant",
        forged(b, dict(read_events), t, "urn:uuid:00000000-0000-4000-8000-000000000011"),
        "delegation_signature_invalid",
        note="the root grant's action set was edited after signing",
    )

    t = copy.deepcopy(links)
    t[1]["parentCredential"]["credentialSubject"]["intent"]["action"] = "update"
    case(
        "tampered_intermediate_grant",
        forged(
            b,
            {"action": "update", "target": "calendar", "resource": CAL},
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000012",
        ),
        "delegation_signature_invalid",
        note="the a -> b grant was edited after signing",
    )

    for dim, intent in (
        ("action", {"action": "delete", "target": "calendar", "resource": CAL}),
        ("target", {"action": "read", "target": "payroll", "resource": CAL}),
        (
            "resource",
            {"action": "read", "target": "calendar", "resource": "https://calendar.example.com"},
        ),
        (
            "rate",
            {
                "action": "read",
                "target": "calendar",
                "resource": CAL,
                "rate": {"limit": 100, "window": "PT1H"},
            },
        ),
    ):
        case(
            f"widened_leaf_{dim}",
            forged(
                a,
                intent,
                [_link(root_grant, a.did, intent)],
                f"urn:uuid:00000000-0000-4000-8000-0000000002{len(cases):02d}",
            ),
            f"scope_exceeds_parent:{dim}",
            note=f"a's own credential is broader than the root grant on {dim}",
        )

    widened = {
        "action": ["read", "update", "delete"],
        "target": "calendar",
        "resource": CAL,
        "delegatee": b.did,
    }
    wide_grant = forged(
        a,
        widened,
        [_link(root_grant, a.did, widened)],
        "urn:uuid:00000000-0000-4000-8000-000000000030",
    )
    delete_intent = {"action": "delete", "target": "calendar", "resource": CAL}
    case(
        "widened_intermediate_grant",
        forged(
            b,
            delete_intent,
            [_link(root_grant, a.did, widened), _link(wide_grant, b.did, delete_intent)],
            "urn:uuid:00000000-0000-4000-8000-000000000031",
        ),
        "scope_exceeds_parent:action",
        note="a re-delegates more actions than it was granted",
    )

    short_grant = _issue(
        root,
        {"action": "read", "target": "calendar", "resource": CAL, "delegatee": a.did},
        "urn:uuid:00000000-0000-4000-8000-000000000040",
        valid_from=T0 + timedelta(hours=11),
        valid_seconds=7200,
    )
    case(
        "leaf_outlives_grant",
        forged(
            a,
            {"action": "read", "target": "calendar", "resource": CAL},
            [_link(short_grant, a.did, {"action": "read"})],
            "urn:uuid:00000000-0000-4000-8000-000000000041",
            valid_from=T0 + timedelta(hours=11),
            valid_seconds=86400,
        ),
        "scope_exceeds_parent:time",
        note="the leaf's validity runs past the grant's",
    )

    case(
        "stolen_chain",
        forged(
            mallory,
            dict(read_events),
            copy.deepcopy(links),
            "urn:uuid:00000000-0000-4000-8000-000000000050",
        ),
        "delegation_subject_issuer_mismatch",
        note="mallory presents b's chain under her own credential",
    )

    t = copy.deepcopy(links)
    t[1]["subject"] = mallory.did
    case(
        "link_subject_not_delegatee",
        forged(mallory, dict(read_events), t, "urn:uuid:00000000-0000-4000-8000-000000000051"),
        "delegation_subject_mismatch",
        note="the link names mallory but the grant names b",
    )

    bearer = _issue(
        root,
        {"action": "read", "target": "calendar", "resource": CAL},
        "urn:uuid:00000000-0000-4000-8000-000000000060",
    )
    case(
        "grant_without_delegatee",
        forged(
            a,
            dict(read_events),
            [_link(bearer, a.did, dict(read_events))],
            "urn:uuid:00000000-0000-4000-8000-000000000061",
        ),
        "delegation_no_delegatee",
        note="a grant that names no delegatee cannot be chained under",
    )

    t = copy.deepcopy(links)
    for link in t:
        del link["parentCredential"]
    case(
        "link_without_signed_grant",
        forged(b, dict(read_events), t, "urn:uuid:00000000-0000-4000-8000-000000000070"),
        "delegation_link_unsigned",
        note="links that carry no signed grant cannot be verified",
    )

    t = copy.deepcopy(links)
    t[1]["parentProofValue"] = "z" + "2" * 63
    case(
        "parent_proof_binding_mismatch",
        forged(b, dict(read_events), t, "urn:uuid:00000000-0000-4000-8000-000000000071"),
        "delegation_link_tampered",
        note="parentProofValue does not match the embedded grant's proof",
    )

    # Spend caps: root caps at 50 (read or update), a re-delegates read capped at 20.
    cap_root = _issue(
        root,
        {
            "action": ["read", "update"],
            "target": "calendar",
            "resource": CAL,
            "delegatee": a.did,
            "policy": {"maxSpend": 50},
        },
        "urn:uuid:00000000-0000-4000-8000-000000000080",
    )
    cap_a = _issue(
        a,
        {
            "action": "read",
            "target": "calendar",
            "resource": CAL,
            "delegatee": b.did,
            "policy": {"maxSpend": 20},
        },
        "urn:uuid:00000000-0000-4000-8000-000000000081",
        parent=cap_root,
    )
    spend15 = {"action": "read", "target": "calendar", "resource": CAL, "amount": 15}
    within = _issue(b, dict(spend15), "urn:uuid:00000000-0000-4000-8000-000000000082", parent=cap_a)
    case("spend_within_cap", within, None, note="b spends 15 under a cap of 20")
    cap_links = within["credentialSubject"]["delegationChain"]
    case(
        "spend_over_cap",
        forged(
            b,
            {"action": "read", "target": "calendar", "resource": CAL, "amount": 30},
            copy.deepcopy(cap_links),
            "urn:uuid:00000000-0000-4000-8000-000000000083",
        ),
        "scope_exceeds_parent:policy",
        note="b spends 30 under a cap of 20",
    )
    raised = {
        "action": "read",
        "target": "calendar",
        "resource": CAL,
        "delegatee": b.did,
        "policy": {"maxSpend": 100},
    }
    raised_grant = forged(
        a, raised, [_link(cap_root, a.did, raised)], "urn:uuid:00000000-0000-4000-8000-000000000084"
    )
    case(
        "sub_grant_raises_cap",
        forged(
            b,
            dict(spend15),
            [_link(cap_root, a.did, raised), _link(raised_grant, b.did, dict(spend15))],
            "urn:uuid:00000000-0000-4000-8000-000000000085",
        ),
        "scope_exceeds_parent:policy",
        note="a re-delegates with a higher cap than it was given",
    )
    open_grant = {"action": "read", "target": "calendar", "resource": CAL, "delegatee": b.did}
    open_a = forged(
        a,
        open_grant,
        [_link(cap_root, a.did, open_grant)],
        "urn:uuid:00000000-0000-4000-8000-000000000086",
    )
    spend80 = {"action": "read", "target": "calendar", "resource": CAL, "amount": 80}
    case(
        "inherited_cap_binds_leaf",
        forged(
            b,
            spend80,
            [_link(cap_root, a.did, open_grant), _link(open_a, b.did, spend80)],
            "urn:uuid:00000000-0000-4000-8000-000000000087",
        ),
        "scope_exceeds_parent:policy",
        note="a's grant omits the policy, so the root's cap of 50 still binds b",
    )

    case(
        "expired_grant",
        leaf,
        "delegation_expired",
        now="2026-11-12T00:00:00Z",
        note="the valid chain evaluated after its grants expired",
    )

    _hardening_cases(case, root, a, b, root_grant, cap_root)
    _round2_cases(case, root, a, b)
    _round3_cases(case, a)

    return {
        "description": (
            "Delegation chain verification vectors (Specification 9.3). Each credential's "
            "delegationChain links embed the signed grant they came from (parentCredential). "
            "Evaluate verify_delegation_chain at `now` with the case's `trustedRoots`: "
            "`expected` is null for a valid chain, or the reason code. All identities are "
            "did:key, so every key resolves offline. Full credential verification at `now` "
            "with the same `trustedRoots` must succeed exactly when `expected` is null. "
            "The comparison rules are the ones in test-vectors/delegation-attenuation: a "
            "dimension a grant writes as null or with the wrong type is refused, a malformed "
            "root bound refuses the chain, unsafe resources are refused, rates compare exactly "
            "in integers with no burst the parent forbids, policies compare in the JSON data model, "
            "and there is no fixed depth "
            "limit."
        ),
        "spec": "Specification 9.3",
        "version": "1.0",
        "cases": cases,
    }


def _hardening_cases(case, root, a, b, root_grant, cap_root) -> None:
    """Grants that write a bound as null or malformed, unsafe resources, exact
    rates, JSON-model policies, and a long chain that stays valid."""
    seq = [900]

    def cid() -> str:
        seq[0] += 1
        return f"urn:uuid:00000000-0000-4000-8000-{seq[0]:012d}"

    def forged(signer, intent, chain, cred_id):
        """Sign a credential whose intent the SDK would refuse to build."""
        cred = vc.build_vouch_credential(
            issuer_did=signer.did,
            intent={"action": "x", "target": "x", "resource": "x"},
            valid_seconds=86400,
            delegation_chain=chain,
            credential_id=cred_id,
            valid_from=T0,
        )
        cred["credentialSubject"]["intent"] = intent
        cred["proof"] = data_integrity.build_proof(
            cred, signer._raw_priv, signer.verification_method_id(), created=T0
        )
        return cred

    base = {"action": "read", "target": "calendar", "resource": CAL}

    def two_hop(parent, mid_intent, leaf_intent):
        mid_grant = forged(a, mid_intent, [_link(parent, a.did, mid_intent)], cid())
        return forged(
            b,
            leaf_intent,
            [_link(parent, a.did, mid_intent), _link(mid_grant, b.did, leaf_intent)],
            cid(),
        )

    for dim, wide in (
        ("action", {"action": "delete"}),
        ("target", {"target": "payroll"}),
        ("resource", {"resource": "https://evil.example/admin"}),
        ("rate", {"rate": {"limit": 1000, "window": "PT1H"}}),
    ):
        mid = dict(base, delegatee=b.did)
        mid[dim] = None
        case(
            f"null_{dim}_on_intermediate_grant",
            two_hop(root_grant, mid, dict(base, **wide)),
            f"scope_exceeds_parent:{dim}",
            note=f"a's grant writes intent.{dim} = null; b then claims a {dim} root never granted",
        )
    mid = dict(base, delegatee=b.did, policy=None)
    case(
        "null_policy_on_intermediate_grant",
        two_hop(cap_root, mid, dict(base, amount=80)),
        "scope_exceeds_parent:policy",
        note="a's grant writes intent.policy = null to drop the root's cap of 50",
    )

    def one_hop(parent, leaf_intent):
        return forged(a, leaf_intent, [_link(parent, a.did, leaf_intent)], cid())

    case(
        "null_action_on_leaf",
        one_hop(root_grant, dict(base, action=None)),
        "scope_exceeds_parent:action",
        note="the leaf writes intent.action = null",
    )
    for name, res in (
        ("dot_segments", CAL + "/../../admin"),
        ("pct_dot_segments", CAL + "/%2e%2e/%2e%2e/admin"),
        ("backslash", CAL + "/..\\..\\admin"),
        ("pct_2f", CAL + "/..%2F..%2Fadmin"),
        ("pct_5c", CAL + "/x%5C..%5Cadmin"),
    ):
        case(
            f"resource_{name}",
            one_hop(root_grant, dict(base, resource=res)),
            "scope_exceeds_parent:resource",
            note=f"a string-prefix sub-resource that a normalising server resolves elsewhere: {res}",
        )

    def bad_root(intent_over):
        return forged(root, dict(base, delegatee=a.did, **intent_over), None, cid())

    case(
        "root_malformed_action_array",
        one_hop(bad_root({"action": ["read", 1]}), dict(base, action="delete")),
        "scope_exceeds_parent:action",
        note="the root grant signs action ['read', 1]",
    )
    case(
        "root_resource_array",
        one_hop(bad_root({"resource": [CAL]}), dict(base, resource="https://evil.example/")),
        "scope_exceeds_parent:resource",
        note="the root grant signs resource [CAL]",
    )
    for name, rate in (
        ("rate_unicode_digit_window", {"limit": 1, "window": "PT١H"}),
        ("rate_huge_window", {"limit": 1, "window": "P" + "9" * 400 + "D"}),
    ):
        case(
            name,
            one_hop(root_grant, dict(base, rate=rate)),
            "scope_exceeds_parent:rate",
            note=f"the leaf's rate window {rate['window'][:24]!r} is not a valid duration",
        )
    case(
        "rate_zero_parent",
        one_hop(
            bad_root({"rate": {"limit": 0, "window": "PT1H"}}),
            dict(base, rate={"limit": 1, "window": "P12000D"}),
        ),
        "scope_exceeds_parent:rate",
        note="the root allows no events; one event per 12000 days is still more",
    )
    case(
        "policy_nested_true_to_1",
        one_hop(
            bad_root({"policy": {"approval": {"required": True}}}),
            dict(base, policy={"approval": {"required": 1}}),
        ),
        "scope_exceeds_parent:policy",
        note="approval.required true restated as 1 is not the same JSON value",
    )

    hops = [_signer(f"hop-{i}") for i in range(1, 7)]
    grant = _issue(
        root,
        dict(base, action=["read", "update"], delegatee=hops[0].did),
        cid(),
    )
    resource = CAL
    for i, signer in enumerate(hops):
        resource = f"{resource}/h{i + 1}"
        intent = dict(base, resource=resource)
        if i + 1 < len(hops):
            intent["delegatee"] = hops[i + 1].did
        grant = _issue(signer, intent, cid(), parent=grant, valid_seconds=86400 - 60 * (i + 1))
    case(
        "long_valid_chain_six_links",
        grant,
        None,
        note="six links (past the old five-link limit), each narrowing the resource and the window",
    )

    # Rates never allow a burst the parent forbids (cl <= pl and cl * ceil(pw / cw) <= pl).
    case(
        "rate_longer_window_burst",
        one_hop(root_grant, dict(base, rate={"limit": 240, "window": "P1D"})),
        "scope_exceeds_parent:rate",
        note="240 per day under 10 per hour: the same average, but 240 could land in one hour",
    )
    case(
        "rate_shorter_window_burst",
        one_hop(root_grant, dict(base, rate={"limit": 1, "window": "PT1M"})),
        "scope_exceeds_parent:rate",
        note="1 per minute under 10 per hour allows 60 in an hour",
    )
    case(
        "rate_shorter_window_fits",
        one_hop(root_grant, dict(base, rate={"limit": 2, "window": "PT12M"})),
        None,
        note="2 per 12 minutes under 10 per hour allows at most 10 in an hour",
    )


_ROUND2_DROP = object()


def _sign_with(signer: Signer, credential: Dict[str, Any], **over: Any) -> Dict[str, Any]:
    """An eddsa-jcs-2022 proof whose options are set by hand (`over`), signed
    for real, so only the rule about that option can refuse it."""
    options: Dict[str, Any] = {
        "type": data_integrity.PROOF_TYPE,
        "cryptosuite": data_integrity.CRYPTOSUITE_ID,
        "created": "2026-11-10T00:00:00Z",
        "verificationMethod": signer.verification_method_id(),
        "proofPurpose": "assertionMethod",
    }
    for k, v in over.items():
        if v is _ROUND2_DROP:
            options.pop(k, None)
        else:
            options[k] = v
    signature = signer._raw_priv.sign(data_integrity.hash_data(credential, options))
    return dict(options, proofValue="z" + multikey._b58encode(signature))


def _round2_cases(case, root, a, b) -> None:
    """Grant proofs get the top-level proof rules; a present null is never
    "absent"; a delegatee that is not a string names no delegatee."""
    from vouch.signer import _parent_proof_binding_value

    seq = [950]

    def cid() -> str:
        seq[0] += 1
        return f"urn:uuid:00000000-0000-4000-8000-{seq[0]:012d}"

    base = {"action": "read", "target": "calendar", "resource": CAL}

    def unsigned(signer, intent, chain=None, issuer=None):
        cred = vc.build_vouch_credential(
            issuer_did=signer.did,
            intent={"action": "x", "target": "x", "resource": "x"},
            valid_seconds=86400,
            delegation_chain=chain,
            credential_id=cid(),
            valid_from=T0,
        )
        cred["credentialSubject"]["intent"] = intent
        if issuer is not None:
            cred["issuer"] = issuer
        return cred

    def grant(proof_fn, intent=None, issuer=None):
        cred = unsigned(root, intent or dict(base, delegatee=a.did), issuer=issuer)
        cred["proof"] = proof_fn(cred)
        return cred

    def leaf_under(g, link_over=None, leaf_subject_over=None):
        link = {
            "issuer": root.did,
            "subject": a.did,
            "intent": dict(base),
            "validFrom": g.get("validFrom"),
            "validUntil": g.get("validUntil"),
            "parentProofValue": _parent_proof_binding_value(g)[:64],
            "parentCredential": g,
        }
        link.update(link_over or {})
        cred = unsigned(a, dict(base), chain=[link])
        cred["credentialSubject"].update(leaf_subject_over or {})
        cred["proof"] = data_integrity.build_proof(
            cred, a._raw_priv, a.verification_method_id(), created=T0
        )
        return cred

    def ed(cred, **over):
        return _sign_with(root, cred, **over)

    fake_ml = {
        "type": data_integrity.PROOF_TYPE,
        "cryptosuite": "mldsa44-jcs-2024",
        "created": "2026-11-10T00:00:00Z",
        "verificationMethod": root.did + "#key-2",
        "proofPurpose": "assertionMethod",
        "proofValue": "u" + "A" * 3227,
    }

    # Grant proofs follow the same rules as a credential's own proof.
    for name, over, note in (
        (
            "grant_proof_expires_passed",
            {"expires": "2026-11-10T06:00:00Z"},
            "expires 06:00, now 12:00",
        ),
        ("grant_proof_expires_not_a_time", {"expires": "soon"}, "expires is not a protocol time"),
        ("grant_proof_expires_null", {"expires": None}, "a present null expires is malformed"),
        ("grant_proof_created_not_a_time", {"created": "2026-11-10 00:00:00Z"}, "space separator"),
        ("grant_proof_created_number", {"created": 5}, "created is a number"),
        ("grant_proof_created_null", {"created": None}, "a present null created is malformed"),
        ("grant_proof_purpose_authentication", {"proofPurpose": "authentication"}, ""),
        ("grant_proof_unknown_cryptosuite", {"cryptosuite": "eddsa-rdfc-2022"}, ""),
        ("grant_proof_wrong_type", {"type": "Ed25519Signature2020"}, ""),
    ):
        case(
            name,
            leaf_under(grant(lambda c, o=over: ed(c, **o))),
            "delegation_signature_invalid",
            note=f"the root grant's own proof breaks a proof rule: {note or name}",
        )
    case(
        "grant_proof_expires_in_the_future",
        leaf_under(grant(lambda c: ed(c, expires="2026-11-11T00:00:00Z"))),
        None,
        note="an expires that has not passed is fine",
    )
    case(
        "grant_proof_unbound_verification_method",
        leaf_under(grant(lambda c: ed(c, verificationMethod=a.verification_method_id()))),
        "delegation_signature_invalid",
        note="the grant's proof names a key of another DID",
    )

    # A proof set is exactly one eddsa-jcs-2022 member plus one mldsa44 member.
    for name, members, note in (
        ("grant_proof_set_ed_only", lambda c: [ed(c)], "a one-member set"),
        (
            "grant_proof_set_two_ed",
            lambda c: [ed(c), ed(c, created="2026-11-10T00:00:01Z")],
            "two eddsa-jcs-2022 members",
        ),
        (
            "grant_proof_set_ed_plus_unknown_suite",
            lambda c: [ed(c), ed(c, cryptosuite="eddsa-rdfc-2022")],
            "an unknown cryptosuite in the set",
        ),
        (
            "grant_proof_set_three_members",
            lambda c: [ed(c), dict(fake_ml), ed(c, created="2026-11-10T00:00:01Z")],
            "three members",
        ),
        (
            "grant_proof_set_unbound_member",
            lambda c: [ed(c), dict(fake_ml, verificationMethod=b.did + "#key-2")],
            "the ML-DSA member names a key of another DID",
        ),
        (
            "grant_proof_set_authentication_member",
            lambda c: [ed(c), dict(fake_ml, proofPurpose="authentication")],
            "the ML-DSA member is for authentication",
        ),
        ("grant_proof_set_string_member", lambda c: [ed(c), "x"], "a member that is a string"),
    ):
        case(
            name,
            leaf_under(grant(members)),
            "delegation_signature_invalid",
            note=f"the root grant's proof set is not one eddsa-jcs-2022 plus one mldsa44: {note}",
        )
    case(
        "grant_proof_set_ml_member_unchecked_without_its_key",
        leaf_under(grant(lambda c: [ed(c), dict(fake_ml)])),
        None,
        note="no ML-DSA-44 key is known and post-quantum is not required: the Ed25519 member decides",
    )
    case(
        "grant_issuer_array",
        leaf_under(grant(lambda c: ed(c), issuer=[root.did])),
        "delegation_link_issuer_mismatch",
        note="a grant issuer is a DID string or {id}, never an array",
    )

    # A present null is malformed, never "absent".
    case(
        "link_parent_proof_value_null",
        leaf_under(grant(lambda c: ed(c)), link_over={"parentProofValue": None}),
        "malformed_delegation",
        note="parentProofValue: null",
    )
    for name, value in (("object", {}), ("string", ""), ("zero", 0), ("false", False)):
        cred = unsigned(a, dict(base))
        cred["credentialSubject"]["delegationChain"] = value
        cred["proof"] = data_integrity.build_proof(
            cred, a._raw_priv, a.verification_method_id(), created=T0
        )
        case(
            f"delegation_chain_falsy_{name}",
            cred,
            "malformed_delegation",
            note=f"delegationChain given as {json.dumps(value)} is not an absent chain",
        )

    # A delegatee that is not a string names no delegatee.
    for name, delegatee in (("number", 5), ("list", None)):
        value = [a.did] if delegatee is None else delegatee
        case(
            f"grant_delegatee_{name}",
            leaf_under(grant(lambda c: ed(c), intent=dict(base, delegatee=value))),
            "delegation_no_delegatee",
            note=f"intent.delegatee is {json.dumps(value)[:40]}",
        )


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


SIZE_OUT = OUT.parent / "size-guard.json"


def size_guard() -> Dict[str, Any]:
    """The 1 MiB encoded-chain guard. Each case copies `baseCase` from
    vector.json and pads one grant inside its chain, so the padding breaks that
    grant's signature: under the limit the signature check refuses it, over the
    limit the guard refuses it first."""
    path = ["credentialSubject", "delegationChain", 0, "parentCredential", "padding"]
    return {
        "description": (
            "Encoded-size guard for delegation chains. For each case, copy the credential of "
            "`baseCase` in vector.json, set the value at `inflate.path` to `inflate.char` "
            "repeated `inflate.count` times, then evaluate verify_delegation_chain at that "
            "case's `now` with its `trustedRoots`. A chain whose compact JSON encoding "
            "(UTF-8) is larger than 1 MiB (1048576 bytes) is refused before any signature is "
            "checked, so the over-limit case reports the guard and the under-limit case "
            "reports the broken grant signature. There is no fixed depth limit."
        ),
        "spec": "Specification 9.4",
        "version": "1.0",
        "maxChainBytes": 1048576,
        "cases": [
            {
                "name": "chain_over_one_mib_refused_before_signatures",
                "baseCase": "valid_two_hop",
                "inflate": {"path": path, "char": "a", "count": 1100000},
                "expected": "verifier_budget_exceeded",
                "limit": "size",
            },
            {
                "name": "chain_under_one_mib_signatures_checked",
                "baseCase": "valid_two_hop",
                "inflate": {"path": path, "char": "a", "count": 1000000},
                "expected": "delegation_signature_invalid",
            },
        ],
    }


def render_size_guard() -> str:
    return json.dumps(size_guard(), indent=2, ensure_ascii=False) + "\n"


def _round3_cases(case, a) -> None:
    """Link fields are checked before any grant key is looked up: a chain whose
    last link names someone other than the leaf issuer, and a bare grant proof,
    are refused even though the did:web grant key cannot be resolved."""
    root = "did:web:root.example"

    def leaf(cid: str, subject: str) -> Dict[str, Any]:
        link = {
            "issuer": root,
            "subject": subject,
            "parentCredential": {"issuer": root, "proof": {"type": "DataIntegrityProof"}},
        }
        cred = vc.build_vouch_credential(
            issuer_did=a.did,
            intent={"action": "read", "target": "calendar", "resource": CAL},
            valid_seconds=86400,
            delegation_chain=[link],
            credential_id=cid,
            valid_from=T0,
        )
        cred["proof"] = data_integrity.build_proof(
            cred, a._raw_priv, a.verification_method_id(), created=T0
        )
        return cred

    case(
        "last_link_names_another_subject_key_unresolvable",
        leaf("urn:uuid:00000000-0000-4000-8000-000000000990", "did:web:someone-else.example"),
        "delegation_subject_issuer_mismatch",
        note="the link names someone other than the leaf issuer; checked before any key lookup",
        roots=[root],
    )
    case(
        "trusted_did_web_grant_bare_proof_no_key",
        leaf("urn:uuid:00000000-0000-4000-8000-000000000991", a.did),
        "delegation_signature_invalid",
        note="the grant's proof is only {type}: refused by its own fields before any key lookup",
        roots=[root],
    )


PQ_OUT = OUT.parent / "grant-proofs-pq.json"


def pq_vector() -> Dict[str, Any]:
    """Post-quantum grant proofs (D32/D33). ML-DSA-44 signing is randomized, so
    every run writes new proof values; each run's output is an equally valid
    vector, and the test re-checks the file against the reference rather than
    comparing bytes."""
    import base64

    from vouch import data_integrity_hybrid as hybrid
    from vouch.signer import _parent_proof_binding_value

    keys = json.loads(
        (ROOT / "test-vectors" / "hybrid-eddsa-mldsa44" / "vector.json").read_text(encoding="utf-8")
    )["mldsa44"]
    ml_public = base64.b64decode(keys["public_key_b64"])
    ml_secret = base64.b64decode(keys["secret_key_b64"])
    ml_multikey = multikey.encode_mldsa44_public(ml_public)
    root, a = _signer("root"), _signer("a")
    base = {"action": "read", "target": "calendar", "resource": CAL}
    seq = [980]

    def cid() -> str:
        seq[0] += 1
        return f"urn:uuid:00000000-0000-4000-8000-{seq[0]:012d}"

    def grant(proof_kind: str) -> Dict[str, Any]:
        cred = vc.build_vouch_credential(
            issuer_did=root.did,
            intent=dict(base, delegatee=a.did),
            valid_seconds=86400,
            credential_id=cid(),
            valid_from=T0,
        )
        if proof_kind == "ed":
            cred["proof"] = data_integrity.build_proof(
                cred, root._raw_priv, root.verification_method_id(), created=T0
            )
        elif proof_kind in ("set", "set_bad_ml"):
            cred["proof"] = hybrid.build_dual_proof(
                cred,
                ed25519_private_key=root._raw_priv,
                mldsa44_secret_key=ml_secret,
                ed25519_verification_method=root.did + "#key-1",
                mldsa44_verification_method=root.did + "#key-2",
                created=T0,
            )
            if proof_kind == "set_bad_ml":
                ml = cred["proof"][1]
                raw = bytearray(hybrid.decode_mldsa44_proof_value(ml["proofValue"]))
                raw[0] ^= 1
                ml["proofValue"] = "u" + base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
        else:  # the earlier composite profile
            cred["proof"] = hybrid.build_hybrid_proof(
                cred,
                ed25519_private_key=root._raw_priv,
                mldsa44_secret_key=ml_secret,
                verification_method=root.did + "#key-1",
                created=T0,
            )
        return cred

    def leaf(g: Dict[str, Any]) -> Dict[str, Any]:
        link = {
            "issuer": root.did,
            "subject": a.did,
            "intent": dict(base),
            "validFrom": g["validFrom"],
            "validUntil": g["validUntil"],
            "parentProofValue": _parent_proof_binding_value(g)[:64],
            "parentCredential": g,
        }
        cred = vc.build_vouch_credential(
            issuer_did=a.did,
            intent=dict(base),
            valid_seconds=86400,
            delegation_chain=[link],
            credential_id=cid(),
            valid_from=T0,
        )
        cred["proof"] = data_integrity.build_proof(
            cred, a._raw_priv, a.verification_method_id(), created=T0
        )
        return cred

    known = {root.did: ml_multikey}
    existing: Dict[str, Any] = {}
    if PQ_OUT.exists():
        existing = {c["name"]: c for c in json.loads(PQ_OUT.read_text(encoding="utf-8"))["cases"]}
    cases = []
    for name, kind, ml_keys, require_pq, expected, note in (
        ("set_grant_both_members_valid_key_known", "set", known, False, None, ""),
        (
            "set_grant_ml_member_bad_key_known",
            "set_bad_ml",
            known,
            False,
            "delegation_signature_invalid",
            "the ML-DSA member is checked whenever its key is known",
        ),
        (
            "set_grant_ml_member_bad_key_unknown",
            "set_bad_ml",
            {},
            False,
            None,
            "no ML-DSA key known and post-quantum not required: the Ed25519 member decides",
        ),
        ("set_grant_post_quantum_required", "set", known, True, None, ""),
        (
            "set_grant_bad_ml_post_quantum_required",
            "set_bad_ml",
            known,
            True,
            "delegation_signature_invalid",
            "",
        ),
        (
            "ed_grant_post_quantum_required",
            "ed",
            known,
            True,
            "delegation_signature_invalid",
            "post-quantum is required and the grant carries only an Ed25519 proof",
        ),
        (
            "composite_grant_ml_key_known",
            "composite",
            known,
            False,
            None,
            "the earlier composite profile is accepted when the ML-DSA key is known",
        ),
        (
            "composite_grant_ml_key_unknown",
            "composite",
            {},
            False,
            "delegation_signature_invalid",
            "the composite cannot be checked without its ML-DSA key",
        ),
        (
            "set_grant_post_quantum_required_no_ml_key",
            "set",
            {},
            True,
            "delegation_signature_invalid",
            "post-quantum is required and no ML-DSA-44 key is known for the grant issuer",
        ),
        (
            "composite_grant_post_quantum_required_no_ml_key",
            "composite",
            {},
            True,
            "delegation_signature_invalid",
            "post-quantum is required and no ML-DSA-44 key is known for the grant issuer",
        ),
        (
            "ed_grant_post_quantum_required_no_ml_key",
            "ed",
            {},
            True,
            "delegation_signature_invalid",
            "post-quantum is required and no ML-DSA-44 key is known for the grant issuer",
        ),
    ):
        if name in existing:
            # Keep a case already in the file byte for byte (its ML-DSA-44
            # signatures are randomized); only check it still holds.
            cid(), cid()
            credential = existing[name]["credential"]
        else:
            credential = leaf(grant(kind))
        got = verify_delegation_chain(
            credential,
            now=datetime.fromisoformat(NOW.replace("Z", "+00:00")),
            trusted_roots=[root.did],
            mldsa44_key_resolver=ml_keys.get,
            require_post_quantum=require_pq,
        )
        if got != expected:
            raise SystemExit(f"{name}: reference returned {got!r}, intended {expected!r}")
        cases.append(
            {
                "name": name,
                "note": note,
                "now": NOW,
                "trustedRoots": [root.did],
                "mldsa44Keys": ml_keys,
                "requirePostQuantum": require_pq,
                "credential": credential,
                "expected": expected,
            }
        )
    return {
        "description": (
            "Post-quantum delegation grants. Evaluate verify_delegation_chain at `now` with "
            "`trustedRoots`, resolving a grant issuer's ML-DSA-44 key from `mldsa44Keys` (a "
            "missing DID means no key is known) and requiring post-quantum when "
            "`requirePostQuantum` is true. A grant's ML-DSA-44 member is checked whenever its "
            "key is known and required when post-quantum is required; the earlier composite "
            "profile is accepted only when the ML-DSA-44 key is known. ML-DSA-44 signing is "
            "randomized, so regenerating writes new proof values."
        ),
        "spec": "Specification 9.3 and 13, contract D32 and D33",
        "version": "1.0",
        "cases": cases,
    }


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render(), encoding="utf-8")
    SIZE_OUT.write_text(render_size_guard(), encoding="utf-8")
    if "--pq" in sys.argv:
        PQ_OUT.write_text(
            json.dumps(pq_vector(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"wrote {PQ_OUT.relative_to(ROOT)}")
    print(f"wrote {OUT.relative_to(ROOT)} and {SIZE_OUT.relative_to(ROOT)}")
