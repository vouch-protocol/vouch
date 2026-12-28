#!/usr/bin/env python3
"""
Generate test-vectors/delegation-chain/vector.json, size-guard.json and
flat.json (and grant-proofs-pq.json with --pq).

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
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch.crypto import data_integrity, multikey
from vouch import credential as vc
from vouch.signer import Signer  # noqa: E402
from vouch.timefmt import parse_protocol_time  # noqa: E402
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


def _build_vc(**kw: Any) -> Dict[str, Any]:
    """vouch.credential.build_vouch_credential, holding the caller's own
    intent and delegation chain objects, as the builder did before it ran in
    the Rust core: the attack cases below edit a link once and rely on every
    copy of it changing together."""
    cred = vc.build_vouch_credential(**kw)
    subject = cred["credentialSubject"]
    if kw.get("intent") is not None:
        subject["intent"] = kw["intent"]
    if kw.get("delegation_chain"):
        subject["delegationChain"] = kw["delegation_chain"]
    return cred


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
    """Sign as signers did before flat chains (the older nested form, which
    vector.json pins), with a fixed proof `created`."""
    if parent is not None:
        chain = _nested_chain(signer, parent, intent)
        # The window fits inside the parent grant's, as signing clamps it.
        parent_from = parse_protocol_time(parent["validFrom"])
        parent_until = parse_protocol_time(parent["validUntil"])
        valid_from = max(valid_from, parent_from)
        valid_seconds = min(valid_seconds, int((parent_until - valid_from).total_seconds()))
    cred = _build_vc(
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


def _nested_chain(
    signer: Signer, parent: Dict[str, Any], intent: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """The older nested form: the parent grant's own embedded chain, then a
    link to the parent. A sub-grant built this way embeds the whole chain
    above it, so each hop doubles the size."""
    parent_chain = parent["credentialSubject"].get("delegationChain") or []
    return list(parent_chain) + [_link(parent, signer.did, intent)]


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
        # These grants carry the Ed25519 proof alone, so each case says it
        # does not require the post-quantum one (the default is to require it).
        got = verify_delegation_chain(
            credential,
            now=datetime.fromisoformat(now.replace("Z", "+00:00")),
            trusted_root=roots,
            require_post_quantum=False,
        )
        if got != expected:
            raise SystemExit(f"{name}: reference returned {got!r}, intended {expected!r}")
        cases.append(
            {
                "name": name,
                "note": note,
                "now": now,
                "trustedRoots": roots,
                "requirePostQuantum": False,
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
            [_link(short_grant, a.did, {"action": "read", "target": "calendar", "resource": CAL})],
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
    # Under a cap an action states what it spends. A grant states nothing: it
    # hands the cap on.
    unstated = {"action": "read", "target": "calendar", "resource": CAL}
    case(
        "spend_unstated_under_cap",
        forged(
            b,
            dict(unstated),
            _nested_chain(b, cap_a, dict(unstated)),
            "urn:uuid:00000000-0000-4000-8000-000000000088",
        ),
        "scope_exceeds_parent:policy",
        note="b's action states no amount under a cap of 20",
    )
    case(
        "spend_unstated_under_inherited_cap",
        forged(
            b,
            dict(unstated),
            [_link(cap_root, a.did, open_grant), _link(open_a, b.did, dict(unstated))],
            "urn:uuid:00000000-0000-4000-8000-000000000089",
        ),
        "scope_exceeds_parent:policy",
        note="a's grant omits the policy, and b's action states no amount under the root's cap",
    )
    case(
        "spend_null_under_cap",
        forged(
            b,
            dict(unstated, amount=None),
            _nested_chain(b, cap_a, dict(unstated, amount=None)),
            "urn:uuid:00000000-0000-4000-8000-00000000008a",
        ),
        "scope_exceeds_parent:policy",
        note="b's action writes the amount as null",
    )
    hand_on = dict(unstated, delegatee=mallory.did)
    case(
        "sub_grant_under_cap_states_no_amount",
        forged(
            b,
            dict(hand_on),
            _nested_chain(b, cap_a, dict(hand_on)),
            "urn:uuid:00000000-0000-4000-8000-00000000008b",
        ),
        None,
        note="b hands its authority on with no amount: a grant hands the cap on",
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
            "Evaluate verify_delegation_chain at `now` with the case's `trustedRoots` and "
            "`requirePostQuantum` (false: these grants carry the Ed25519 proof alone): "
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
        cred = _build_vc(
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
        # A grant must carry its action and resource (a grant may leave only
        # its target out), so a null one is a malformed grant.
        required = dim in ("action", "resource")
        case(
            f"null_{dim}_on_intermediate_grant",
            two_hop(root_grant, mid, dict(base, **wide)),
            "malformed_delegation" if required else f"scope_exceeds_parent:{dim}",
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
        "malformed_delegation",
        note="the root grant signs action ['read', 1]: an action is a string or a list of strings",
    )
    case(
        "root_resource_array",
        one_hop(bad_root({"resource": [CAL]}), dict(base, resource="https://evil.example/")),
        "malformed_delegation",
        note="the root grant signs resource [CAL]: a resource is one string",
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
        cred = _build_vc(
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

    # A proof set is exactly one eddsa-jcs-2022 member plus one mldsa member.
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
            note=f"the root grant's proof set is not one eddsa-jcs-2022 plus one mldsa: {note}",
        )
    case(
        "grant_proof_set_ml_member_without_its_key_is_refused",
        leaf_under(grant(lambda c: [ed(c), dict(fake_ml)])),
        "delegation_signature_invalid",
        note="every proof on a grant verifies with a key the verifier knows: an ML-DSA-44 member whose key is not known refuses the grant",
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

    # A delegatee that is not a DID string makes the grant malformed.
    for name, delegatee in (("number", 5), ("list", None)):
        value = [a.did] if delegatee is None else delegatee
        case(
            f"grant_delegatee_{name}",
            leaf_under(grant(lambda c: ed(c), intent=dict(base, delegatee=value))),
            "malformed_delegation",
            note=f"intent.delegatee is {json.dumps(value)[:40]}",
        )


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


SIZE_OUT = OUT.parent / "size-guard.json"


def size_guard() -> Dict[str, Any]:
    """The 1 MiB encoded-chain guard. Each case copies `baseCase` from
    vector.json and pads the last grant inside its chain, so the padding breaks
    that grant's signature: under the limit the signature check refuses it,
    over the limit the guard refuses it first. (Padding an earlier grant of a
    nested chain would also break the next grant's binding to it, which the
    pre-filter refuses before any signature is checked.)"""
    path = ["credentialSubject", "delegationChain", 1, "parentCredential", "padding"]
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
        scope = {"action": "read", "target": "calendar", "resource": CAL}
        grant = {
            "@context": [vc.VC_CONTEXT_V2, vc.VOUCH_CONTEXT_V1],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": root,
            "validFrom": "2026-11-10T00:00:00Z",
            "validUntil": "2026-11-11T00:00:00Z",
            "credentialSubject": {
                "id": root,
                "vouchVersion": "1.0",
                "intent": dict(scope, delegatee=subject),
            },
            "proof": {"type": "DataIntegrityProof"},
        }
        link = {
            "issuer": root,
            "subject": subject,
            "intent": scope,
            "validFrom": grant["validFrom"],
            "validUntil": grant["validUntil"],
            "parentCredential": grant,
        }
        cred = _build_vc(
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


def _composite_builder():
    """The composite proof builder for refusal cases (no SDK builds it)."""
    import importlib.util

    path = ROOT / "test-vectors" / "hybrid-eddsa-mldsa44" / "composite.py"
    spec = importlib.util.spec_from_file_location("vouch_composite_refusal", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_composite_proof


def pq_vector() -> Dict[str, Any]:
    """Post-quantum grant proofs (D32/D33). ML-DSA-44 signing is randomized, so
    every run writes new proof values; each run's output is an equally valid
    vector, and the test re-checks the file against the reference rather than
    comparing bytes."""
    import base64

    from vouch.crypto import data_integrity_hybrid as hybrid
    from vouch.signer import _parent_proof_binding_value

    keys = json.loads(
        (ROOT / "test-vectors" / "hybrid-eddsa-mldsa44" / "vector.json").read_text(encoding="utf-8")
    )["mldsa"]
    ml_public = base64.b64decode(keys["public_key_b64"])
    ml_secret = base64.b64decode(keys["secret_key_b64"])
    ml_multikey = multikey.encode_mldsa_public(ml_public)
    root, a = _signer("root"), _signer("a")
    base = {"action": "read", "target": "calendar", "resource": CAL}
    seq = [980]

    def cid() -> str:
        seq[0] += 1
        return f"urn:uuid:00000000-0000-4000-8000-{seq[0]:012d}"

    def grant(proof_kind: str) -> Dict[str, Any]:
        cred = _build_vc(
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
                mldsa_secret_key=ml_secret,
                ed25519_verification_method=root.verification_method_id(),
                mldsa_verification_method=root.did + "#key-2",
                created=T0,
            )
            if proof_kind == "set_bad_ml":
                ml = cred["proof"][1]
                raw = bytearray(hybrid.decode_mldsa_proof_value(ml["proofValue"]))
                raw[0] ^= 1
                ml["proofValue"] = "u" + base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
        else:  # the earlier composite profile, built by the refusal helper
            cred["proof"] = _composite_builder()(
                cred,
                ed25519_private_key=root._raw_priv,
                mldsa_secret_key=ml_secret,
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
        cred = _build_vc(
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
            "delegation_signature_invalid",
            "every proof on a grant verifies with a key the verifier knows, so an unknown ML-DSA key refuses it",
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
            "delegation_signature_invalid",
            "the earlier composite profile is refused, even when the ML-DSA key is known",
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
            trusted_root=[root.did],
            mldsa_key_resolver=ml_keys.get,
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
                "mldsaKeys": ml_keys,
                "requirePostQuantum": require_pq,
                "credential": credential,
                "expected": expected,
            }
        )
    return {
        "description": (
            "Post-quantum delegation grants. Evaluate verify_delegation_chain at `now` with "
            "`trustedRoots`, resolving a grant issuer's ML-DSA-44 key from `mldsaKeys` (a "
            "missing DID means no key is known) and requiring post-quantum when "
            "`requirePostQuantum` is true. A grant's ML-DSA-44 member is checked whenever its "
            "key is known and required when post-quantum is required; the earlier composite "
            "profile is refused. ML-DSA-44 signing is "
            "randomized, so regenerating writes new proof values."
        ),
        "spec": "Specification 9.3 and 13, contract D32 and D33",
        "version": "1.0",
        "cases": cases,
    }


FLAT_OUT = OUT.parent / "flat.json"

#: Every flat.json case credential is valid from T0 for one day, its proof
#: created at T0.
FLAT_SECONDS = 86400
#: Fleet credentials are presented one by one and checked at the time of the
#: run, so they stay valid for a century.
FLEET_SECONDS = int((datetime(2126, 11, 10, tzinfo=timezone.utc) - T0).total_seconds())


def _build(
    signer: Signer,
    intent: Dict[str, Any],
    cid: str,
    *,
    chain: Optional[List[Dict[str, Any]]] = None,
    digest: Optional[str] = None,
    valid_seconds: int = FLAT_SECONDS,
    subject_over: Optional[Dict[str, Any]] = None,
    issuer: Optional[Any] = None,
) -> Dict[str, Any]:
    """A credential exactly as Signer.sign builds it, valid from T0, with its
    proof created at T0. `subject_over` writes credentialSubject fields by
    hand (fields the signer never writes) before it is signed; `issuer`
    replaces the issuer string (for example with an issuer object)."""
    cred = _build_vc(
        issuer_did=signer.did,
        intent=intent,
        valid_seconds=valid_seconds,
        delegation_chain=chain or None,
        credential_id=cid,
        valid_from=T0,
        parent_grant_digest=digest,
    )
    if issuer is not None:
        cred["issuer"] = issuer
    cred["credentialSubject"].update(subject_over or {})
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id(), created=T0
    )
    return cred


def _issue_under(
    signer: Signer,
    intent: Dict[str, Any],
    cid: str,
    parent: Any,
    *,
    valid_seconds: int = FLAT_SECONDS,
) -> Dict[str, Any]:
    """Sign under a grant or a grant chain through the reference signer's own
    checks and output: a bare sub-grant naming its parent by digest, or a
    credential with one link per grant."""
    from vouch.delegation.grants import grant_digest, is_grant_intent
    from vouch.signer import _delegation_links

    links = _delegation_links(signer.did, parent, intent)
    direct = links[-1]["parentCredential"]
    assert parse_protocol_time(direct["validFrom"]) <= T0
    remaining = int((parse_protocol_time(direct["validUntil"]) - T0).total_seconds())
    valid_seconds = min(valid_seconds, remaining)
    chain, digest = ([], grant_digest(direct)) if is_grant_intent(intent) else (links, None)
    return _build(signer, intent, cid, chain=chain, digest=digest, valid_seconds=valid_seconds)


def _grant_intent(delegatee: str) -> Dict[str, Any]:
    return {"action": "read", "target": "calendar", "resource": CAL, "delegatee": delegatee}


def _leaf_intent() -> Dict[str, Any]:
    return {"action": "read", "target": "calendar", "resource": CAL}


def _plain_links(grants: List[Dict[str, Any]], intent: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One link per grant in the exact link shape, built by hand: no signer
    check and no copying of embedded chains, for chains a verifier must refuse."""
    links = []
    for j, grant in enumerate(grants):
        step = grants[j + 1]["credentialSubject"]["intent"] if j + 1 < len(grants) else intent
        delegatee = grant["credentialSubject"]["intent"]["delegatee"]
        links.append(_link(grant, delegatee, step))
    return links


def _generated(form: str, n: int) -> Dict[str, Any]:
    """The n-link construction every runner rebuilds (the `generator` entry
    of flat.json). Identity j is _signer(f"gen-{j}"); gen-0 is the root."""
    people = [_signer(f"gen-{j}") for j in range(n + 1)]
    prefix = "9" if form == "flat" else "a"

    def cid(j: int) -> str:
        return f"urn:uuid:00000000-0000-4000-{prefix}{n:03d}-{j:012d}"

    grants: List[Dict[str, Any]] = []
    for j in range(1, n + 1):
        intent = _grant_intent(people[j].did)
        if j == 1:
            grant = _build(people[0], intent, cid(1))
        elif form == "flat":
            grant = _issue_under(people[j - 1], intent, cid(j), grants)
        else:
            chain = _nested_chain(people[j - 1], grants[-1], intent)
            grant = _build(people[j - 1], intent, cid(j), chain=chain)
        grants.append(grant)
    leaf_intent = _leaf_intent()
    if form == "flat":
        return _issue_under(people[n], leaf_intent, cid(0), grants)
    return _build(
        people[n], leaf_intent, cid(0), chain=_nested_chain(people[n], grants[-1], leaf_intent)
    )


def _spellings(grant: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """The right SHA-256 hash of `grant`, spelled every way but the right one."""
    import base64

    from vouch.crypto.jcs import canonicalize

    raw = hashlib.sha256(canonicalize(grant)).digest()
    multihash = b"\x12\x20" + raw

    def b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    return [
        ("base58btc", "z" + multikey._b58encode(multihash), "base58btc ('z')"),
        (
            "base64url_padded",
            "u" + base64.urlsafe_b64encode(multihash).decode(),
            "base64url with '=' padding",
        ),
        ("base16_upper", "F" + multihash.hex().upper(), "upper-case hex ('F')"),
        ("no_multihash_prefix", "u" + b64url(raw), "the bare hash, without 0x12 0x20"),
        (
            "other_multihash_code",
            "u" + b64url(b"\x16\x20" + raw),
            "the same bytes labelled sha3-256 (0x16)",
        ),
    ]


def flat_vector() -> Dict[str, Any]:
    """Flat delegation chains: grant digests, sub-grants that name their parent
    by digest, and the binding rule every verifier applies."""
    from vouch.delegation.attenuation import encoded_size
    from vouch.identity.fleet import verify_delegated_chain
    from vouch.delegation.grants import grant_chain, grant_digest, presented_chain_problem

    at_now = datetime.fromisoformat(NOW.replace("Z", "+00:00"))
    root, root2, a, b, c = (_signer(n) for n in ("root", "root-2", "a", "b", "c"))
    seq = [0]

    def cid() -> str:
        seq[0] += 1
        return f"urn:uuid:00000000-0000-4000-b000-{seq[0]:012d}"

    def grant_to(signer: Signer, delegatee: Signer, **kw: Any) -> Dict[str, Any]:
        return _build(signer, _grant_intent(delegatee.did), cid(), **kw)

    def under(grants: List[Dict[str, Any]], holder: Signer) -> Dict[str, Any]:
        """A credential by `holder` over a chain put together by hand."""
        return _build(holder, _leaf_intent(), cid(), chain=_plain_links(grants, _leaf_intent()))

    # root -> a -> b, all read on the calendar, through the real signer.
    g1 = grant_to(root, a)
    g2 = _issue_under(a, _grant_intent(b.did), cid(), g1)
    b_chain = grant_chain(g1, g2)
    b_links = _issue_under(b, _leaf_intent(), cid(), b_chain)["credentialSubject"][
        "delegationChain"
    ]
    # a also holds a grant from a second root, with the same scope.
    g1_other = grant_to(root2, a)
    g2_other = _issue_under(a, _grant_intent(b.did), cid(), g1_other)
    # The older nested form of a's sub-grant: it embeds the chain above it.
    g2_nested = grant_to(a, b, chain=_nested_chain(a, g1, _grant_intent(b.did)))

    cases: List[Dict[str, Any]] = []

    def case(name, credential, expected, note, roots=None):
        roots = roots or [root.did]
        got = verify_delegation_chain(
            credential, now=at_now, trusted_root=roots, require_post_quantum=False
        )
        if got != expected:
            raise SystemExit(f"{name}: reference returned {got!r}, intended {expected!r}")
        cases.append(
            {
                "name": name,
                "note": note,
                "now": NOW,
                "requirePostQuantum": False,
                "trustedRoots": roots,
                "credential": credential,
                "expected": expected,
            }
        )

    gen_root = _signer("gen-0").did
    for n in (1, 2, 3, 5, 10, 20):
        case(
            f"flat_{n}_link{'s' if n > 1 else ''}",
            _generated("flat", n),
            None,
            f"the generator's flat construction with links = {n}: every sub-grant names its "
            "parent by digest and the credential carries one link per grant",
            roots=[gen_root],
        )

    # Older nested grants still verify, and mix with flat ones.
    g3_mixed = _issue_under(b, _grant_intent(c.did), cid(), g2_nested)
    case(
        "mixed_nested_then_flat",
        _issue_under(c, _leaf_intent(), cid(), grant_chain(g2_nested, g3_mixed)),
        None,
        "a's sub-grant is in the older nested form and b's names it by digest; the first "
        "link is copied from a's embedded chain",
    )
    case(
        "second_root_chain",
        _issue_under(b, _leaf_intent(), cid(), grant_chain(g1_other, g2_other)),
        None,
        "the same delegate's chain under the second root, presented honestly",
        roots=[root2.did],
    )
    empty = grant_to(a, b, digest=grant_digest(g1), subject_over={"delegationChain": []})
    case(
        "digest_with_empty_embedded_chain",
        under([g1, empty], b),
        None,
        "an empty embedded chain is no chain: the digest binds the grant",
    )

    # The first grant must be a root grant.
    case(
        "first_grant_names_a_parent",
        under([g2], b),
        "delegation_parent_mismatch",
        "the root grant is cut off: a's sub-grant is presented as the first grant, even with "
        "a trusted as a root",
        roots=[a.did],
    )
    case(
        "first_grant_embeds_a_chain",
        under([g2_nested], b),
        "delegation_parent_mismatch",
        "an older nested sub-grant is presented as the first grant",
        roots=[a.did],
    )

    # Every later grant must be bound to the grant before it.
    case(
        "second_grant_unbound",
        under([g1, grant_to(a, b)], b),
        "delegation_parent_mismatch",
        "a's grant to b names no parent grant (no digest, no embedded chain)",
    )
    case(
        "spliced_grant_from_another_root",
        under([g1, g2_other], b),
        "delegation_parent_mismatch",
        "a holds grants from two roots; its sub-grant made under the second root's grant is "
        "presented under the first root's grant",
    )
    case(
        "digest_names_grandparent",
        under([g1, g2, grant_to(b, c, digest=grant_digest(g1))], c),
        "delegation_parent_mismatch",
        "b's sub-grant carries the digest of the root grant instead of a's grant",
    )
    other_nested = grant_to(a, b, chain=_nested_chain(a, g1_other, _grant_intent(b.did)))
    case(
        "nested_embedded_chain_differs",
        under([g1, other_nested], b),
        "delegation_parent_mismatch",
        "an older nested sub-grant made under the second root's grant is presented under the "
        "first root's grant: its embedded chain is not the links before it",
    )
    for spelling, value, how in _spellings(g1):
        case(
            f"digest_spelled_{spelling}",
            under([g1, grant_to(a, b, digest=value)], b),
            "delegation_parent_mismatch",
            f"the right hash of the root grant, spelled as {how}: digests compare as exact strings",
        )

    # A binding field of the wrong type, or both bindings, is malformed.
    for name, value in (("null", None), ("number", 5), ("object", {})):
        case(
            f"digest_{name}",
            under([g1, grant_to(a, b, subject_over={"parentGrantDigest": value})], b),
            "malformed_delegation",
            f"parentGrantDigest is {json.dumps(value)}: present, and not a string",
        )
    case(
        "embedded_chain_null",
        under([g1, grant_to(a, b, subject_over={"delegationChain": None})], b),
        "malformed_delegation",
        "the grant's delegationChain is null: present, and not a list",
    )
    both = grant_to(
        a,
        b,
        chain=_nested_chain(a, g1, _grant_intent(b.did)),
        subject_over={"parentGrantDigest": grant_digest(g1)},
    )
    case(
        "both_bindings",
        under([g1, both], b),
        "malformed_delegation",
        "the grant carries a digest and an embedded chain",
    )

    # Where the binding rule sits among the other checks.
    tampered = copy.deepcopy(b_links)
    tampered[0]["parentCredential"]["credentialSubject"]["intent"]["action"] = ["read", "delete"]
    case(
        "tampered_first_grant",
        _build(b, _leaf_intent(), cid(), chain=tampered),
        "delegation_parent_mismatch",
        "the root grant is edited after signing: a's sub-grant no longer names it, which the "
        "pre-filter sees before any signature is checked",
    )
    tampered = copy.deepcopy(b_links)
    tampered[1]["parentCredential"]["credentialSubject"]["intent"]["action"] = "update"
    case(
        "tampered_last_grant",
        _build(b, _leaf_intent(), cid(), chain=tampered),
        "delegation_signature_invalid",
        "a's sub-grant is edited after signing: its binding still holds, its signature does not",
    )
    unsigned = copy.deepcopy(b_links)
    del unsigned[1]["parentCredential"]
    case(
        "link_without_grant",
        _build(b, _leaf_intent(), cid(), chain=unsigned),
        "delegation_link_unsigned",
        "a link carries no grant: the binding rule is skipped and the link is refused as "
        "unsigned, as before",
    )

    generated = []
    for form, n, expected, note in (
        ("flat", 200, None, "200 flat links stay well under the 1 MiB guard"),
        ("nested", 9, None, "the older nested form at 9 links is still under the guard"),
        (
            "nested",
            10,
            "verifier_budget_exceeded",
            "the older nested form doubles per hop: 10 links are over the guard",
        ),
    ):
        leaf = _generated(form, n)
        got = verify_delegation_chain(
            leaf, now=at_now, trusted_root=[gen_root], require_post_quantum=False
        )
        if got != expected:
            raise SystemExit(f"{form} {n}: reference returned {got!r}, intended {expected!r}")
        generated.append(
            {
                "name": f"{form}_{n}_links",
                "note": note,
                "form": form,
                "links": n,
                "now": NOW,
                "trustedRoots": [gen_root],
                "expectedChainBytes": encoded_size(leaf["credentialSubject"]["delegationChain"]),
                "expectedCredentialDigest": grant_digest(leaf),
                "expected": expected,
            }
        )

    pq_cases = {k["name"]: k for k in json.loads(PQ_OUT.read_text(encoding="utf-8"))["cases"]}
    pq_grant = pq_cases["set_grant_both_members_valid_key_known"]["credential"][
        "credentialSubject"
    ]["delegationChain"][0]["parentCredential"]
    jcs_sample = {
        "z": [1.0, 100.0, 1e21, 0.5, -0.0],
        "ｚ": "fullwidth z sorts after the emoji in UTF-16",
        "é": "café ",
        "\U0001f600": {"b": True, "a": None},
        "a": "é",
    }
    digests = [
        {"name": name, "note": note, "grant": value, "digest": grant_digest(value)}
        for name, value, note in (
            ("root_grant", g1, "a root grant, proof included"),
            ("sub_grant", g2, "a sub-grant: it carries the digest of the root grant"),
            ("proof_set_grant", pq_grant, "a grant with a proof set: the digest covers both"),
            (
                "jcs_canonical_form",
                jcs_sample,
                "the digest is over the JCS form: keys sorted by UTF-16 code units, numbers "
                "in shortest form, -0 written as 0",
            ),
        )
    ]

    # Fleet chains: credentials presented one by one, root first.
    def fleet_grant(signer: Signer, delegatee: Signer, **kw: Any) -> Dict[str, Any]:
        return grant_to(signer, delegatee, valid_seconds=FLEET_SECONDS, **kw)

    f1 = fleet_grant(root, a)
    f1_other = fleet_grant(root, a)  # a second grant from the same root to a
    f2 = _issue_under(a, _grant_intent(b.did), cid(), f1, valid_seconds=FLEET_SECONDS)
    f_leaf = _issue_under(
        b, _leaf_intent(), cid(), grant_chain(f1, f2), valid_seconds=FLEET_SECONDS
    )
    f2_nested = fleet_grant(a, b, chain=_nested_chain(a, f1, _grant_intent(b.did)))
    f_leaf_nested = _build(
        b,
        _leaf_intent(),
        cid(),
        chain=_nested_chain(b, f2_nested, _leaf_intent()),
        valid_seconds=FLEET_SECONDS,
    )
    f2_null = fleet_grant(a, b, subject_over={"parentGrantDigest": None})
    keys = {s.did: s.get_public_key_multikey() for s in (root, root2, a, b, c)}
    fleet: List[Dict[str, Any]] = []

    def fleet_case(name, creds, trusted_dids, expected, note):
        trusted = {did: keys[did] for did in trusted_dids}
        got = presented_chain_problem(creds)
        result = verify_delegated_chain(
            creds, trusted_root=trusted, replay_store=False, require_post_quantum=False
        )
        if got != expected or result.ok is not (expected is None):
            raise SystemExit(f"{name}: reference returned {got!r} / {result.reason!r}")
        if expected is not None and result.reason != f"credential {expected[0]}: {expected[1]}":
            raise SystemExit(f"{name}: fleet reason {result.reason!r}")
        fleet.append(
            {
                "name": name,
                "note": note,
                "trustedRoots": trusted,
                "requirePostQuantum": False,
                "credentials": creds,
                "expected": None if expected is None else expected[1],
                "index": None if expected is None else expected[0],
            }
        )

    for name, creds, root_did, expected, note in (
        ("fleet_valid", [f1, f2, f_leaf], root.did, None, "root grant, a's sub-grant, b's action"),
        (
            "fleet_older_nested",
            [f1, f2_nested, f_leaf_nested],
            root.did,
            None,
            "a sub-grant without a digest (the older nested form) is read as before",
        ),
        (
            "fleet_first_credential_names_a_parent",
            [f2, f_leaf],
            a.did,
            (0, "delegation_parent_mismatch"),
            "the root grant is cut off, even with a trusted as a root",
        ),
        (
            "fleet_digest_mismatch",
            [f1_other, f2, f_leaf],
            root.did,
            (1, "delegation_parent_mismatch"),
            "a's sub-grant was made under another grant from the same root to a",
        ),
        (
            "fleet_digest_not_a_string",
            [f1, f2_null, f_leaf],
            root.did,
            (1, "malformed_delegation"),
            "parentGrantDigest is null",
        ),
    ):
        fleet_case(name, creds, [root_did], expected, note)

    # Credentials that embed a chain (an older nested sub-grant, or an action
    # signed under a grant) must end it at the credential before them. Made
    # after the cases above, so their ids and proofs stay as they were.
    f1_root2 = fleet_grant(root2, a)
    f2_nested_root2 = fleet_grant(a, b, chain=_nested_chain(a, f1_root2, _grant_intent(b.did)))
    f2_other = _issue_under(a, _grant_intent(b.did), cid(), f1_other, valid_seconds=FLEET_SECONDS)
    f_leaf_other = _issue_under(
        b, _leaf_intent(), cid(), grant_chain(f1_other, f2_other), valid_seconds=FLEET_SECONDS
    )
    f_leaf_plain = _build(b, _leaf_intent(), cid(), valid_seconds=FLEET_SECONDS)
    f2_both = fleet_grant(
        a,
        b,
        chain=_nested_chain(a, f1, _grant_intent(b.did)),
        subject_over={"parentGrantDigest": grant_digest(f1)},
    )
    f2_chain_null = fleet_grant(a, b, subject_over={"delegationChain": None})
    f3_nested = fleet_grant(b, c, chain=_nested_chain(b, f2_nested, _grant_intent(c.did)))
    f_leaf_c = _build(c, _leaf_intent(), cid(), valid_seconds=FLEET_SECONDS)
    for name, creds, trusted_dids, expected, note in (
        (
            "fleet_nested_sub_grant_from_another_root",
            [f1, f2_nested_root2, f_leaf_plain],
            [root.did, root2.did],
            (1, "delegation_parent_mismatch"),
            "a holds grants from two trusted roots; its older nested sub-grant made under the "
            "second root's grant is presented after the first root's grant: the chain it "
            "embeds does not end at credential 0",
        ),
        (
            "fleet_nested_sub_grant_first",
            [f2_nested, f_leaf_plain],
            [root.did, a.did],
            (0, "delegation_parent_mismatch"),
            "an older nested sub-grant is presented as credential 0, even with a trusted as a "
            "root: it embeds a chain, so it is not a root grant",
        ),
        (
            "fleet_leaf_embeds_another_chain",
            [f1, f2, f_leaf_other],
            [root.did],
            (2, "delegation_parent_mismatch"),
            "b's action was signed under another chain from the same root (a second grant to a "
            "and a's sub-grant under it): the last link of the chain it embeds is not "
            "credential 1",
        ),
        (
            "fleet_digest_and_chain",
            [f1, f2_both, f_leaf_plain],
            [root.did],
            (1, "malformed_delegation"),
            "a's sub-grant carries the digest of credential 0 and also an embedded chain: "
            "never both",
        ),
        (
            "fleet_chain_not_a_list",
            [f1, f2_chain_null, f_leaf_plain],
            [root.did],
            (1, "malformed_delegation"),
            "a's sub-grant has delegationChain null: present, and not a list",
        ),
        (
            "fleet_older_nested_two_hops",
            [f1, f2_nested, f3_nested, f_leaf_c],
            [root.did],
            None,
            "two older nested sub-grants: each embeds a chain whose last link carries the "
            "credential before it; c's action embeds no chain and is read as before",
        ),
    ):
        fleet_case(name, creds, trusted_dids, expected, note)

    # The credential being verified: its own binding fields follow the same
    # shape rule as every grant's (in the full verifiers' shape check too).
    case(
        "top_level_sub_grant_alone",
        g2,
        None,
        "a's sub-grant verified on its own: a string digest and no chain is valid by itself "
        "(whether it was made under a trusted chain is checked with its grant chain)",
    )
    for name, value in (("null", None), ("number", 5)):
        case(
            f"top_level_digest_{name}",
            grant_to(b, c, subject_over={"parentGrantDigest": value}),
            "malformed_delegation",
            f"the verified credential's own parentGrantDigest is {json.dumps(value)}: present, "
            "and not a string",
        )
    case(
        "top_level_digest_and_chain",
        _build(
            b,
            _leaf_intent(),
            cid(),
            chain=b_links,
            subject_over={"parentGrantDigest": grant_digest(g2)},
        ),
        "malformed_delegation",
        "b's credential carries a delegationChain and also a parentGrantDigest (the digest of "
        "its last grant): never both",
    )

    # The fleet reads an issuer object's string id as the issuer. Made after
    # every case above, so their ids and proofs stay as they were.
    f1_obj = fleet_grant(root, a, issuer={"id": root.did})
    f2_obj = _issue_under(a, _grant_intent(b.did), cid(), f1_obj, valid_seconds=FLEET_SECONDS)
    f_leaf_obj = _issue_under(
        b, _leaf_intent(), cid(), grant_chain(f1_obj, f2_obj), valid_seconds=FLEET_SECONDS
    )
    fleet_case(
        "fleet_issuer_object",
        [f1_obj, f2_obj, f_leaf_obj],
        [root.did],
        None,
        'the root grant\'s issuer is an object, {"id": <root>}: the fleet reads its string id '
        "as the issuer, the same as an issuer string",
    )

    # Under a spend cap an action states what it spends. Made after every case
    # above, so their ids and proofs stay as they were.
    g1_cap = _build(root, dict(_grant_intent(a.did), policy={"maxSpend": 20}), cid())
    g2_cap = _issue_under(a, _grant_intent(b.did), cid(), g1_cap)
    for name, intent, expected, note in (
        (
            "spend_unstated_under_inherited_cap",
            _leaf_intent(),
            "scope_exceeds_parent:policy",
            "the root grant caps spending at 20 and a's sub-grant writes no policy: b's action "
            "states no amount",
        ),
        (
            "spend_stated_under_inherited_cap",
            dict(_leaf_intent(), amount=20),
            None,
            "b's action states 20 under the inherited cap of 20",
        ),
    ):
        case(
            name,
            _build(b, intent, cid(), chain=_plain_links([g1_cap, g2_cap], intent)),
            expected,
            note,
        )

    return {
        "description": (
            "Flat delegation chains. A sub-grant names the grant it was made under in "
            "credentialSubject.parentGrantDigest: the digest of that whole grant, proof "
            "included, 'u' + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A credential "
            "signed under a grant chain carries one delegationChain link per grant, root first. "
            "`digests`: grant_digest(grant) must equal `digest`, compared as exact strings. "
            "`cases`: the format of vector.json; evaluate verify_delegation_chain at `now` "
            "with `trustedRoots` and `requirePostQuantum`. First the verified credential's own binding fields (the full "
            "verifiers apply the same rule in their shape check): a parentGrantDigest that is "
            "not a string, a delegationChain that is not a list, or a digest together with a "
            "non-empty delegationChain is malformed_delegation; a string digest and no chain is "
            "valid by itself. The binding rule runs at the end of the pre-filter, only when "
            "every link's parentCredential is an object, link by link: a parentGrantDigest that "
            "is not a string, a delegationChain that is not a list, or a digest together with "
            "a non-empty embedded chain is malformed_delegation; the first link's grant must "
            "carry neither; every later link's grant must carry the digest of the grant before "
            "it or (the older nested form) embed a chain JCS-equal to the links before it; "
            "otherwise delegation_parent_mismatch. `generated`: build the chain the `generator` "
            "entry describes for the case's `form` and `links`; the JCS length of its "
            "delegationChain must be `expectedChainBytes` and grant_digest of the credential "
            "`expectedCredentialDigest` (the flat_N_links cases are the same construction). "
            "`fleet`: credentials presented one by one, root first, to the fleet verifier with "
            "`trustedRoots` (DID to Multikey), checked in order before any key is looked up: "
            "a parentGrantDigest that is not a string, a delegationChain that is not a list, "
            "or a digest together with a non-empty delegationChain is malformed_delegation; "
            "credential 0 may carry neither a digest nor a non-empty delegationChain; a later "
            "credential with a digest must carry the digest of the credential before it; a "
            "later credential with a non-empty delegationChain must end it with a link whose "
            "parentCredential is an object JCS-equal to the credential before it; otherwise "
            "delegation_parent_mismatch. A credential with neither is read as before. The "
            "fleet reads each credential's issuer as the issuer string, the first entry of an "
            "issuer list, or an issuer object's string id. "
            "`expected` is null when the chain verifies, otherwise the code, and the fleet "
            "refusal is 'credential {index}: {expected}'. Fleet credentials stay valid until "
            "2126, so check them at the time of the run."
        ),
        "spec": "Specification 9.2 and 9.3 (v1.7): flat delegation chains",
        "version": "1.0",
        "generator": {
            "identities": (
                "identity j (0 to links) is the did:key of the Ed25519 seed "
                "SHA-256(UTF-8('vouch-delegation-chain-vector:gen-' + j)); identity 0 is the root"
            ),
            "credential": (
                "every credential is a Vouch Credential as signers build it: @context [VC 2.0, "
                "https://vouch-protocol.com/contexts/v1], id, type [VerifiableCredential, "
                "VouchCredential], issuer, validFrom 2026-11-10T00:00:00Z, validUntil "
                "2026-11-11T00:00:00Z, credentialSubject {id: the issuer, vouchVersion: '1.0', "
                "intent, and parentGrantDigest or delegationChain when present}, and one "
                "eddsa-jcs-2022 proof created at validFrom by '<issuer>#<mb>' (the did:key's "
                "key value as the fragment) for assertionMethod, carrying a copy of the "
                "credential's @context"
            ),
            "ids": (
                "grant j (1 to links) is urn:uuid:00000000-0000-4000-P{links:03d}-{j:012d} and "
                "the credential the same with j = 0, where P is '9' for flat and 'a' for nested"
            ),
            "grantIntent": _grant_intent("<identity j>"),
            "credentialIntent": _leaf_intent(),
            "grants": (
                "grant j is issued by identity j-1 to identity j; grant 1 is a root grant. "
                "flat: grant j >= 2 carries parentGrantDigest = grant_digest(grant j-1). "
                "nested: grant j >= 2 carries delegationChain = grant j-1's own delegationChain "
                "(grant 1 has none) followed by the link for grant j-1"
            ),
            "link": (
                "the link for grant j: {issuer: grant j's issuer, subject: identity j, intent: "
                "the intent signed at the next step (grant j+1's, or the credential's for the "
                "last grant), validFrom and validUntil: grant j's, parentProofValue: the first "
                "64 characters of grant j's proofValue, parentCredential: grant j}"
            ),
            "credentialChain": (
                "the credential is issued by identity `links`. flat: its delegationChain is the "
                "links for grants 1 to `links`. nested: the last grant's own delegationChain "
                "followed by the link for the last grant"
            ),
        },
        "digests": digests,
        "cases": cases,
        "generated": generated,
        "fleet": fleet,
    }


def render_flat() -> str:
    return json.dumps(flat_vector(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render(), encoding="utf-8")
    SIZE_OUT.write_text(render_size_guard(), encoding="utf-8")
    if "--pq" in sys.argv:
        PQ_OUT.write_text(
            json.dumps(pq_vector(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"wrote {PQ_OUT.relative_to(ROOT)}")
    FLAT_OUT.write_text(render_flat(), encoding="utf-8")
    print(
        f"wrote {OUT.relative_to(ROOT)}, {SIZE_OUT.relative_to(ROOT)} and {FLAT_OUT.relative_to(ROOT)}"
    )
