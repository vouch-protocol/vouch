#!/usr/bin/env python3
"""
Generate the robotics scope vector (scope_vector.json).

Covers how the plain robotics checks read the limits they are given: a
physical scope, a lease or grant scope, a handover envelope, a geoscope
region, a kinematic envelope, an autonomy schedule step, a wear scope and the
conformance profiles. A limit the check cannot read in full (a member it does
not know, no limit at all, or something that is not a plain scope, such as a
whole signed credential) never allows a motion.

Each case names the robotics facade (`fn`) every binding calls by name, its
JSON `request` (the same request the generic robotics call takes, with `now`
fixed), and either the answer the Python reference computed (`expect`) or
`"error": true` when the call must be refused with an error. Keys are raw
Ed25519 public keys as standard base64 (single key) or base64url (key maps).

Run:  PYTHONPATH=<repo> python test-vectors/robotics/scope_generate.py
"""

import base64
import copy
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from binding_generate import Party, resign  # noqa: E402

from vouch import _corecall  # noqa: E402
from vouch.profiles.robotics import access, capability, geoscope, lease  # noqa: E402
from vouch.profiles.robotics.capability import PhysicalAction  # noqa: E402

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NOW = "2026-01-01T00:02:00Z"

SCOPE = {"maxForceN": 20.0, "maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 0.25}
FAST = {"forceN": 80.0, "speedMps": 2.0, "nearHumans": True}
GENTLE = {"forceN": 10.0, "speedMps": 0.2, "nearHumans": True}


# The checks here that follow the post-quantum rule.
ED25519_ALONE_CHECKS = {
    "authorize_access",
    "check_physical_action",
    "lease_permits",
    "verify_access_grant",
    "verify_delegation_lease",
    "verify_geoscoped_grant",
    "verify_geoscoped_sub_grant",
    "verify_human_handover",
    "verify_physical_scope_credential",
}


def std(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def main():
    authority = Party(0x71, "did:web:scope-authority.example.com")
    robot = Party(0x72, "did:web:scope-robot.example.com")
    cases = []

    def run(fn, request):
        try:
            return True, _corecall.robotics(fn, request)
        except (_corecall.CoreError, ValueError) as exc:
            return False, str(exc)

    def add(name, fn, request, want):
        """Record a case. `want` is "error", or a test the answer must pass."""
        request = {**request, "now": NOW}
        # These credentials carry the Ed25519 proof alone: builders sign with
        # postQuantum false and the checks run with requirePostQuantum false.
        if fn.startswith("build_") and isinstance(request.get("params"), dict):
            request["params"] = {**request["params"], "postQuantum": False}
        elif fn in ED25519_ALONE_CHECKS:
            request["requirePostQuantum"] = False
        ok, answer = run(fn, request)
        if want == "error":
            assert not ok, (name, answer)
            cases.append({"name": name, "fn": fn, "request": request, "error": True})
            return
        assert ok, (name, answer)
        assert want(answer), (name, answer)
        cases.append({"name": name, "fn": fn, "request": request, "expect": answer})

    def refused(answer):
        return answer.get("ok") is False and len(answer.get("reasons", [])) > 0

    def allowed(answer):
        return answer.get("ok") is True and answer.get("reasons") == []

    def refused_with(*reasons):
        def want(answer):
            return answer.get("ok") is False and answer.get("reasons") == list(reasons)

        return want

    # A signed scope credential, to hand in where a plain scope goes.
    cred = resign(
        capability.build_physical_scope_credential(
            authority.signer,
            subject_did=robot.did,
            max_force_n=SCOPE["maxForceN"],
            max_speed_mps=SCOPE["maxSpeedMps"],
            max_speed_near_humans_mps=SCOPE["maxSpeedNearHumansMps"],
            valid_from=T0,
            valid_seconds=3600,
        ),
        authority,
    )

    # --- the plain physical scope check ------------------------------------
    plain = [
        ("a real scope refuses a fast motion", SCOPE, FAST, refused),
        ("a real scope allows a gentle motion", SCOPE, GENTLE, allowed),
        ("misspelt limits are refused", {"maxForceNN": 20, "maxSpeedMsp": 0.5}, FAST, refused),
        ("misspelt limits refuse even a gentle motion", {"maxForceNN": 20}, GENTLE, refused),
        (
            "one unknown member beside real limits is refused",
            {**SCOPE, "maxSpeedNearHuman": 0.1},
            GENTLE,
            refused,
        ),
        ("an empty scope is refused", {}, GENTLE, refused),
        ("a signed credential in place of a scope is refused", cred, GENTLE, refused),
        ("a list in place of a scope is refused", [SCOPE], GENTLE, refused),
        ("a string in place of a scope is refused", "maxForceN", GENTLE, refused),
        ("a number in place of a scope is refused", 20, GENTLE, refused),
        (
            "a scope that limits only zones allows its zone",
            {"allowedZones": ["cell-1"]},
            {"zone": "cell-1"},
            allowed,
        ),
        (
            "a scope with an empty zone list allows nothing",
            {"allowedZones": []},
            {"zone": "cell-1"},
            refused,
        ),
        (
            "a shift window inside its hours allows",
            {"shiftWindows": [{"start": "06:00", "end": "18:00"}]},
            {"timeHm": "09:00"},
            allowed,
        ),
        (
            "a shift window with an extra member is refused",
            {"shiftWindows": [{"start": "06:00", "end": "18:00", "days": ["mon"]}]},
            {"timeHm": "09:00"},
            refused,
        ),
    ]
    full = {
        **SCOPE,
        "allowedZones": ["cell-1"],
        "shiftWindows": [{"start": "06:00", "end": "18:00"}],
    }
    plain += [
        (
            "an action that gives no value is refused for each one the scope limits",
            full,
            {},
            refused_with(
                "field_missing: force_n",
                "field_missing: speed_mps",
                "field_missing: zone",
                "field_missing: time_hm",
            ),
        ),
        (
            "an action that gives every value is checked in full",
            full,
            {**GENTLE, "zone": "cell-1", "timeHm": "09:00"},
            allowed,
        ),
        (
            "an empty zone list refuses an action that names no zone",
            {"allowedZones": []},
            FAST,
            refused_with("field_missing: zone"),
        ),
        (
            "an empty shift-window list refuses an action that gives no time",
            {"shiftWindows": []},
            FAST,
            refused_with("field_missing: time_hm"),
        ),
        (
            "a zone scope refuses an action that names no zone",
            {"allowedZones": ["dock"]},
            GENTLE,
            refused_with("field_missing: zone"),
        ),
        (
            "a time window from midnight to midnight refuses an action with no time",
            {"shiftWindows": [{"start": "00:00", "end": "00:00"}]},
            GENTLE,
            refused_with("field_missing: time_hm"),
        ),
        (
            "a force cap refuses an action with no force",
            {"maxForceN": 20},
            {"speedMps": 0.1, "nearHumans": False},
            refused_with("field_missing: force_n"),
        ),
        (
            "a speed cap refuses an action with no speed",
            {"maxSpeedMps": 0.5},
            {"forceN": 1.0, "nearHumans": False},
            refused_with("field_missing: speed_mps"),
        ),
        (
            "a near-human cap refuses an action with no speed",
            {"maxSpeedNearHumansMps": 0.1},
            {"nearHumans": True},
            refused_with("field_missing: speed_mps"),
        ),
        (
            "an action that does not say whether a person is near gets the near-human cap",
            {"maxSpeedNearHumansMps": 0.1},
            {"speedMps": 3.0},
            refused_with("near_humans speed_exceeded: 3 m/s > 0.1 m/s"),
        ),
        (
            "an action that says no person is near gets the plain cap",
            {"maxSpeedNearHumansMps": 0.1},
            {"speedMps": 3.0, "nearHumans": False},
            allowed,
        ),
    ]
    for name, scope, action, want in plain:
        add(
            f"plain check: {name}",
            "check_physical_action_scope",
            {"scope": scope, "action": action},
            want,
        )

    for name, scope in (
        ("a real scope", SCOPE),
        ("misspelt limits", {"maxForceNN": 20, "maxSpeedMsp": 0.5}),
        ("an empty scope", {}),
        ("a signed credential", cred),
        ("a list", [SCOPE]),
    ):
        want = (lambda a: a == []) if scope is SCOPE else (lambda a: len(a) > 0)
        add(f"scope problems: {name}", "scope_problems", {"params": {"scope": scope}}, want)

    # --- the signed check ---------------------------------------------------
    def signed_case(name, credential, want):
        add(
            f"signed check: {name}",
            "check_physical_action",
            {
                "scopeCredential": credential,
                "action": GENTLE,
                "publicKey": std(authority.raw),
                "issuerDid": authority.did,
                "robotDid": robot.did,
            },
            want,
        )

    signed_case("a signed real scope allows a gentle motion", cred, allowed)
    for name, scope in (
        ("a signed empty scope is refused", {}),
        ("a signed misspelt scope is refused", {"maxForceNN": 20}),
    ):
        bad = copy.deepcopy(cred)
        bad["credentialSubject"]["physicalScope"] = scope
        signed_case(name, resign(bad, authority), refused)
    add(
        "build: a scope credential with a misspelt limit is refused",
        "build_physical_scope_credential",
        {
            "signerSeed": std(bytes([0x71]) * 32),
            "params": {
                "issuerDid": authority.did,
                "subjectDid": robot.did,
                "maxForceNN": 20,
                "maxSpeedMps": 0.5,
                "validFrom": "2026-01-01T00:00:00Z",
            },
        },
        "error",
    )

    # --- verifying a scope credential --------------------------------------
    def verify_scope(name, credential, want, key=None, subject=None):
        add(
            f"verify scope: {name}",
            "verify_physical_scope_credential",
            {
                "credential": credential,
                "publicKey": std(key or authority.raw),
                "issuerDid": authority.did,
                "subjectDid": subject or robot.did,
            },
            want,
        )

    verify_scope("a signed real scope gives its scope", cred, lambda a: a == SCOPE)
    verify_scope("a wrong key gives nothing", cred, lambda a: a is None, key=robot.raw)
    verify_scope(
        "another robot gives nothing", cred, lambda a: a is None, subject="did:web:other.example"
    )
    tampered = copy.deepcopy(cred)
    tampered["credentialSubject"]["physicalScope"]["maxForceN"] = 1000.0
    verify_scope("a tampered scope gives nothing", tampered, lambda a: a is None)
    misspelt = copy.deepcopy(cred)
    misspelt["credentialSubject"]["physicalScope"] = {"maxForceNN": 20}
    verify_scope(
        "a signed misspelt scope gives nothing", resign(misspelt, authority), lambda a: a is None
    )

    add(
        "build: a scope credential with no limit is refused",
        "build_physical_scope_credential",
        {
            "signerSeed": std(bytes([0x71]) * 32),
            "params": {
                "issuerDid": authority.did,
                "subjectDid": robot.did,
                "validFrom": "2026-01-01T00:00:00Z",
            },
        },
        "error",
    )

    # --- attenuation --------------------------------------------------------
    for name, parent, child, want in (
        ("a narrower child attenuates", SCOPE, {**SCOPE, "maxForceN": 10.0}, True),
        ("a child with an unknown member does not", SCOPE, {**SCOPE, "maxForceNX": 1}, False),
        ("a parent with an unknown member does not", {**SCOPE, "maxForceNX": 1}, SCOPE, False),
        ("an empty parent does not", {}, SCOPE, False),
        ("an empty child does not", SCOPE, {}, False),
    ):
        add(
            f"attenuates: {name}",
            "attenuates",
            {"parent": parent, "child": child},
            lambda a, w=want: a is w,
        )

    # --- delegation lease ---------------------------------------------------
    good_lease = resign(
        lease.build_delegation_lease(
            authority.signer,
            robot_did=robot.did,
            lease_id="lease-1",
            scope=SCOPE,
            valid_seconds=3600,
            valid_from=T0,
        ),
        authority,
    )
    misspelt_lease = copy.deepcopy(good_lease)
    misspelt_lease["credentialSubject"]["physicalScope"] = {"maxForceNN": 20}
    misspelt_lease = resign(misspelt_lease, authority)
    empty_lease = copy.deepcopy(good_lease)
    empty_lease["credentialSubject"]["physicalScope"] = {}
    empty_lease = resign(empty_lease, authority)
    keys = {authority.did: authority.x}
    for name, credential, want in (
        ("a real lease verifies", good_lease, lambda a: isinstance(a, dict)),
        ("a lease with a misspelt limit does not verify", misspelt_lease, lambda a: a is None),
        ("a lease with an empty scope does not verify", empty_lease, lambda a: a is None),
    ):
        add(
            f"lease: {name}",
            "verify_delegation_lease",
            {
                "credential": credential,
                "publicKey": std(authority.raw),
                "issuerDid": authority.did,
                "expectedRobot": robot.did,
            },
            want,
        )
    for name, credential, action, want in (
        ("a real lease permits a gentle motion", good_lease, GENTLE, True),
        ("a real lease refuses a fast motion", good_lease, FAST, False),
        ("a misspelt lease refuses a gentle motion", misspelt_lease, GENTLE, False),
        ("an empty lease refuses a gentle motion", empty_lease, GENTLE, False),
    ):
        add(
            f"lease permits: {name}",
            "lease_permits",
            {
                "params": {
                    "subject": credential["credentialSubject"],
                    "action": action,
                    "credential": credential,
                    "publicKeys": keys,
                }
            },
            lambda a, w=want: a is w,
        )
    add(
        "build: a lease with a misspelt limit is refused",
        "build_delegation_lease",
        {
            "signerSeed": std(bytes([0x71]) * 32),
            "params": {
                "issuerDid": authority.did,
                "robotDid": robot.did,
                "leaseId": "lease-2",
                "scope": {"maxForceNN": 20},
                "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2026-01-01T01:00:00Z",
            },
        },
        "error",
    )
    lease_params = {
        "issuerDid": authority.did,
        "robotDid": robot.did,
        "leaseId": "lease-2",
        "scope": {"maxForceN": 20.0},
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2026-01-01T01:00:00Z",
    }
    for name, params in (
        (
            "a misspelt validUntil",
            {
                **{k: v for k, v in lease_params.items() if k != "validUntil"},
                "validUntill": "2026-01-01T01:00:00Z",
            },
        ),
        ("a misspelt parentLeaseId", {**lease_params, "parentLeaseid": "lease-1"}),
        ("a limit outside the scope", {**lease_params, "maxForceNN": 1}),
        ("an empty validUntil", {**lease_params, "validUntil": ""}),
        ("a validFrom that is not a time", {**lease_params, "validFrom": "soon"}),
    ):
        add(
            f"build: a lease with {name} is refused",
            "build_delegation_lease",
            {"signerSeed": std(bytes([0x71]) * 32), "params": params},
            "error",
        )

    # --- handover envelope --------------------------------------------------
    for name, scope, want in (
        ("a real scope holds a gentle handover", SCOPE, True),
        ("an empty scope holds nothing", {}, False),
        ("a misspelt scope holds nothing", {"maxForceNN": 20}, False),
        ("a scope that limits only zones holds nothing", {"allowedZones": ["cell-1"]}, False),
        ("a signed credential holds nothing", cred, False),
        ("a scope with only a speed cap holds nothing", {"maxSpeedMps": 0.2}, False),
        (
            "a scope with only a near-human speed cap holds nothing",
            {"maxSpeedNearHumansMps": 0.2},
            False,
        ),
        ("a scope with only a force cap holds nothing", {"maxForceN": 10.0}, False),
        (
            "a force cap with a near-human speed cap holds a gentle handover",
            {"maxForceN": 10.0, "maxSpeedNearHumansMps": 0.2},
            True,
        ),
        (
            "a force cap with a plain speed cap holds a gentle handover",
            {"maxForceN": 10.0, "maxSpeedMps": 0.2},
            True,
        ),
    ):
        add(
            f"handover: {name}",
            "handover_in_envelope",
            {"params": {"forceN": 5.0, "speedMps": 0.1, "scope": scope}},
            lambda a, w=want: a is w,
        )

    # --- geoscope -----------------------------------------------------------
    sphere = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}
    for name, region, want in (
        ("a real sphere holds a near point", sphere, lambda a: a is True),
        ("a sphere with a misspelt radius is refused", {**sphere, "radiusMax": 5.0}, "error"),
        (
            "a box with an extra bound is refused",
            {"type": "box", "minM": [0, 0, 0], "maxM": [9, 9, 9], "maxAltM": 1},
            "error",
        ),
        (
            "an altitude band with an extra bound is refused",
            {"type": "altitudeBand", "minM": 0, "maxM": 100, "radiusM": 1},
            "error",
        ),
        ("an unknown region type is refused", {"type": "cone", "radiusM": 5.0}, "error"),
    ):
        add(
            f"region: {name}",
            "region_contains",
            {"params": {"region": region, "position": [1.0, 1.0, 0.0]}},
            want,
        )
    add(
        "region: a child with an extra bound is refused",
        "region_attenuates",
        {"params": {"parent": sphere, "child": {**sphere, "radiusM": 10.0, "maxAltM": 3}}},
        "error",
    )
    for name, subject, want in (
        ("a real grant permits inside", {"id": robot.did, "region": sphere}, True),
        (
            "a grant with a misspelt region does not permit",
            {"id": robot.did, "region": {**sphere, "radiusMax": 5.0}},
            False,
        ),
        (
            "a grant with a misspelt scope does not permit",
            {"id": robot.did, "region": sphere, "physicalScope": {"maxForceNN": 20}},
            False,
        ),
        (
            "a grant with an empty scope does not permit",
            {"id": robot.did, "region": sphere, "physicalScope": {}},
            False,
        ),
        (
            "a grant with a real scope permits inside",
            {"id": robot.did, "region": sphere, "physicalScope": SCOPE},
            True,
        ),
        (
            "a grant with a misspelt physicalScope member does not permit",
            {"id": robot.did, "region": sphere, "physicalScopee": {"maxForceN": 20}},
            False,
        ),
        (
            "a grant with a member it does not define does not permit",
            {"id": robot.did, "region": sphere, "zones": ["A"]},
            False,
        ),
    ):
        add(
            f"geoscope permits: {name}",
            "geoscope_permits",
            {"params": {"subject": subject, "position": [1.0, 1.0, 0.0]}},
            lambda a, w=want: a is w,
        )

    # A sub-grant checked against its parent grant keeps the parent's limits.
    def geo_grant(grant_id, region, physical_scope, parent_id="g-parent", seconds=3600):
        return geoscope.build_geoscoped_grant(
            authority.signer,
            holder_did=robot.did,
            grant_id=grant_id,
            region=region,
            physical_scope=physical_scope,
            parent_grant_id=parent_id,
            valid_seconds=seconds,
            valid_from=T0,
        )

    inner = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 10.0}
    parent_grant = geo_grant("g-parent", sphere, {"maxForceN": 10.0}, parent_id=None)
    for name, child, want in (
        (
            "a sub-grant that keeps a lower force cap verifies",
            geo_grant("g-narrow", inner, {"maxForceN": 5.0}),
            lambda a: isinstance(a, dict),
        ),
        (
            "a sub-grant with a higher force cap is refused",
            geo_grant("g-wide", inner, {"maxForceN": 1000.0}),
            lambda a: a is None,
        ),
        (
            "a sub-grant that drops the parent's scope is refused",
            geo_grant("g-dropped", inner, None),
            lambda a: a is None,
        ),
        (
            "a sub-grant with a wider region is refused",
            geo_grant("g-far", {**sphere, "radiusM": 500.0}, {"maxForceN": 5.0}),
            lambda a: a is None,
        ),
        (
            "a sub-grant that outlives its parent is refused",
            geo_grant("g-long", inner, {"maxForceN": 5.0}, seconds=30 * 24 * 3600),
            lambda a: a is None,
        ),
        (
            "a sub-grant that names another parent is refused",
            geo_grant("g-other", inner, {"maxForceN": 5.0}, parent_id="OTHER"),
            lambda a: a is None,
        ),
        (
            "a sub-grant that names no parent is refused",
            geo_grant("g-orphan", inner, {"maxForceN": 5.0}, parent_id=None),
            lambda a: a is None,
        ),
    ):
        add(
            f"geoscope sub-grant: {name}",
            "verify_geoscoped_sub_grant",
            {
                "params": {
                    "credential": child,
                    "rootKeys": {authority.did: authority.x},
                    "parent": parent_grant,
                }
            },
            want,
        )
    # Only the parent's holder (or the parent's own issuer) may sub-grant. The
    # root keys say who may issue a root grant; the holder keys say whose
    # sub-grant counts. A holder key never checks a root grant.
    child_robot = "did:web:scope-child-robot.example.com"
    mallory = Party(0x74, "did:web:scope-mallory.example.com")

    def signed_sub_grant(party, holder):
        return geoscope.build_geoscoped_grant(
            party.signer,
            holder_did=holder,
            grant_id="g-handed-on",
            region=inner,
            physical_scope={"maxForceN": 5.0},
            parent_grant_id="g-parent",
            valid_seconds=3600,
            valid_from=T0,
        )

    roots = {authority.did: authority.x}
    holders = {robot.did: robot.x, mallory.did: mallory.x}
    for name, child, want in (
        (
            "a sub-grant the parent's holder signs verifies",
            signed_sub_grant(robot, child_robot),
            lambda a: isinstance(a, dict) and a.get("id") == child_robot,
        ),
        (
            "a sub-grant signed by a third key in the key map is refused",
            signed_sub_grant(mallory, mallory.did),
            lambda a: a is None,
        ),
        (
            "a sub-grant a third key signs for the holder is refused",
            signed_sub_grant(mallory, robot.did),
            lambda a: a is None,
        ),
    ):
        add(
            f"geoscope sub-grant: {name}",
            "verify_geoscoped_sub_grant",
            {
                "params": {
                    "credential": child,
                    "rootKeys": roots,
                    "holderKeys": holders,
                    "parent": parent_grant,
                }
            },
            want,
        )

    # The holder cannot make a root grant of her own and hang a sub-grant on
    # it, even with the same grantId as a real parent.
    def holder_grant(grant_id, region, physical_scope, parent_id, holder=None):
        return geoscope.build_geoscoped_grant(
            robot.signer,
            holder_did=holder or robot.did,
            grant_id=grant_id,
            region=region,
            physical_scope=physical_scope,
            parent_grant_id=parent_id,
            valid_seconds=3600,
            valid_from=T0,
        )

    huge = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 1.0e7}
    fake_root = holder_grant("g-parent", huge, None, None)
    fake_child = holder_grant("g-wide-open", huge, None, "g-parent", holder=child_robot)
    self_parent = holder_grant("g-self", huge, None, "g-self")
    authority_self = geo_grant("g-self", inner, {"maxForceN": 5.0}, parent_id="g-self")
    for name, child, parent, want in (
        (
            "a root grant the holder signs for herself is refused as a parent",
            fake_child,
            fake_root,
            lambda a: a is None,
        ),
        (
            "the holder's wide sub-grant under the real parent is refused",
            fake_child,
            parent_grant,
            lambda a: a is None,
        ),
        (
            "a grant that names itself as its parent is refused",
            self_parent,
            self_parent,
            lambda a: a is None,
        ),
        (
            "an authority grant that names itself as its parent is refused",
            authority_self,
            authority_self,
            lambda a: a is None,
        ),
        (
            "a sub-grant with the parent's own grantId is refused",
            geo_grant("g-parent", inner, {"maxForceN": 5.0}),
            parent_grant,
            lambda a: a is None,
        ),
        (
            "a parent that is itself a sub-grant is refused",
            geo_grant("g-grandchild", inner, {"maxForceN": 1.0}, parent_id="g-narrow"),
            geo_grant("g-narrow", inner, {"maxForceN": 5.0}),
            lambda a: a is None,
        ),
    ):
        add(
            f"geoscope sub-grant: {name}",
            "verify_geoscoped_sub_grant",
            {
                "params": {
                    "credential": child,
                    "rootKeys": roots,
                    "holderKeys": holders,
                    "parent": parent,
                }
            },
            want,
        )
    add(
        "geoscope sub-grant: a holder key alone does not make a root grant",
        "verify_geoscoped_sub_grant",
        {
            "params": {
                "credential": fake_child,
                "rootKeys": roots,
                "holderKeys": {robot.did: robot.x},
                "parent": fake_root,
            }
        },
        lambda a: a is None,
    )
    for name, params in (
        ("no root keys is refused", {"credential": fake_child, "parent": parent_grant}),
        (
            "the old single key set is refused",
            {"credential": fake_child, "parent": parent_grant, "publicKeys": roots},
        ),
    ):
        add(
            f"geoscope sub-grant: {name}", "verify_geoscoped_sub_grant", {"params": params}, "error"
        )
    tampered_parent = copy.deepcopy(parent_grant)
    tampered_parent["credentialSubject"]["physicalScope"]["maxForceN"] = 1000.0
    add(
        "geoscope sub-grant: a parent that does not verify is refused",
        "verify_geoscoped_sub_grant",
        {
            "params": {
                "credential": geo_grant("g-under-tamper", inner, {"maxForceN": 50.0}),
                "rootKeys": {authority.did: authority.x},
                "parent": tampered_parent,
            }
        },
        lambda a: a is None,
    )
    add(
        "geoscope grant: a parent given to the plain verify is refused",
        "verify_geoscoped_grant",
        {
            "params": {
                "credential": geo_grant("g-both", inner, {"maxForceN": 5.0}),
                "publicKeys": {authority.did: authority.x},
                "parent": parent_grant,
            }
        },
        "error",
    )
    # A subject member the grant does not define is refused, signed or not.
    for name, member in (
        ("a misspelt physicalScope", {"physicalScopee": {"maxForceN": 20.0}}),
        ("an unknown member", {"note": "x"}),
    ):
        odd_grant = copy.deepcopy(geo_grant("g-odd", inner, None, parent_id=None))
        odd_grant["credentialSubject"].update(member)
        add(
            f"geoscope grant: a subject with {name} is refused",
            "verify_geoscoped_grant",
            {
                "params": {
                    "credential": resign(odd_grant, authority),
                    "publicKeys": {authority.did: authority.x},
                }
            },
            lambda a: a is None,
        )
    add(
        "build: a geoscoped grant with a misspelt scope is refused",
        "build_geoscoped_grant",
        {
            "seed": std(bytes([0x71]) * 32),
            "params": {
                "issuerDid": authority.did,
                "holderDid": robot.did,
                "grantId": "g-1",
                "region": sphere,
                "physicalScope": {"maxForceNN": 20},
                "created": "2026-01-01T00:00:00Z",
                "validSeconds": 3600,
            },
        },
        "error",
    )

    add(
        "build: a geoscoped grant with a misspelt parameter is refused",
        "build_geoscoped_grant",
        {
            "seed": std(bytes([0x71]) * 32),
            "params": {
                "issuerDid": authority.did,
                "holderDid": robot.did,
                "grantId": "g-1",
                "region": sphere,
                "physicalScopee": {"maxForceN": 1},
                "created": "2026-01-01T00:00:00Z",
                "validSeconds": 3600,
            },
        },
        "error",
    )

    # --- kinematic envelope -------------------------------------------------
    def reach(name, envelope, want, velocity=None):
        params = {
            "priorPosition": [7.0e6, 0.0, 0.0],
            "claimedPosition": [7.0e6, 10.0, 0.0],
            "elapsedSeconds": 10.0,
            "envelope": envelope,
        }
        if velocity is not None:
            params["priorVelocity"] = velocity
        add(f"kinematics: {name}", "kinematically_reachable", {"params": params}, want)

    reach("a real surface envelope reaches", {"maxSpeedMps": 2.0}, lambda a: a is True)
    reach("a real surface envelope stops short", {"maxSpeedMps": 0.5}, lambda a: a is False)
    reach("an empty envelope is refused", {}, "error")
    reach("a misspelt speed is refused", {"maxSpeedMPS": 1000.0}, "error")
    reach("an extra member is refused", {"maxSpeedMps": 2.0, "note": "x"}, "error")
    reach("both limits at once are refused", {"maxSpeedMps": 2.0, "maxDeltaVMps": 1.0}, "error")
    reach("a negative speed is refused", {"maxSpeedMps": -1.0}, "error")
    reach("a speed given as text is refused", {"maxSpeedMps": "2"}, "error")
    reach(
        "an unknown model is refused",
        {"model": "j2", "maxDeltaVMps": 1.0},
        "error",
        velocity=[0.0, 0.0, 0.0],
    )
    reach(
        "a two-body envelope with a misspelt delta-v is refused",
        {"model": "two-body", "maxDeltaVMPS": 1.0},
        "error",
        velocity=[0.0, 7600.0, 0.0],
    )

    # --- autonomy schedule and wear -----------------------------------------
    for name, scope, want in (
        ("a step with a real scope is fine", {"maxSpeedMps": 2.0}, lambda a: a is None),
        ("a step with a misspelt limit is refused", {"maxSpeedMsp": 2.0}, lambda a: a is not None),
        ("a step with an empty scope is refused", {}, lambda a: a is not None),
    ):
        add(
            f"schedule: {name}",
            "schedule_problem",
            {"params": {"steps": [{"maxStalenessEpochs": 5, "physicalScope": scope}]}},
            want,
        )
    add(
        "schedule: a limit on the step outside its scope is refused",
        "schedule_problem",
        {
            "params": {
                "steps": [
                    {
                        "maxStalenessEpochs": 0,
                        "physicalScope": {"allowedZones": ["a"]},
                        "maxForceN": 5,
                    }
                ]
            }
        },
        lambda a: a is not None,
    )
    add(
        "autonomy: a step that limits force refuses an action with no force",
        "autonomy_permits",
        {
            "params": {
                "subject": {
                    "steps": [{"maxStalenessEpochs": 5, "physicalScope": {"maxForceN": 5.0}}]
                },
                "stalenessEpochs": 1,
                "action": {"speedMps": 0.1, "nearHumans": False},
                "holdLast": False,
            }
        },
        lambda a: a is False,
    )
    add(
        "autonomy: a misspelt step permits nothing",
        "autonomy_permits",
        {
            "params": {
                "subject": {
                    "steps": [{"maxStalenessEpochs": 5, "physicalScope": {"maxSpeedMsp": 2.0}}]
                },
                "stalenessEpochs": 1,
                "action": {"speedMps": 0.1},
                "holdLast": False,
            }
        },
        lambda a: a is False,
    )
    add(
        "wear: a misspelt scope is refused",
        "attenuate_for_wear",
        {"params": {"scope": {"maxForceNN": 20}, "wearLevel": 0.5}},
        "error",
    )
    add(
        "wear: an empty scope is refused",
        "attenuate_for_wear",
        {"params": {"scope": {}, "wearLevel": 0.5}},
        "error",
    )

    # --- conformance --------------------------------------------------------
    def scope_cred(physical_scope):
        return {
            "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
            "credentialSubject": {"id": robot.did, "physicalScope": physical_scope},
        }

    def ul_limits_met(report):
        return {r["id"]: r["satisfied"] for r in report["requirements"]}["ul3300-operating-limits"]

    for name, physical_scope, want in (
        ("a real scope meets the limits requirement", {**SCOPE, "allowedZones": ["a"]}, True),
        (
            "a scope with an unknown member does not",
            {**SCOPE, "allowedZones": ["a"], "maxForceNX": 1},
            False,
        ),
        (
            "a scope with a cap given as text does not",
            {"maxSpeedMps": "fast", "allowedZones": ["a"]},
            False,
        ),
    ):
        add(
            f"conformance: {name}",
            "check_conformance",
            {
                "credentials": {"credentials": [scope_cred(physical_scope)], "robotDid": robot.did},
                "profileId": "ul-3300",
            },
            lambda a, w=want: ul_limits_met(a) is w,
        )

    # --- operating domain ---------------------------------------------------
    for name, observed, want in (
        (
            "an empty observed zone list is not observed",
            {"zones": []},
            lambda a: a == {"ok": False, "reasons": ["not_observed: zones"]},
        ),
        ("a zone inside the domain is in domain", {"zones": ["a"]}, allowed),
    ):
        add(
            f"domain: {name}",
            "check_in_domain",
            {"params": {"domain": {"allowedZones": ["a"]}, "observed": observed}},
            want,
        )

    # --- access grant zone --------------------------------------------------
    operator = Party(0x73, "did:web:scope-operator.example.com")
    door_grant = access.build_access_grant(
        operator.signer,
        robot_did=robot.did,
        resource="door-7",
        operations=["open"],
        zone="lab-1",
        valid_seconds=3600,
        granted_at=T0,
    )
    asked = datetime(2026, 1, 1, 0, 1, 30, tzinfo=timezone.utc)
    for name, zone, want in (
        ("a request from the grant's zone is allowed", "lab-1", allowed),
        (
            "a request from another zone is refused",
            "lab-2",
            refused_with("request is from a zone the grant does not allow"),
        ),
        (
            "a request that names no zone is refused",
            None,
            refused_with("request does not name the zone the grant is limited to"),
        ),
    ):
        request = access.build_access_request(
            robot.signer,
            robot_did=robot.did,
            resource="door-7",
            operation="open",
            requested_at=asked,
            nonce=f"door-{zone}",
            zone=zone,
        )
        add(
            f"access zone: {name}",
            "authorize_access",
            {
                "operatorPublicKey": std(operator.raw),
                "robotPublicKey": std(robot.raw),
                "params": {
                    "grant": door_grant,
                    "request": request,
                    "operatorDid": operator.did,
                    "robotDid": robot.did,
                    "seenNonces": [],
                },
            },
            lambda a, w=want: w({"ok": a["ok"], "reasons": a["reasons"]}),
        )

    add(
        "build: an access grant with a misspelt parameter is refused",
        "build_access_grant",
        {
            "operatorSeed": std(bytes([0x73]) * 32),
            "params": {
                "operatorDid": operator.did,
                "robotDid": robot.did,
                "resource": "door-7",
                "operations": ["open"],
                "zonee": "bay-A",
                "grantedAt": "2026-01-01T00:00:00Z",
                "validUntil": "2026-01-01T01:00:00Z",
            },
        },
        "error",
    )
    add(
        "build: an access request with a misspelt parameter is refused",
        "build_access_request",
        {
            "robotSeed": std(bytes([0x72]) * 32),
            "params": {
                "robotDid": robot.did,
                "resource": "door-7",
                "operation": "open",
                "requestedAt": "2026-01-01T00:01:30Z",
                "nonce": "n-1",
                "zonee": "lab-1",
            },
        },
        "error",
    )
    loose = copy.deepcopy(door_grant)
    del loose["credentialSubject"]["zone"]
    loose["credentialSubject"]["zones"] = "lab-1"
    loose = resign(loose, operator)
    add(
        "access grant: a subject with a member it does not define gives nothing",
        "verify_access_grant",
        {
            "credential": {"grant": loose, "operatorDid": operator.did},
            "operatorPublicKey": std(operator.raw),
        },
        lambda a: a is None,
    )
    elsewhere = access.build_access_request(
        robot.signer,
        robot_did=robot.did,
        resource="door-7",
        operation="open",
        requested_at=asked,
        nonce="door-loose",
        zone="anywhere",
    )
    add(
        "access zone: a grant with a misspelt zone allows nothing",
        "authorize_access",
        {
            "operatorPublicKey": std(operator.raw),
            "robotPublicKey": std(robot.raw),
            "params": {
                "grant": loose,
                "request": elsewhere,
                "operatorDid": operator.did,
                "robotDid": robot.did,
                "seenNonces": [],
            },
        },
        lambda a: a["ok"] is False and a["reasons"] == ["grant invalid or out of window"],
    )

    def grant_subject(**members):
        return {"credentialSubject": {"resource": "door-7", "operations": ["open"], **members}}

    door = {"resource": "door-7", "operations": ["open"]}
    for name, parent, child in (
        ("two objects with no subject", {}, {}),
        ("two subjects in place of grants", {**door, "zone": "lab-1"}, door),
        (
            "a parent with no resource",
            {"credentialSubject": {"operations": ["open"]}},
            grant_subject(),
        ),
        (
            "an operation that is not a string",
            grant_subject(),
            {"credentialSubject": {"resource": "door-7", "operations": [7]}},
        ),
        (
            "a child with no operations",
            grant_subject(),
            {"credentialSubject": {"resource": "door-7", "operations": []}},
        ),
    ):
        add(
            f"access attenuates: {name} do not attenuate",
            "attenuates_grant",
            {"params": {"parent": parent, "child": child}},
            lambda a: a == {"ok": False},
        )

    for name, parent, child, want in (
        ("a child keeping the zone attenuates", {"zone": "lab-1"}, {"zone": "lab-1"}, True),
        ("a child dropping the zone does not", {"zone": "lab-1"}, {}, False),
        ("a parent zone given as a list does not", {"zone": ["lab-1"]}, {"zone": "x"}, False),
        ("a parent zone given as a number does not", {"zone": 7}, {"zone": "x"}, False),
        ("a child zone given as a list does not", {}, {"zone": ["lab-1"]}, False),
        ("an empty parent zone does not", {"zone": ""}, {"zone": "x"}, False),
    ):
        add(
            f"access attenuates: {name}",
            "attenuates_grant",
            {"params": {"parent": grant_subject(**parent), "child": grant_subject(**child)}},
            lambda a, w=want: a == {"ok": w},
        )

    # --- re-issue keeps every field -----------------------------------------
    def reissue(**subject):
        return {
            "type": ["VerifiableCredential", "EphemerisScopedGrantCredential"],
            "issuer": authority.did,
            "credentialSubject": {"id": robot.did, "grantId": "g-1", **subject},
        }

    original = reissue(region=sphere, physicalScope={"maxForceN": 10.0})
    for name, reissued, want in (
        (
            "a narrower scope is a narrowing",
            reissue(region=sphere, physicalScope={"maxForceN": 5.0}),
            True,
        ),
        ("dropping the scope is not", reissue(region=sphere), False),
        ("dropping the region is not", reissue(physicalScope={"maxForceN": 5.0}), False),
    ):
        add(
            f"reissue: {name}",
            "preserves_or_narrows",
            {"params": {"original": original, "reissued": reissued}},
            lambda a, w=want: a is w,
        )
    tiered = reissue(region=sphere, physicalScope={"maxForceN": 10.0}, tier=1)
    for name, reissued, want in (
        (
            "the same tier is kept",
            reissue(region=sphere, physicalScope={"maxForceN": 10.0}, tier=1),
            True,
        ),
        (
            "a tier of true in place of 1 is not",
            reissue(region=sphere, physicalScope={"maxForceN": 10.0}, tier=True),
            False,
        ),
    ):
        add(
            f"reissue: {name}",
            "preserves_or_narrows",
            {"params": {"original": tiered, "reissued": reissued}},
            lambda a, w=want: a is w,
        )

    # A number is the same value however it is written: 100 and 100.0 are one
    # value. A boolean is never a number.
    float_form = reissue(region={**sphere, "radiusM": 100.0}, tier=1.0, zones=[1.0, 2.0])
    whole_form = json.loads(
        json.dumps(reissue(region={**sphere, "radiusM": 100.0}, tier=1, zones=[1, 2])).replace(
            "100.0", "100"
        )
    )
    assert whole_form["credentialSubject"]["region"]["radiusM"] == 100
    for name, a, b, want in (
        ("100 in place of 100.0 is the same value", float_form, whole_form, True),
        ("100.0 in place of 100 is the same value", whole_form, float_form, True),
        (
            "a list with 1 in place of 1.0 is the same list",
            reissue(region=sphere, zones=[1.0, 2.0]),
            reissue(region=sphere, zones=[1]),
            True,
        ),
        (
            "a list with true in place of 1 is not",
            reissue(region=sphere, zones=[1, 2]),
            reissue(region=sphere, zones=[True]),
            False,
        ),
        (
            "a tier of 1.5 in place of 1 is not",
            reissue(region=sphere, tier=1),
            reissue(region=sphere, tier=1.5),
            False,
        ),
    ):
        add(
            f"reissue: {name}",
            "preserves_or_narrows",
            {"params": {"original": a, "reissued": b}},
            lambda x, w=want: x is w,
        )

    # --- motion digest and the monitoring requirement ----------------------
    samples = [{"forceN": 5000.0, "speedMps": 50.0, "nearHumans": True}]
    add(
        "motion: a digest with no scope says it was not checked",
        "motion_digest",
        {"params": {"scope": None, "samples": samples}},
        lambda a: a["scopeChecked"] is False and a["breachCount"] == 0,
    )
    add(
        "motion: a digest with a scope says it was checked",
        "motion_digest",
        {"params": {"scope": SCOPE, "samples": samples}},
        lambda a: a["scopeChecked"] is True and a["withinEnvelope"] is False,
    )

    for name, scope in (("a misspelt", {"maxForceNN": 1}), ("an empty", {})):
        add(
            f"motion: a digest with {name} scope says it was not checked",
            "motion_digest",
            {"params": {"scope": scope, "samples": [{"forceN": 1.0, "speedMps": 0.1}]}},
            lambda a: a["scopeChecked"] is False and a["withinEnvelope"] is False,
        )
    add(
        "motion: a digest with an unreadable scope and no samples is not checked",
        "motion_digest",
        {"params": {"scope": {"maxForceNN": 1}, "samples": []}},
        lambda a: a["scopeChecked"] is False and a["samples"] == 0,
    )
    add(
        "motion: a sample that does not say whether a person is near gets the near-human cap",
        "motion_digest",
        {"params": {"scope": {"maxSpeedNearHumansMps": 0.1}, "samples": [{"speedMps": 3.0}]}},
        lambda a: a["breachCount"] == 1 and a["maxSpeedNearHumansMps"] == 3.0,
    )

    def heartbeat(digest):
        return {
            "type": ["VerifiableCredential", "RobotHeartbeatCredential"],
            "credentialSubject": {"id": robot.did, "motionDigest": digest},
        }

    def monitoring_met(report):
        return {r["id"]: r["satisfied"] for r in report["requirements"]}["iso15066-monitoring"]

    clean = {"samples": 3, "breachCount": 0, "withinEnvelope": True}
    for name, digest, want in (
        ("an unchecked digest is not monitoring evidence", clean, False),
        ("a checked digest with no breach is", {**clean, "scopeChecked": True}, True),
        (
            "a checked digest with a breach is not",
            {**clean, "breachCount": 1, "withinEnvelope": False, "scopeChecked": True},
            False,
        ),
        (
            "a checked digest with no samples is not",
            {**clean, "samples": 0, "scopeChecked": True},
            False,
        ),
    ):
        add(
            f"conformance: {name}",
            "check_conformance",
            {
                "credentials": {"credentials": [heartbeat(digest)], "robotDid": robot.did},
                "profileId": "iso-ts-15066",
            },
            lambda a, w=want: monitoring_met(a) is w,
        )

    # --- liveness needs a digest checked against a scope --------------------
    # A heartbeat whose samples were not checked against a readable scope
    # says nothing about the envelope, so it never makes a robot live.
    def live_heartbeat(digest):
        return {
            "type": ["VerifiableCredential", "RobotHeartbeatCredential"],
            "validFrom": "2026-01-01T00:01:30Z",
            "credentialSubject": {
                "id": robot.did,
                "sessionId": "s-1",
                "intervalIndex": 0,
                "intervalSeconds": 60,
                "motionDigest": {
                    "samples": 3,
                    "maxForceN": 1.0,
                    "maxSpeedMps": 0.1,
                    "maxSpeedNearHumansMps": 0.1,
                    "zoneBreaches": 0,
                    "breachCount": 0,
                    "withinEnvelope": True,
                    **digest,
                },
            },
        }

    for name, digest, want in (
        ("a checked digest within its limits is live", {"scopeChecked": True}, True),
        ("a digest that was not checked is not live", {"scopeChecked": False}, False),
        ("a digest that does not say it was checked is not live", {}, False),
    ):
        add(
            f"liveness: {name}",
            "is_live",
            {"credential": live_heartbeat(digest), "graceIntervals": 2},
            lambda a, w=want: a is w,
        )
        add(
            f"liveness (all options): {name}",
            "is_live_params",
            {"params": {"credential": live_heartbeat(digest), "graceIntervals": 2}},
            lambda a, w=want: a is w,
        )

    # With no graceIntervals, a robot may miss 2 heartbeats, as the docs say.
    # The heartbeat is 30 s old and the cadence is 12 s: past 2 cadences, inside 3.
    late = live_heartbeat({"scopeChecked": True})
    add(
        "liveness (all options): with no grace set, 2 missed heartbeats is the limit",
        "is_live_params",
        {"params": {"credential": late, "intervalSeconds": 12}},
        lambda a: a is False,
    )
    add(
        "liveness (all options): a grace of 3 set by the caller still counts",
        "is_live_params",
        {"params": {"credential": late, "intervalSeconds": 12, "graceIntervals": 3}},
        lambda a: a is True,
    )

    # --- a request member a call does not read is refused ------------------
    # A misspelt pin or limit would otherwise be skipped, and the check would
    # run without it.
    other_robot = "did:web:scope-other-robot.example.com"
    for name, fn, request in (
        (
            "verify scope: a misspelt subjectDid is refused",
            "verify_physical_scope_credential",
            {
                "credential": cred,
                "publicKey": std(authority.raw),
                "issuerDid": authority.did,
                "subjectDID": other_robot,
            },
        ),
        (
            "verify scope: a misspelt issuerDid is refused",
            "verify_physical_scope_credential",
            {"credential": cred, "publicKey": std(authority.raw), "issuerDID": authority.did},
        ),
        (
            "signed check: a misspelt robotDid is refused",
            "check_physical_action",
            {
                "scopeCredential": cred,
                "action": GENTLE,
                "publicKey": std(authority.raw),
                "issuerDid": authority.did,
                "robotDID": other_robot,
            },
        ),
        (
            "plain check: a member beside scope and action is refused",
            "check_physical_action_scope",
            {"scope": SCOPE, "action": GENTLE, "scopee": {}},
        ),
        (
            "lease permits: a misspelt trustedIssuers is refused",
            "lease_permits",
            {
                "params": {
                    "subject": good_lease["credentialSubject"],
                    "action": GENTLE,
                    "credential": good_lease,
                    "publicKeys": keys,
                    "trustedIssuer": [authority.did],
                }
            },
        ),
        (
            "motion: a misspelt scope is refused",
            "motion_digest",
            {"params": {"scopee": {"maxSpeedMps": 1.0}, "samples": [{"speedMps": 5.0}]}},
        ),
        (
            "handover: a misspelt scope is refused",
            "handover_in_envelope",
            {"params": {"forceN": 5.0, "speedMps": 0.1, "scope": SCOPE, "scopee": {}}},
        ),
        (
            "handover: a verify with a misspelt scope is refused",
            "verify_human_handover",
            {"params": {"credential": cred, "publicKeys": keys, "scopee": SCOPE}},
        ),
        (
            "handover: a build with a misspelt scope is refused",
            "build_human_handover",
            {
                "robotSeed": std(bytes([0x72]) * 32),
                "params": {
                    "robotDid": robot.did,
                    "recipient": "did:web:person.example.com",
                    "objectId": "cup",
                    "forceN": 5.0,
                    "speedMps": 0.1,
                    "scopee": SCOPE,
                    "validFrom": "2026-01-01T00:00:00Z",
                },
            },
        ),
        (
            "domain: a member beside domain and observed is refused",
            "check_in_domain",
            {
                "params": {
                    "domain": {"maxSpeedMps": 1.0},
                    "observed": {"speedMps": 0.5},
                    "domainn": {"maxSpeedMps": 0.1},
                }
            },
        ),
        (
            "scope problems: a member beside scope is refused",
            "scope_problems",
            {"params": {"scope": SCOPE, "scopee": {}}},
        ),
        (
            "geoscope permits: a member beside subject and position is refused",
            "geoscope_permits",
            {
                "params": {
                    "subject": {"id": robot.did, "region": sphere},
                    "position": [1.0, 1.0, 0.0],
                    "physicalScope": SCOPE,
                }
            },
        ),
        (
            "reach: a misspelt envelope is refused",
            "kinematically_reachable",
            {
                "params": {
                    "priorPosition": [0.0, 0.0, 0.0],
                    "claimedPosition": [1.0, 0.0, 0.0],
                    "elapsedSeconds": 1.0,
                    "envelope": {"maxSpeedMps": 10.0, "maxDeltaVMps": 1.0},
                    "envelopee": {"maxSpeedMps": 0.1},
                }
            },
        ),
        (
            "reissue: a misspelt authorityDid is refused",
            "preserves_or_narrows",
            {"params": {"original": original, "reissued": original, "authorityDID": robot.did}},
        ),
    ):
        add(name, fn, request, "error")

    # The Python API agrees with the facade on the four cases that matter most.
    fast = PhysicalAction(force_n=80, speed_mps=2.0, near_humans=True)
    real = capability.check_physical_action(SCOPE, fast)
    assert real.ok is False and len(real.reasons) == 2, real
    for bad in ({"maxForceNN": 20, "maxSpeedMsp": 0.5}, {}, cred, [], "x", None):
        assert capability.check_physical_action(bad, fast).ok is False, bad

    # --- the typed action APIs ----------------------------------------------
    # Each language builds its own typed action from these fields and checks
    # it with its own check_physical_action. "nearHumans" left out means the
    # typed action leaves it unset (Python None, Go neither NearHumans nor
    # NoHumansNear, TypeScript no member).
    typed = []
    for name, scope, action, want_ok in (
        (
            "an action that does not say whether a person is near gets the near-human cap",
            {"maxSpeedNearHumansMps": 0.1},
            {"speedMps": 3.0},
            False,
        ),
        (
            "an action that says no person is near gets the plain cap",
            {"maxSpeedNearHumansMps": 0.1},
            {"speedMps": 3.0, "nearHumans": False},
            True,
        ),
        (
            "an action that says a person is near gets the near-human cap",
            {"maxSpeedNearHumansMps": 0.1},
            {"speedMps": 3.0, "nearHumans": True},
            False,
        ),
        (
            "an unsaid person near uses the lower cap of two",
            {"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0, "allowedZones": ["downtown"]},
            {"speedMps": 15.0, "zone": "downtown"},
            False,
        ),
        (
            "a slow move with nothing said is allowed",
            {"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0, "allowedZones": ["downtown"]},
            {"speedMps": 5.0, "zone": "downtown"},
            True,
        ),
    ):
        typed_action = PhysicalAction(
            force_n=action.get("forceN"),
            speed_mps=action.get("speedMps"),
            near_humans=action.get("nearHumans"),
            zone=action.get("zone"),
            time_hm=action.get("timeHm"),
        )
        res = capability.check_physical_action(scope, typed_action)
        raw = _corecall.robotics(
            "check_physical_action_scope", {"scope": scope, "action": action, "now": NOW}
        )
        assert res.ok is want_ok and raw["ok"] is want_ok, (name, res, raw)
        assert res.reasons == raw["reasons"], (name, res, raw)
        typed.append(
            {
                "name": name,
                "scope": scope,
                "action": action,
                "expect": {"ok": res.ok, "reasons": res.reasons},
            }
        )

    doc = {
        "description": (
            "Robotics scope vector: how the plain robotics checks read the limits they are given. "
            "A limit that cannot be read in full never allows a motion."
        ),
        "now": NOW,
        "cases": cases,
        "typedActions": typed,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scope_vector.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {out} with {len(cases)} cases and {len(typed)} typed actions")


if __name__ == "__main__":
    main()
