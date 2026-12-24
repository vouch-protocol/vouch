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
from vouch.profiles.robotics import capability, lease  # noqa: E402
from vouch.profiles.robotics.capability import PhysicalAction  # noqa: E402

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NOW = "2026-01-01T00:02:00Z"

SCOPE = {"maxForceN": 20.0, "maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 0.25}
FAST = {"forceN": 80.0, "speedMps": 2.0, "nearHumans": True}
GENTLE = {"forceN": 10.0, "speedMps": 0.2, "nearHumans": True}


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

    # --- handover envelope --------------------------------------------------
    for name, scope, want in (
        ("a real scope holds a gentle handover", SCOPE, True),
        ("an empty scope holds nothing", {}, False),
        ("a misspelt scope holds nothing", {"maxForceNN": 20}, False),
        ("a scope that limits only zones holds nothing", {"allowedZones": ["cell-1"]}, False),
        ("a signed credential holds nothing", cred, False),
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
    ):
        add(
            f"geoscope permits: {name}",
            "geoscope_permits",
            {"params": {"subject": subject, "position": [1.0, 1.0, 0.0]}},
            lambda a, w=want: a is w,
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

    # The Python API agrees with the facade on the four cases that matter most.
    fast = PhysicalAction(force_n=80, speed_mps=2.0, near_humans=True)
    real = capability.check_physical_action(SCOPE, fast)
    assert real.ok is False and len(real.reasons) == 2, real
    for bad in ({"maxForceNN": 20, "maxSpeedMsp": 0.5}, {}, cred, [], "x", None):
        assert capability.check_physical_action(bad, fast).ok is False, bad

    doc = {
        "description": (
            "Robotics scope vector: how the plain robotics checks read the limits they are given. "
            "A limit that cannot be read in full never allows a motion."
        ),
        "now": NOW,
        "cases": cases,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scope_vector.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {out} with {len(cases)} cases")


if __name__ == "__main__":
    main()
