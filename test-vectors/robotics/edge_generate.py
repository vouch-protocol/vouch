#!/usr/bin/env python3
"""
Generate the robotics edge vector (edge_vector.json).

Covers the disconnected-edge, DTN and quorum-trust functions (PAD-106 to
PAD-124) as every binding calls them: through the JSON facade, by name. Each
case names the facade function (`fn`), its JSON `params`, and the result the
Python reference computed (`expect`), already in the facade's result shape:

* builders (`seed` is the signer's seed byte, repeated 32 times): the signed
  credential, with the proof `created` fixed so the bytes are reproducible;
* verifiers: the verified credentialSubject, or null;
* checks and predicates: a boolean, number, string or small object.

Keys are raw Ed25519 public keys as base64url. Times are fixed. Floats are
compared with a small tolerance (`floatTolerance`), except in a case marked
`exact`: its number decides something, so it must match to the last bit.

Run:  PYTHONPATH=<repo> python test-vectors/robotics/edge_generate.py
"""

import copy
import json
import math
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests"))

import _classical  # noqa: E402
from binding_generate import Party, resign  # noqa: E402

from vouch import _steady_math  # noqa: E402
from vouch.profiles.robotics import accumulator, blackbox, bundle, dtn_revocation  # noqa: E402
from vouch.profiles.robotics import edge_trust, freshness, geoscope, localization  # noqa: E402
from vouch.profiles.robotics import orbital, presence, provenance, quorum_trust  # noqa: E402
from vouch.profiles.robotics import perception_consensus as pc  # noqa: E402
from vouch.profiles.robotics import root_identity, safety_record  # noqa: E402
from vouch.profiles.robotics.capability import PhysicalAction  # noqa: E402

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
T0S = "2026-01-01T00:00:00Z"
NOW = "2026-01-01T00:02:00Z"
NOW_DT = datetime(2026, 1, 1, 0, 2, 0, tzinfo=timezone.utc)


def xs(keys):
    """A {did: JWK} map (a Python key source) from {did: base64url x}."""
    return {d: {"kty": "OKP", "crv": "Ed25519", "x": x} for d, x in keys.items()}


def km(*parties):
    return {p.did: p.x for p in parties}


def main():
    # The cases carry the Ed25519 proof alone, and each says postQuantum false.
    _classical.apply_here()
    a = Party(0x61, "did:web:edge-a.example.com")
    bb = Party(0x62, "did:web:edge-b.example.com")
    c = Party(0x63, "did:web:edge-c.example.com")
    auth = Party(0x64, "did:web:edge-authority.example.com")
    seeds = {p.did: s for p, s in ((a, 0x61), (bb, 0x62), (c, 0x63), (auth, 0x64))}
    cases = []

    def add(name, fn, params, expect, seed=None, json_number_grammar=False, exact=False):
        if seed is not None:
            # The vector's credentials carry the Ed25519 proof alone.
            params = {**params, "postQuantum": False}
        case = {"name": name, "fn": fn, "params": params, "expect": expect}
        if seed is not None:
            case["seed"] = seed
        if exact:
            # The number decides something, so it must match to the last bit.
            case["exact"] = True
        if json_number_grammar:
            # The case needs a JSON reader that keeps 9.0 apart from 9.
            case["jsonNumberGrammar"] = True
        cases.append(case)

    def build(name, fn, party, params, py_cred):
        cred = resign(py_cred, party)
        p = dict(params)
        p["created"] = T0S
        add(name, fn, p, cred, seed=seeds[party.did])
        return cred

    def verdict(res):
        ok, subject = res
        return subject if ok else None

    # --- freshness ----------------------------------------------------------
    tok = build(
        "freshness token",
        "build_freshness_token",
        a,
        {"relayDid": a.did, "subjectDid": "did:web:node", "epoch": 100, "nonce": "fx"},
        freshness.build_freshness_token(
            a.signer, subject_did="did:web:node", epoch=100, nonce="fx"
        ),
    )
    for label, epoch, nonce, keys in (
        ("verifies", 100, "fx", km(a)),
        ("wrong nonce", 100, "zz", km(a)),
        ("stale epoch", 200, "fx", km(a)),
        ("wrong key", 100, "fx", {a.did: bb.x}),
    ):
        add(
            f"freshness token {label}",
            "verify_freshness_token",
            {
                "credential": tok,
                "publicKeys": keys,
                "expectedSubject": "did:web:node",
                "verifierEpoch": epoch,
                "expectedNonce": nonce,
                "now": NOW,
            },
            verdict(
                freshness.verify_freshness_token(
                    tok,
                    xs(keys),
                    verifier_epoch=epoch,
                    expected_subject="did:web:node",
                    expected_nonce=nonce,
                )
            ),
        )
    for tier, gap in (("critical", None), ("routine", None), ("sensitive", 4)):
        add(
            f"epoch gap budget {tier}",
            "epoch_gap_budget",
            {"tier": tier, "maxEpochGap": gap},
            freshness.epoch_gap_budget(tier, gap),
        )
    for label, epoch, ve, seen in (
        ("in budget", 9, 10, None),
        ("too old", 1, 10, None),
        ("rollback", 5, 10, 6),
        ("future", 12, 10, None),
    ):
        add(
            f"epoch acceptable {label}",
            "epoch_acceptable",
            {"epoch": epoch, "verifierEpoch": ve, "seenEpoch": seen},
            freshness.epoch_acceptable(epoch, verifier_epoch=ve, seen_epoch=seen),
        )
    for label, nonce, exp, seen in (
        ("expected", "n1", "n1", None),
        ("mismatch", "n1", "n2", None),
        ("replayed", "n1", None, ["n1"]),
        ("fresh", "n3", None, ["n1"]),
    ):
        add(
            f"nonce acceptable {label}",
            "nonce_acceptable",
            {"nonce": nonce, "expectedNonce": exp, "seenNonces": seen},
            freshness.nonce_acceptable(
                nonce, expected_nonce=exp, seen_nonces=set(seen) if seen else None
            ),
        )
    for form in ("exponential", "linear"):
        add(
            f"decay weight {form}",
            "decay_weight",
            {"elapsedEpochs": 3, "halfLifeEpochs": 4.0, "form": form},
            freshness.decay_weight(elapsed_epochs=3, half_life_epochs=4.0, form=form),
        )
        add(
            f"decay permits {form}",
            "decay_permits",
            {"elapsedEpochs": 3, "halfLifeEpochs": 4.0, "tier": "routine", "form": form},
            freshness.decay_permits(
                elapsed_epochs=3, half_life_epochs=4.0, tier="routine", form=form
            ),
        )
    # Weights a step of the last digit from a threshold, or exactly on it, and
    # weights near the halfway point between two doubles, where a system's
    # pow can round the wrong way. Every language must give the same bits.
    edge_decay = (
        ("critical, a step below", 1, 6.578813478960575, "critical", None),
        ("critical, exactly on", 1, 6.578813478960582, "critical", None),
        ("critical, a step above", 1, 6.57881347896059, "critical", None),
        ("sensitive, a step below", 3, 2.999999999999999, "sensitive", None),
        ("sensitive, exactly on", 3, 3.0, "sensitive", None),
        ("routine, exactly on", 5, 1.505149978319906, "routine", None),
        ("near halfway, at its own weight", 62, 333.259, "critical", 0.8790142829354392),
        ("near halfway, a step above", 62, 333.259, "critical", 0.8790142829354393),
        ("near halfway, tiny weight", 1603, 68.004, "routine", None),
        ("near halfway, routine", 950, 300.728, "routine", 0.11195564476586223),
    )
    for label, elapsed, half_life, tier, override in edge_decay:
        add(
            f"decay weight edge {label}",
            "decay_weight",
            {"elapsedEpochs": elapsed, "halfLifeEpochs": half_life, "form": "exponential"},
            freshness.decay_weight(elapsed_epochs=elapsed, half_life_epochs=half_life),
            exact=True,
        )
        params = {
            "elapsedEpochs": elapsed,
            "halfLifeEpochs": half_life,
            "tier": tier,
            "form": "exponential",
        }
        if override is not None:
            params["thresholdOverride"] = override
        add(
            f"decay permits edge {label}",
            "decay_permits",
            params,
            freshness.decay_permits(
                elapsed_epochs=elapsed,
                half_life_epochs=half_life,
                tier=tier,
                thresholds=None if override is None else {tier: override},
            ),
            exact=True,
        )

    # --- presence -------------------------------------------------------------
    add(
        "expected range",
        "expected_range_m",
        {"a": [0.0, 0.0, 0.0], "b": [3.0, 4.0, 12.0]},
        presence.expected_range_m([0.0, 0.0, 0.0], [3.0, 4.0, 12.0]),
    )
    add(
        "radial velocity",
        "radial_velocity_mps",
        {"verifier": [0.0, 0.0, 0.0], "peer": [100.0, 0.0, 0.0], "peerVel": [5.0, 2.0, 0.0]},
        presence.radial_velocity_mps([0.0, 0.0, 0.0], [100.0, 0.0, 0.0], [5.0, 2.0, 0.0]),
    )
    add(
        "expected doppler",
        "expected_doppler_hz",
        {
            "verifier": [0.0, 0.0, 0.0],
            "peer": [100.0, 0.0, 0.0],
            "peerVel": [5.0, 2.0, 0.0],
            "carrierHz": 2.4e9,
        },
        presence.expected_doppler_hz([0.0, 0.0, 0.0], [100.0, 0.0, 0.0], [5.0, 2.0, 0.0], 2.4e9),
    )
    for label, rng in (("consistent", 100.4), ("inconsistent", 120.0)):
        ok, residual = presence.check_presence(
            verifier_position=[0.0, 0.0, 0.0],
            claimed_peer_position=[100.0, 0.0, 0.0],
            measured_range_m=rng,
            tolerance_m=1.0,
        )
        add(
            f"check presence {label}",
            "check_presence",
            {
                "verifierPosition": [0.0, 0.0, 0.0],
                "claimedPeerPosition": [100.0, 0.0, 0.0],
                "measuredRangeM": rng,
                "toleranceM": 1.0,
            },
            {"ok": ok, "residualM": residual},
        )
    pres = build(
        "presence attestation",
        "build_presence_attestation",
        a,
        {
            "issuerDid": a.did,
            "peerDid": "did:web:peer",
            "nonce": "n1",
            "claimedPosition": [100.0, 0.0, 0.0],
            "measuredRangeM": 100.4,
            "toleranceM": 1.0,
        },
        presence.build_presence_attestation(
            a.signer,
            peer_did="did:web:peer",
            nonce="n1",
            claimed_position=[100.0, 0.0, 0.0],
            measured_range_m=100.4,
            tolerance_m=1.0,
        ),
    )
    for label, pos, nonce in (
        ("verifies", [0.0, 0.0, 0.0], "n1"),
        ("far verifier", [50.0, 0.0, 0.0], "n1"),
        ("wrong nonce", [0.0, 0.0, 0.0], "n2"),
    ):
        add(
            f"presence attestation {label}",
            "verify_presence_attestation",
            {
                "credential": pres,
                "publicKeys": km(a),
                "verifierPosition": pos,
                "expectedNonce": nonce,
                "now": NOW,
            },
            verdict(
                presence.verify_presence_attestation(
                    pres, xs(km(a)), verifier_position=pos, expected_nonce=nonce
                )
            ),
        )

    # --- geoscope -------------------------------------------------------------
    sphere = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}
    small = {"type": "sphere", "centerM": [5.0, 0.0, 0.0], "radiusM": 10.0}
    for label, pos in (("inside", [10.0, 10.0, 0.0]), ("outside", [60.0, 0.0, 0.0])):
        add(
            f"region contains {label}",
            "region_contains",
            {"region": sphere, "position": pos},
            geoscope.region_contains(sphere, pos),
        )
    add(
        "region attenuates (narrower)",
        "region_attenuates",
        {"parent": sphere, "child": small},
        geoscope.region_attenuates(sphere, small),
    )
    add(
        "region attenuates (wider)",
        "region_attenuates",
        {"parent": small, "child": sphere},
        geoscope.region_attenuates(small, sphere),
    )
    grant = build(
        "geoscoped grant",
        "build_geoscoped_grant",
        a,
        {
            "issuerDid": a.did,
            "holderDid": "did:web:rover",
            "grantId": "g1",
            "region": sphere,
            "validSeconds": 3600,
        },
        geoscope.build_geoscoped_grant(
            a.signer,
            holder_did="did:web:rover",
            grant_id="g1",
            region=sphere,
            valid_seconds=3600,
            valid_from=T0,
        ),
    )
    g_subject = verdict(geoscope.verify_geoscoped_grant(grant, xs(km(a)), now=NOW_DT))
    add(
        "geoscoped grant verifies",
        "verify_geoscoped_grant",
        {"credential": grant, "publicKeys": km(a), "now": NOW},
        g_subject,
    )
    add(
        "geoscoped grant wider than parent",
        "verify_geoscoped_grant",
        {"credential": grant, "publicKeys": km(a), "parentRegion": small, "now": NOW},
        verdict(geoscope.verify_geoscoped_grant(grant, xs(km(a)), parent_region=small, now=NOW_DT)),
    )
    for label, pos in (("inside", [10.0, 10.0, 0.0]), ("outside", [60.0, 0.0, 0.0])):
        add(
            f"geoscope permits {label}",
            "geoscope_permits",
            {"subject": g_subject, "position": pos},
            geoscope.geoscope_permits(g_subject, pos),
        )

    # --- localization -----------------------------------------------------------
    target = "did:web:edge-target.example.com"
    obs_a = build(
        "range observation",
        "build_range_observation",
        a,
        {
            "observerDid": a.did,
            "targetDid": target,
            "observerPosition": [3.0, 4.0, 0.0],
            "measuredRangeM": 5.0,
            "nonce": "n1",
            "epoch": 3,
        },
        localization.build_range_observation(
            a.signer,
            target_did=target,
            observer_position=[3.0, 4.0, 0.0],
            measured_range_m=5.0,
            nonce="n1",
            epoch=3,
        ),
    )
    obs_b = resign(
        localization.build_range_observation(
            bb.signer,
            target_did=target,
            observer_position=[6.0, 8.0, 0.0],
            measured_range_m=10.0,
            nonce="n1",
            epoch=3,
        ),
        bb,
    )
    add(
        "range observation verifies",
        "verify_range_observation",
        {"credential": obs_a, "publicKeys": km(a), "now": NOW},
        verdict(localization.verify_range_observation(obs_a, xs(km(a)))),
    )
    add(
        "range observation wrong key",
        "verify_range_observation",
        {"credential": obs_a, "publicKeys": {a.did: bb.x}, "now": NOW},
        verdict(localization.verify_range_observation(obs_a, xs({a.did: bb.x}))),
    )
    for label, observations in (
        ("two observers", [obs_a, obs_b]),
        ("one observer twice", [obs_a, obs_a]),
    ):
        base = {
            "observations": observations,
            "publicKeys": km(a, bb),
            "claimedPosition": [0.0, 0.0, 0.0],
            "toleranceM": 1.0,
            "targetDid": target,
            "now": NOW,
        }
        add(
            f"count consistent {label}",
            "count_consistent",
            base,
            localization.count_consistent(
                observations,
                [0.0, 0.0, 0.0],
                tolerance_m=1.0,
                target_did=target,
                public_keys=xs(km(a, bb)),
                now=NOW,
            ),
        )
        add(
            f"location confirmed {label}",
            "location_confirmed",
            dict(base, threshold=2),
            localization.location_confirmed(
                observations,
                [0.0, 0.0, 0.0],
                tolerance_m=1.0,
                threshold=2,
                target_did=target,
                public_keys=xs(km(a, bb)),
                now=NOW,
            ),
        )
    build(
        "proof of location",
        "build_proof_of_location",
        c,
        {
            "combinerDid": c.did,
            "targetDid": target,
            "position": [0.0, 0.0, 0.0],
            "observerDids": [a.did, bb.did],
            "epoch": 3,
        },
        localization.build_proof_of_location(
            c.signer,
            target_did=target,
            position=[0.0, 0.0, 0.0],
            observer_dids=[a.did, bb.did],
            epoch=3,
        ),
    )
    for label, claimed, env, vel in (
        ("surface reachable", [10.0, 0.0, 0.0], {"maxSpeedMps": 2.0}, None),
        ("surface too far", [100.0, 0.0, 0.0], {"maxSpeedMps": 2.0}, None),
        ("orbital ball", [1000.0, 0.0, 0.0], {"maxDeltaVMps": 1.0}, [100.0, 0.0, 0.0]),
    ):
        add(
            f"kinematically reachable {label}",
            "kinematically_reachable",
            {
                "priorPosition": [0.0, 0.0, 0.0],
                "claimedPosition": claimed,
                "elapsedSeconds": 10.0,
                "envelope": env,
                "priorVelocity": vel,
                "toleranceM": 0.5,
            },
            localization.kinematically_reachable(
                prior_position=[0.0, 0.0, 0.0],
                claimed_position=claimed,
                elapsed_seconds=10.0,
                envelope=env,
                prior_velocity=vel,
                tolerance_m=0.5,
            ),
        )
    bw = math.radians(10)
    for label, d in (("inside", [1.0, 0.02, 0.0]), ("outside", [0.0, 1.0, 0.0])):
        add(
            f"within beam {label}",
            "within_beam",
            {"pointing": [1.0, 0.0, 0.0], "peerDirection": d, "beamwidthRad": bw},
            localization.within_beam([1.0, 0.0, 0.0], d, bw),
        )

    # A peer right on the beam's edge: the beamwidth is exactly twice the
    # angle, then one step of the last digit less. The angle is worked out
    # here in plain Python with the exact acos (vouch/_steady_math.py), and
    # the core must agree, so every language decides the edge the same way.
    def beam_angle(pointing, d):
        def dot(u, w):
            return u[0] * w[0] + u[1] * w[1] + u[2] * w[2]

        cos = dot(pointing, d) / (math.sqrt(dot(pointing, pointing)) * math.sqrt(dot(d, d)))
        return _steady_math.acos(min(1.0, max(-1.0, cos)))

    edge_beams = (
        ("narrow", [1.0, 0.0, 0.0], [1.0, 0.02, 0.0]),
        ("a tiny angle", [1.0, 0.0, 0.0], [1.0, 3e-8, 0.0]),
        ("near a right angle", [1.0, 0.0, 0.0], [1e-9, 1.0, 0.0]),
        ("just past a right angle", [0.0, 0.0, 1.0], [0.3, -0.4, -1e-12]),
        ("nearly behind", [1.0, 0.0, 0.0], [-1.0, 1e-7, 0.0]),
        ("slanted", [0.3, -0.5, 0.8], [0.31, -0.49, 0.79]),
    )
    for label, pointing, d in edge_beams:
        angle = beam_angle(pointing, d)
        for side, width, want in (
            ("on the edge", 2.0 * angle, True),
            ("a step inside", 2.0 * math.nextafter(angle, 0.0), False),
        ):
            got = localization.within_beam(pointing, d, width)
            assert got is want, (label, side, got)
            add(
                f"within beam {label}, {side}",
                "within_beam",
                {"pointing": pointing, "peerDirection": d, "beamwidthRad": width},
                got,
                exact=True,
            )
    beam = build(
        "beam presence",
        "build_beam_presence",
        a,
        {
            "issuerDid": a.did,
            "peerDid": "did:web:peer",
            "nonce": "n",
            "pointing": [1.0, 0.0, 0.0],
            "beamwidthRad": bw,
        },
        localization.build_beam_presence(
            a.signer, peer_did="did:web:peer", nonce="n", pointing=[1.0, 0.0, 0.0], beamwidth_rad=bw
        ),
    )
    for label, d in (("verifies", [1.0, 0.02, 0.0]), ("peer off beam", [0.0, 1.0, 0.0])):
        add(
            f"beam presence {label}",
            "verify_beam_presence",
            {
                "credential": beam,
                "publicKeys": km(a),
                "peerDirection": d,
                "expectedNonce": "n",
                "now": NOW,
            },
            verdict(
                localization.verify_beam_presence(
                    beam, xs(km(a)), peer_direction=d, expected_nonce="n"
                )
            ),
        )

    # --- orbital --------------------------------------------------------------
    r0, v0 = [7000e3, 0.0, 0.0], [0.0, 7546.05, 0.0]
    r, v = orbital.propagate_two_body(r0, v0, 600.0)
    add(
        "propagate two-body",
        "propagate_two_body",
        {"r0": r0, "v0": v0, "dt": 600.0},
        {"position": r, "velocity": v},
        exact=True,
    )
    for label, claimed in (("on the orbit", r), ("off the orbit", [r[0] + 50e3, r[1], r[2]])):
        add(
            f"reachable two-body {label}",
            "reachable_two_body",
            {
                "priorPosition": r0,
                "priorVelocity": v0,
                "claimedPosition": claimed,
                "elapsedSeconds": 600.0,
                "maxDeltaVMps": 1.0,
                "toleranceM": 10.0,
            },
            orbital.reachable_two_body(
                prior_position=r0,
                prior_velocity=v0,
                claimed_position=claimed,
                elapsed_seconds=600.0,
                max_delta_v_mps=1.0,
                tolerance_m=10.0,
            ),
        )

    # Orbits worked out in plain Python with the exact sin, cos, sinh and cosh
    # (vouch/_steady_math.py). The core must give the same bits: a quarter
    # turn (the angle near pi/2), a half and a whole turn, many turns (an
    # angle of thousands of radians), an escape path (sinh and cosh), a tiny
    # step, a step back, and a tilted orbit.
    mu = orbital.MU_EARTH
    radius = 7000e3
    circular = math.sqrt(mu / radius)
    period = 2.0 * math.pi * math.sqrt(radius * radius * radius / mu)
    tilted_r, tilted_v = [6524.834e3, 6862.875e3, 6448.296e3], [4901.327, 5533.756, -1976.341]
    orbits = (
        ("a quarter turn", [radius, 0.0, 0.0], [0.0, circular, 0.0], period / 4.0),
        ("a half turn", [radius, 0.0, 0.0], [0.0, circular * 1.1, 0.0], period / 2.0),
        ("a whole turn", [radius, 0.0, 0.0], [0.0, circular, 0.0], period),
        ("a thousand turns", [radius, 0.0, 0.0], [0.0, circular * 1.05, 0.0], 1000.0 * period),
        ("a long elliptic orbit", tilted_r, tilted_v, 3.15e7),
        ("an escape path", [radius, 0.0, 0.0], [0.0, 12000.0, 1500.0], 86400.0),
        ("a tiny step", [radius, 0.0, 0.0], [0.0, circular, 0.0], 1e-3),
        ("a step back", tilted_r, tilted_v, -5400.0),
    )
    for label, pr, pv, dt in orbits:
        r, v = orbital.propagate_two_body(pr, pv, dt)
        add(
            f"propagate two-body, {label}",
            "propagate_two_body",
            {"r0": pr, "v0": pv, "dt": dt},
            {"position": r, "velocity": v},
            exact=True,
        )
        # A claim about 100 m off the predicted position, with the tolerance
        # exactly that distance, then one step of the last digit less. A
        # predicted position one step off anywhere moves the distance by far
        # more than a step, so only the same bits say the same yes and no.
        claimed = [r[0] + 61.25, r[1] - 77.5, r[2] + 12.0]
        gap = math.sqrt(
            (claimed[0] - r[0]) * (claimed[0] - r[0])
            + (claimed[1] - r[1]) * (claimed[1] - r[1])
            + (claimed[2] - r[2]) * (claimed[2] - r[2])
        )
        if dt < 0:
            continue  # elapsed time is never negative
        for side, tol, want in (
            ("at its edge", gap, True),
            ("a step past its edge", math.nextafter(gap, 0.0), False),
        ):
            got = orbital.reachable_two_body(
                prior_position=pr,
                prior_velocity=pv,
                claimed_position=claimed,
                elapsed_seconds=dt,
                max_delta_v_mps=0.0,
                tolerance_m=tol,
            )
            assert got is want, (label, side, got)
            add(
                f"reachable two-body, {label}, {side}",
                "reachable_two_body",
                {
                    "priorPosition": pr,
                    "priorVelocity": pv,
                    "claimedPosition": claimed,
                    "elapsedSeconds": dt,
                    "maxDeltaVMps": 0.0,
                    "toleranceM": tol,
                },
                got,
                exact=True,
            )

    # --- edge trust -----------------------------------------------------------
    tq = build(
        "time quality",
        "build_time_quality_attestation",
        a,
        {
            "signerDid": a.did,
            "sourceClass": "gnss",
            "sinceDisciplineS": 5.0,
            "uncertaintyS": 0.5,
            "epoch": 7,
            "nonce": "tq-1",
        },
        edge_trust.build_time_quality_attestation(
            a.signer,
            source_class="gnss",
            since_discipline_s=5.0,
            uncertainty_s=0.5,
            epoch=7,
            nonce="tq-1",
        ),
    )
    tq_subject = verdict(
        edge_trust.verify_time_quality_attestation(
            tq, xs(km(a)), verifier_epoch=7, expected_nonce="tq-1"
        )
    )
    add(
        "time quality verifies",
        "verify_time_quality_attestation",
        {
            "credential": tq,
            "publicKeys": km(a),
            "verifierEpoch": 7,
            "expectedNonce": "tq-1",
            "now": NOW,
        },
        tq_subject,
    )
    add(
        "time quality replayed nonce",
        "verify_time_quality_attestation",
        {
            "credential": tq,
            "publicKeys": km(a),
            "verifierEpoch": 7,
            "seenNonces": ["tq-1"],
            "now": NOW,
        },
        verdict(
            edge_trust.verify_time_quality_attestation(
                tq, xs(km(a)), verifier_epoch=7, seen_nonces={"tq-1"}
            )
        ),
    )
    for tier in ("critical", "routine"):
        add(
            f"time quality permits {tier}",
            "time_quality_permits",
            {"subject": tq_subject, "tier": tier},
            edge_trust.time_quality_permits(tq_subject, tier=tier),
        )
    steps = [
        {"maxStalenessEpochs": 2, "physicalScope": {"maxSpeedMps": 2.0}},
        {"maxStalenessEpochs": 5, "physicalScope": {"maxSpeedMps": 0.5}},
    ]
    for label, st in (("good", steps), ("empty", []), ("not a list", {"x": 1})):
        add(
            f"schedule problem {label}",
            "schedule_problem",
            {"steps": st},
            edge_trust.schedule_problem(st),
        )
    sched = build(
        "autonomy schedule",
        "build_autonomy_schedule",
        auth,
        {"authorityDid": auth.did, "subjectDid": "did:web:rover", "steps": steps},
        edge_trust.build_autonomy_schedule(auth.signer, subject_did="did:web:rover", steps=steps),
    )
    s_subject = verdict(
        edge_trust.verify_autonomy_schedule(sched, xs(km(auth)), expected_subject="did:web:rover")
    )
    add(
        "autonomy schedule verifies",
        "verify_autonomy_schedule",
        {
            "credential": sched,
            "publicKeys": km(auth),
            "expectedSubject": "did:web:rover",
            "now": NOW,
        },
        s_subject,
    )
    add(
        "autonomy schedule other subject",
        "verify_autonomy_schedule",
        {
            "credential": sched,
            "publicKeys": km(auth),
            "expectedSubject": "did:web:other",
            "now": NOW,
        },
        verdict(
            edge_trust.verify_autonomy_schedule(
                sched, xs(km(auth)), expected_subject="did:web:other"
            )
        ),
    )
    for stale, hold in ((1, False), (4, False), (9, False), (9, True)):
        add(
            f"select envelope stale {stale} hold {hold}",
            "select_envelope",
            {"subject": s_subject, "stalenessEpochs": stale, "holdLast": hold},
            edge_trust.select_envelope(s_subject, stale, hold_last=hold),
        )
        for speed in (0.3, 1.0):
            add(
                f"autonomy permits stale {stale} hold {hold} speed {speed}",
                "autonomy_permits",
                {
                    "subject": s_subject,
                    "stalenessEpochs": stale,
                    "holdLast": hold,
                    "action": {"speedMps": speed},
                },
                edge_trust.autonomy_permits(
                    s_subject, stale, PhysicalAction(speed_mps=speed), hold_last=hold
                ),
            )
    ir1 = build(
        "integrity risk",
        "build_integrity_risk_attestation",
        a,
        {
            "signerDid": a.did,
            "cumulativeRisk": 0.12,
            "epoch": 7,
            "nonce": "ir-1",
            "metrics": {"doseRad": 180, "seu": 0},
        },
        edge_trust.build_integrity_risk_attestation(
            a.signer,
            cumulative_risk=0.12,
            epoch=7,
            nonce="ir-1",
            metrics={"doseRad": 180, "seu": 0},
        ),
    )
    h1 = edge_trust.integrity_attestation_hash(ir1)
    add("integrity attestation hash", "integrity_attestation_hash", {"attestation": ir1}, h1)
    ir2 = build(
        "integrity risk chained",
        "build_integrity_risk_attestation",
        a,
        {"signerDid": a.did, "cumulativeRisk": 0.4, "epoch": 8, "nonce": "ir-2", "prevHash": h1},
        edge_trust.build_integrity_risk_attestation(
            a.signer, cumulative_risk=0.4, epoch=8, nonce="ir-2", prev_hash=h1
        ),
    )
    add(
        "integrity risk verifies",
        "verify_integrity_risk_attestation",
        {
            "credential": ir1,
            "publicKeys": km(a),
            "verifierEpoch": 7,
            "expectedNonce": "ir-1",
            "now": NOW,
        },
        verdict(
            edge_trust.verify_integrity_risk_attestation(
                ir1, xs(km(a)), verifier_epoch=7, expected_nonce="ir-1"
            )
        ),
    )
    for label, chain in (("in order", [ir1, ir2]), ("broken link", [ir2, ir1])):
        add(
            f"integrity chain {label}",
            "verify_integrity_chain",
            {
                "attestations": chain,
                "publicKeys": km(a),
                "verifierEpoch": 8,
                "expectedSubject": a.did,
                "now": NOW,
            },
            verdict(
                edge_trust.verify_integrity_chain(
                    chain, xs(km(a)), verifier_epoch=8, expected_subject=a.did
                )
            ),
        )
    for risk in (0.1, 0.5, 0.9):
        add(
            f"integrity authority level {risk}",
            "integrity_authority_level",
            {"cumulativeRisk": risk},
            edge_trust.integrity_authority_level(risk),
        )

    # --- perception consensus -------------------------------------------------
    def claim(party, value):
        return resign(
            pc.build_perception_claim(
                party.signer, scene_nonce="scene-1", feature="obstacle-range", value=value, epoch=3
            ),
            party,
        )

    cl_a = build(
        "perception claim",
        "build_perception_claim",
        a,
        {
            "signerDid": a.did,
            "sceneNonce": "scene-1",
            "feature": "obstacle-range",
            "value": 10.0,
            "epoch": 3,
        },
        pc.build_perception_claim(
            a.signer, scene_nonce="scene-1", feature="obstacle-range", value=10.0, epoch=3
        ),
    )
    add(
        "perception claim verifies",
        "verify_perception_claim",
        {"credential": cl_a, "publicKeys": km(a), "now": NOW},
        verdict(pc.verify_perception_claim(cl_a, xs(km(a)))),
    )
    claims = [cl_a, claim(bb, 10.2), claim(c, 30.0)]
    add(
        "cross check perception",
        "cross_check_perception",
        {
            "claims": claims,
            "publicKeys": km(a, bb, c),
            "tolerance": 0.5,
            "threshold": 1,
            "now": NOW,
        },
        pc.cross_check_perception(
            claims, tolerance=0.5, threshold=1, public_keys=xs(km(a, bb, c)), now=NOW
        ),
    )
    node = "did:web:edge-node.example.com"
    ia = build(
        "interaction attestation",
        "build_interaction_attestation",
        a,
        {"signerDid": a.did, "peerDid": node, "outcome": "ok", "epoch": 8},
        pc.build_interaction_attestation(a.signer, peer_did=node, outcome="ok", epoch=8),
    )
    ib = resign(
        pc.build_interaction_attestation(bb.signer, peer_did=node, outcome="success", epoch=6), bb
    )
    ic = resign(
        pc.build_interaction_attestation(c.signer, peer_did=node, outcome="failed", epoch=8), c
    )
    add(
        "interaction attestation verifies",
        "verify_interaction_attestation",
        {"credential": ia, "publicKeys": km(a), "now": NOW},
        verdict(pc.verify_interaction_attestation(ia, xs(km(a)))),
    )
    atts = [ia, ib, ic]
    add(
        "node standing",
        "node_standing",
        {
            "attestations": atts,
            "publicKeys": km(a, bb, c),
            "nodeDid": node,
            "currentEpoch": 10,
            "halfLifeEpochs": 4.0,
            "memberDids": [a.did, bb.did, c.did],
            "now": NOW,
        },
        pc.node_standing(
            atts,
            node_did=node,
            current_epoch=10,
            half_life_epochs=4.0,
            member_dids={a.did, bb.did, c.did},
            public_keys=xs(km(a, bb, c)),
            now=NOW,
        ),
    )

    # --- quorum trust ---------------------------------------------------------
    bad = "did:web:edge-bad.example.com"
    d_a = build(
        "distress",
        "build_distress_attestation",
        a,
        {
            "observerDid": a.did,
            "targetDid": bad,
            "reason": "erratic",
            "evidenceRef": "u1",
            "epoch": 5,
        },
        quorum_trust.build_distress_attestation(
            a.signer, target_did=bad, reason="erratic", evidence_ref="u1", epoch=5
        ),
    )
    d_b = resign(
        quorum_trust.build_distress_attestation(
            bb.signer, target_did=bad, reason="erratic", evidence_ref="u1", epoch=6
        ),
        bb,
    )
    add(
        "distress verifies",
        "verify_distress_attestation",
        {"credential": d_a, "publicKeys": km(a), "now": NOW},
        verdict(quorum_trust.verify_distress_attestation(d_a, xs(km(a)), now=NOW)),
    )
    members = [a.did, bb.did, c.did]
    for label, creds, window in (
        ("two members", [d_a, d_b], [0, 100]),
        ("aged out", [d_a, d_b], [6, 100]),
    ):
        add(
            f"quarantined {label}",
            "is_quarantined",
            {
                "credentials": creds,
                "publicKeys": km(a, bb, c),
                "targetDid": bad,
                "threshold": 2,
                "members": members,
                "window": window,
                "now": NOW,
            },
            quorum_trust.is_quarantined(
                creds,
                target_did=bad,
                threshold=2,
                member_dids=set(members),
                window=tuple(window),
                public_keys=xs(km(a, bb, c)),
                now=NOW,
            ),
        )
    tsu_a = build(
        "trust state update",
        "build_trust_state_update",
        a,
        {
            "anchorDid": a.did,
            "scope": "anchors",
            "change": {"add": "did:web:new"},
            "epoch": 7,
            "failureDomain": "orbit-1",
        },
        quorum_trust.build_trust_state_update(
            a.signer,
            scope="anchors",
            change={"add": "did:web:new"},
            epoch=7,
            failure_domain="orbit-1",
        ),
    )
    tsu_b = resign(
        quorum_trust.build_trust_state_update(
            bb.signer,
            scope="anchors",
            change={"add": "did:web:new"},
            epoch=7,
            failure_domain="orbit-2",
        ),
        bb,
    )
    add(
        "trust state update verifies",
        "verify_trust_state_update",
        {"credential": tsu_a, "publicKeys": km(a), "now": NOW},
        verdict(quorum_trust.verify_trust_state_update(tsu_a, xs(km(a)), now=NOW)),
    )
    anchors = {a.did: {"x": a.x, "domain": "orbit-1"}, bb.did: {"x": bb.x, "domain": "orbit-2"}}
    py_anchors = {d: (xs({d: v["x"]})[d], v["domain"]) for d, v in anchors.items()}
    for label, prior in (("fresh", []), ("already accepted", [["anchors", 7]])):
        acc = {tuple(x) for x in prior}
        ok = quorum_trust.accept_trust_state_update(
            [tsu_a, tsu_b], anchors=py_anchors, current_epoch=6, threshold=2, accepted=acc, now=NOW
        )
        add(
            f"accept trust state update {label}",
            "accept_trust_state_update",
            {
                "updates": [tsu_a, tsu_b],
                "anchors": anchors,
                "currentEpoch": 6,
                "threshold": 2,
                "accepted": prior,
                "now": NOW,
            },
            {"accepted": ok, "recorded": sorted([list(x) for x in acc])},
        )
    pre = build(
        "key continuity predelegation",
        "build_key_continuity_predelegation",
        auth,
        {
            "authorityDid": auth.did,
            "missionCredentialId": "urn:mission:1",
            "memberDids": members,
            "threshold": 2,
            "epochWindow": [10, 20],
        },
        quorum_trust.build_key_continuity_predelegation(
            auth.signer,
            mission_credential_id="urn:mission:1",
            member_dids=members,
            threshold=2,
            epoch_window=(10, 20),
        ),
    )
    ap_a = build(
        "continuity approval",
        "build_continuity_approval",
        a,
        {
            "memberDid": a.did,
            "reissuanceId": "urn:mission:2",
            "supersedes": "urn:mission:1",
            "epoch": 12,
        },
        quorum_trust.build_continuity_approval(
            a.signer, reissuance_id="urn:mission:2", supersedes="urn:mission:1", epoch=12
        ),
    )
    ap_b = resign(
        quorum_trust.build_continuity_approval(
            bb.signer, reissuance_id="urn:mission:2", supersedes="urn:mission:1", epoch=13
        ),
        bb,
    )
    mission = ["VerifiableCredential", "MissionCredential"]
    old = {
        "id": "urn:mission:1",
        "type": mission,
        "validUntil": "2026-06-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:web:rover",
            "physicalScope": {"maxForceN": 80.0},
            "tasks": ["a", "b"],
        },
    }
    new = {
        "id": "urn:mission:2",
        "type": mission,
        "validUntil": "2026-05-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:web:rover",
            "physicalScope": {"maxForceN": 50.0},
            "tasks": ["a"],
        },
    }
    wider = copy.deepcopy(new)
    wider["credentialSubject"]["tasks"] = ["a", "z"]
    for label, reissued in (("narrowed", new), ("broadened", wider)):
        add(
            f"preserves or narrows {label}",
            "preserves_or_narrows",
            {"original": old, "reissued": reissued},
            quorum_trust.preserves_or_narrows(old, reissued),
        )
        add(
            f"key continuity {label}",
            "verify_key_continuity",
            {
                "predelegation": pre,
                "authorityKeys": km(auth),
                "reissuanceId": "urn:mission:2",
                "supersedes": "urn:mission:1",
                "approvals": [ap_a, ap_b],
                "memberKeys": km(a, bb, c),
                "supersededCredential": old,
                "reissuedCredential": reissued,
                "now": NOW,
            },
            quorum_trust.verify_key_continuity(
                predelegation=pre,
                authority_public_key=xs(km(auth)),
                reissuance_id="urn:mission:2",
                supersedes="urn:mission:1",
                approvals=[ap_a, ap_b],
                member_keys=xs(km(a, bb, c)),
                superseded_credential=old,
                reissued_credential=reissued,
                now=NOW,
            ),
        )

    # --- bundle ---------------------------------------------------------------
    bnd = build(
        "bundle",
        "bind_credential_to_bundle",
        a,
        {
            "originatorDid": a.did,
            "bundleId": "b-1",
            "payloadHash": "sha256:abc",
            "intent": {"action": "deliver"},
            "epoch": 7,
            "nonce": "bundle-1",
        },
        bundle.bind_credential_to_bundle(
            a.signer,
            bundle_id="b-1",
            payload_hash="sha256:abc",
            intent={"action": "deliver"},
            epoch=7,
            nonce="bundle-1",
        ),
    )
    for label, ph in (("verifies", "sha256:abc"), ("payload swapped", "sha256:zzz")):
        add(
            f"bundle trust {label}",
            "verify_bundle_trust",
            {
                "credential": bnd,
                "publicKeys": km(a),
                "payloadHash": ph,
                "verifierEpoch": 7,
                "expectedNonce": "bundle-1",
                "now": NOW,
            },
            verdict(
                bundle.verify_bundle_trust(
                    bnd,
                    xs(km(a)),
                    payload_hash=ph,
                    verifier_epoch=7,
                    expected_nonce="bundle-1",
                    now=NOW_DT,
                )
            ),
        )
    origin = "did:web:edge-origin.example.com"
    t1 = build(
        "custody transfer",
        "build_custody_transfer",
        a,
        {"relayDid": a.did, "bundleId": "bundle-1", "previousCustodian": origin, "epoch": 1},
        bundle.build_bundle_custody_transfer(
            a.signer, bundle_id="bundle-1", previous_custodian=origin, epoch=1
        ),
    )
    t2 = resign(
        bundle.build_bundle_custody_transfer(
            bb.signer, bundle_id="bundle-1", previous_custodian=a.did, epoch=2
        ),
        bb,
    )
    add(
        "custody transfer verifies",
        "verify_custody_transfer",
        {"credential": t1, "publicKeys": km(a), "now": NOW},
        verdict(bundle.verify_bundle_custody_transfer(t1, xs(km(a)))),
    )
    for label, chain in (("in order", [t1, t2]), ("gap", [t2])):
        add(
            f"custody chain {label}",
            "custody_chain_ok",
            {
                "transfers": chain,
                "publicKeys": km(a, bb),
                "bundleId": "bundle-1",
                "originator": origin,
                "now": NOW,
            },
            bundle.bundle_custody_chain_ok(
                chain, bundle_id="bundle-1", originator=origin, public_keys=xs(km(a, bb)), now=NOW
            ),
        )

    # --- DTN revocation and accumulator ---------------------------------------
    tree = accumulator.SparseMerkleTree()
    for cid in ("cred-a", "cred-b", "cred-c"):
        tree.revoke(cid)
    revoked = ["cred-a", "cred-b", "cred-c"]
    add(
        "sparse merkle root",
        "sparse_merkle_root",
        {"revokedIds": revoked},
        {"root": tree.root_multibase()},
    )
    proofs = {}
    for cid in ("cred-z", "cred-a"):
        proofs[cid] = dtn_revocation.build_non_revocation_proof(tree=tree, credential_id=cid)
        add(
            f"non-revocation proof {cid}",
            "build_non_revocation_proof",
            {"revokedIds": revoked, "credentialId": cid},
            proofs[cid],
        )
        add(
            f"non-revocation proof verifies {cid}",
            "verify_non_revocation_proof",
            {"credentialId": cid, "proof": proofs[cid], "root": tree.root_multibase()},
            accumulator.verify_non_revocation_proof(
                credential_id=cid, proof=proofs[cid], root=tree.root()
            ),
        )
    root_cred = build(
        "accumulator root",
        "build_revocation_accumulator_root",
        auth,
        {"authorityDid": auth.did, "revokedIds": revoked, "epoch": 42},
        dtn_revocation.build_revocation_accumulator_root(auth.signer, tree=tree, epoch=42),
    )
    for label, cid, ve in (
        ("not revoked", "cred-z", 42),
        ("revoked", "cred-a", 42),
        ("stale root", "cred-z", 99),
    ):
        ok, ep = dtn_revocation.verify_non_revocation(
            credential_id=cid,
            proof=proofs[cid],
            signed_root_credential=root_cred,
            authority_public_key=xs(km(auth)),
            verifier_epoch=ve,
        )
        add(
            f"non-revocation {label}",
            "verify_non_revocation",
            {
                "credentialId": cid,
                "proof": proofs[cid],
                "signedRoot": root_cred,
                "publicKeys": km(auth),
                "verifierEpoch": ve,
                "now": NOW,
            },
            {"ok": ok, "epoch": ep},
        )
    crv = build(
        "conditional revocation",
        "build_conditional_revocation",
        auth,
        {
            "authorityDid": auth.did,
            "targetCredentialId": "cred-1",
            "subjectDid": "did:web:node",
            "deadlineEpoch": 100,
        },
        dtn_revocation.build_conditional_revocation(
            auth.signer,
            target_credential_id="cred-1",
            subject_did="did:web:node",
            deadline_epoch=100,
        ),
    )
    cr_subject = verdict(dtn_revocation.verify_conditional_revocation(crv, xs(km(auth))))
    add(
        "conditional revocation verifies",
        "verify_conditional_revocation",
        {"credential": crv, "publicKeys": km(auth), "now": NOW},
        cr_subject,
    )
    ren = build(
        "revocation renewal",
        "build_revocation_renewal",
        auth,
        {
            "authorityDid": auth.did,
            "targetCredentialId": "cred-1",
            "subjectDid": "did:web:node",
            "renewalEpoch": 120,
        },
        dtn_revocation.build_revocation_renewal(
            auth.signer,
            target_credential_id="cred-1",
            subject_did="did:web:node",
            renewal_epoch=120,
        ),
    )
    forged = resign(
        dtn_revocation.build_revocation_renewal(
            a.signer, target_credential_id="cred-1", subject_did="did:web:node", renewal_epoch=120
        ),
        a,
    )
    for label, epoch, renewals in (
        ("before deadline", 90, []),
        ("fired", 130, []),
        ("renewed", 130, [ren]),
        ("renewal by someone else", 130, [forged]),
    ):
        add(
            f"conditional revocation active {label}",
            "conditional_revocation_active",
            {
                "subject": cr_subject,
                "currentEpoch": epoch,
                "authorityDid": auth.did,
                "renewals": renewals,
                "publicKeys": km(auth, a),
                "now": NOW,
            },
            dtn_revocation.conditional_revocation_active(
                cr_subject,
                current_epoch=epoch,
                authority_did=auth.did,
                renewals=renewals,
                public_keys=xs(km(auth, a)),
                now=NOW,
            ),
        )

    # --- root identity (inputs from the root-of-trust vector) -----------------
    rot_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "root-of-trust", "vector.json"
    )
    with open(rot_path, encoding="utf-8") as f:
        rot = json.load(f)
    rid = rot["robotAuthorityIdentity"]
    ident = rid["credentialSubject"]["identity"]
    add(
        "robot identity",
        "build_robot_identity",
        {
            "robotDid": rid["credentialSubject"]["id"],
            "hardwareKeyMultibase": ident["hardwareKey"],
            "hardwareRootKeyMultibase": ident["hardwareRootKey"],
            "attributes": {
                "make": ident["make"],
                "model": ident["model"],
                "serial": ident["serial"],
            },
            "validSeconds": 100 * 365 * 24 * 3600,
            "validFrom": T0S,
            "created": T0S,
            "credentialId": rid["id"],
        },
        rid,
        seed=0x04,
    )
    robot_x = rot["robotPublicKey"]["x"]
    for label, key in (("verifies", robot_x), ("wrong robot key", a.x)):
        res = root_identity.verify_robot_identity_chain(
            rot["robotAuthorityIdentity"],
            rot["robotRecognizedIssuer"],
            rot["robotHardwareCredential"],
            trusted_root=rot["trustedRoot"],
            robot_public_key={"kty": "OKP", "crv": "Ed25519", "x": key},
            root_credential=rot["rootOfTrust"],
            require_post_quantum=False,
        )
        add(
            f"robot identity chain {label}",
            "verify_robot_identity_chain",
            {
                "authorityIdentity": rot["robotAuthorityIdentity"],
                "recognizedIssuerCredential": rot["robotRecognizedIssuer"],
                "robotHardwareCredential": rot["robotHardwareCredential"],
                "trustedRoot": rot["trustedRoot"],
                "robotPublicKey": key,
                "rootCredential": rot["rootOfTrust"],
                "now": NOW,
                # The chain carries the Ed25519 proof alone.
                "requirePostQuantum": False,
            },
            {
                "ok": res.ok,
                "reason": res.reason,
                "robotDid": res.robot_did,
                "issuerDid": res.issuer_did,
                "rootDid": res.root_did,
                "attributes": res.attributes,
                "hardwareRooted": res.hardware_rooted,
            },
        )

    # --- provenance chain ---------------------------------------------------------
    robot_did = "did:web:edge-robot.example.com"
    v1 = resign(
        provenance.build_provenance_attestation(
            a.signer,
            robot_did=robot_did,
            model_name="vla",
            weights_hash="sha256:aa",
            safety_policy="p1",
            version="1",
            valid_from=T0,
        ),
        a,
    )
    v1_id = provenance.provenance_attestation_id(v1)
    add("provenance attestation id", "provenance_attestation_id", {"attestation": v1}, v1_id)
    v2 = resign(
        provenance.build_provenance_attestation(
            a.signer,
            robot_did=robot_did,
            model_name="vla",
            weights_hash="sha256:bb",
            safety_policy="p1",
            version="2",
            supersedes=v1_id,
            valid_from=T0,
        ),
        a,
    )
    for label, chain, rd in (
        ("in order", [v1, v2], robot_did),
        ("broken", [v2], robot_did),
        ("other robot", [v1, v2], "did:web:other-robot"),
    ):
        add(
            f"provenance chain {label}",
            "verify_provenance_chain",
            {"attestations": chain, "publicKeys": km(a), "robotDid": rd, "now": NOW},
            verdict(provenance.verify_provenance_chain(chain, xs(km(a)), robot_did=rd, now=NOW_DT)),
        )

    # --- black box head and safety summary ------------------------------------
    # Fixed AES-GCM nonces here only, so the vector bytes are reproducible.
    real_urandom = blackbox.os.urandom
    counter = iter(range(1, 100))
    blackbox.os.urandom = lambda n: bytes([next(counter)]) * n
    try:
        log = blackbox.BlackBoxLog(bytes(range(32)))
        for i in range(3):
            log.append("event", {"i": i}, timestamp=T0S)
    finally:
        blackbox.os.urandom = real_urandom
    entries = log.entries()
    for label, head, count in (
        ("matches", log.head(), log.count()),
        ("truncated", log.head(), 2),
        ("other head", "uAAAA", 3),
    ):
        ok, reason = blackbox.verify_chain_against_head(entries, head=head, count=count)
        add(
            f"chain against head {label}",
            "verify_chain_against_head",
            {"entries": entries, "head": head, "count": count},
            {"ok": ok, "reason": reason},
        )
    for label, summary in (
        (
            "well formed",
            {"totalEvents": 1, "eventCounts": {"stop": 1}, "severityCounts": {"high": 1}},
        ),
        ("bad", {"totalEvents": "x"}),
    ):
        try:
            safety_record.validate_safety_summary(summary)
            res = {"ok": True, "reason": None}
        except Exception:  # noqa: BLE001 - the verdict is what matters here
            res = {"ok": False}
        add(f"safety summary {label}", "validate_safety_summary", {"summary": summary}, res)

    # --- no key source: a freshly minted did:key is never an authority -----------
    # The same requests with publicKeys absent and the credential re-signed by
    # an attacker's own did:key. Authority verifiers refuse it; threshold
    # predicates need publicKeys or a member set (trustedIssuers; is_quarantined
    # and node_standing use their member list).
    atk = Party(0x70)
    sk = [Party(0x71 + i) for i in range(3)]
    sk_dids = [p.did for p in sk]
    by_name = {cs["name"]: cs for cs in cases}

    def as_attacker(cred, *, self_subject=False, originator=False):
        cred = copy.deepcopy(cred)
        old = cred.get("issuer")
        cred["issuer"] = atk.did
        if self_subject or cred["credentialSubject"].get("id") == old:
            cred["credentialSubject"]["id"] = atk.did
        if originator:
            cred["credentialSubject"]["originator"] = atk.did
        return resign(cred, atk)

    def attack(name, src, field, **kw):
        params = copy.deepcopy(by_name[src]["params"])
        params.pop("publicKeys", None)
        params[field] = as_attacker(params[field], **kw)
        return name, params

    def no_keys(fn, params):
        if fn == "verify_freshness_token":
            return verdict(
                freshness.verify_freshness_token(
                    params["credential"],
                    None,
                    verifier_epoch=params["verifierEpoch"],
                    expected_subject=params["expectedSubject"],
                    expected_nonce=params["expectedNonce"],
                    now=NOW,
                )
            )
        if fn == "verify_autonomy_schedule":
            return verdict(
                edge_trust.verify_autonomy_schedule(
                    params["credential"], None, expected_subject=params["expectedSubject"], now=NOW
                )
            )
        if fn == "verify_conditional_revocation":
            return verdict(
                dtn_revocation.verify_conditional_revocation(params["credential"], None, now=NOW)
            )
        if fn == "verify_bundle_trust":
            return verdict(
                bundle.verify_bundle_trust(
                    params["credential"],
                    None,
                    payload_hash=params["payloadHash"],
                    verifier_epoch=params["verifierEpoch"],
                    expected_nonce=params["expectedNonce"],
                    now=NOW_DT,
                )
            )
        if fn == "verify_geoscoped_grant":
            return verdict(geoscope.verify_geoscoped_grant(params["credential"], None, now=NOW_DT))
        ok, epoch = dtn_revocation.verify_non_revocation(
            credential_id=params["credentialId"],
            proof=params["proof"],
            signed_root_credential=params["signedRoot"],
            authority_public_key=None,
            verifier_epoch=params["verifierEpoch"],
            now=NOW,
        )
        return {"ok": ok, "epoch": epoch}

    for fn, name, params in (
        ("verify_freshness_token",)
        + attack(
            "freshness token by a did:key relay, no keys", "freshness token verifies", "credential"
        ),
        ("verify_autonomy_schedule",)
        + attack(
            "autonomy schedule by a did:key authority, no keys",
            "autonomy schedule verifies",
            "credential",
        ),
        ("verify_conditional_revocation",)
        + attack(
            "conditional revocation by a did:key authority, no keys",
            "conditional revocation verifies",
            "credential",
        ),
        ("verify_bundle_trust",)
        + attack(
            "bundle by a did:key originator, no keys",
            "bundle trust verifies",
            "credential",
            originator=True,
        ),
        ("verify_geoscoped_grant",)
        + attack(
            "geoscoped grant by a did:key authority, no keys",
            "geoscoped grant verifies",
            "credential",
        ),
        ("verify_non_revocation",)
        + attack(
            "accumulator root by a did:key authority, no keys",
            "non-revocation not revoked",
            "signedRoot",
            self_subject=True,
        ),
    ):
        add(name, fn, params, no_keys(fn, params))

    def sk_obs(p, pos, rng):
        return resign(
            localization.build_range_observation(
                p.signer,
                target_did=target,
                observer_position=pos,
                measured_range_m=rng,
                nonce="n1",
                epoch=3,
            ),
            p,
        )

    sk_observations = [sk_obs(sk[0], [3.0, 4.0, 0.0], 5.0), sk_obs(sk[1], [6.0, 8.0, 0.0], 10.0)]
    for label, trusted in (("no keys", None), ("named members", sk_dids)):
        base = {
            "observations": sk_observations,
            "claimedPosition": [0.0, 0.0, 0.0],
            "toleranceM": 1.0,
            "targetDid": target,
            "now": NOW,
        }
        if trusted is not None:
            base["trustedIssuers"] = trusted
        add(
            f"count consistent did:key observers, {label}",
            "count_consistent",
            base,
            localization.count_consistent(
                sk_observations,
                [0.0, 0.0, 0.0],
                tolerance_m=1.0,
                target_did=target,
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )
        add(
            f"location confirmed did:key observers, {label}",
            "location_confirmed",
            dict(base, threshold=2),
            localization.location_confirmed(
                sk_observations,
                [0.0, 0.0, 0.0],
                tolerance_m=1.0,
                threshold=2,
                target_did=target,
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )

    sk_claims = [
        resign(
            pc.build_perception_claim(
                p.signer, scene_nonce="scene-1", feature="obstacle-range", value=v, epoch=3
            ),
            p,
        )
        for p, v in zip(sk, (10.0, 10.1, 9.9))
    ]
    for label, trusted in (("no keys", None), ("named members", sk_dids)):
        params = {"claims": sk_claims, "tolerance": 0.5, "threshold": 1, "now": NOW}
        if trusted is not None:
            params["trustedIssuers"] = trusted
        add(
            f"cross check did:key claims, {label}",
            "cross_check_perception",
            params,
            pc.cross_check_perception(
                sk_claims,
                tolerance=0.5,
                threshold=1,
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )
    null_scene = copy.deepcopy(sk_claims)
    for i, p in enumerate(sk):
        null_scene[i]["credentialSubject"]["sceneNonce"] = None
        null_scene[i] = resign(null_scene[i], p)
    add(
        "cross check claims with a null sceneNonce take no part",
        "cross_check_perception",
        {
            "claims": null_scene,
            "tolerance": 0.5,
            "threshold": 1,
            "trustedIssuers": sk_dids,
            "now": NOW,
        },
        pc.cross_check_perception(
            null_scene, tolerance=0.5, threshold=1, trusted_issuers=set(sk_dids), now=NOW
        ),
    )

    sk_atts = [
        resign(pc.build_interaction_attestation(p.signer, peer_did=node, outcome="ok", epoch=8), p)
        for p in sk
    ]
    # A member list alone trusts nobody (fail closed): only a trustedIssuers
    # set lets an unkeyed did:key member count.
    for label, members, trusted in (
        ("did:key members", sk_dids, None),
        ("did:key members named as trusted issuers", sk_dids, sk_dids),
        ("did:key strangers", [a.did, bb.did, c.did], None),
    ):
        params = {
            "attestations": sk_atts,
            "nodeDid": node,
            "currentEpoch": 10,
            "halfLifeEpochs": 4.0,
            "memberDids": members,
            "now": NOW,
        }
        if trusted is not None:
            params["trustedIssuers"] = trusted
        add(
            f"node standing, no keys, {label}",
            "node_standing",
            params,
            pc.node_standing(
                sk_atts,
                node_did=node,
                current_epoch=10,
                half_life_epochs=4.0,
                member_dids=set(members),
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )

    sk_distress = [
        resign(
            quorum_trust.build_distress_attestation(
                p.signer, target_did=bad, reason="erratic", evidence_ref="u1", epoch=5
            ),
            p,
        )
        for p in sk
    ]
    for label, members, trusted in (
        ("did:key members", sk_dids, None),
        ("did:key members named as trusted issuers", sk_dids, sk_dids),
        ("did:key strangers", [a.did, bb.did, c.did], None),
    ):
        params = {
            "credentials": sk_distress,
            "targetDid": bad,
            "threshold": 3,
            "members": members,
            "window": [0, 100],
            "now": NOW,
        }
        if trusted is not None:
            params["trustedIssuers"] = trusted
        add(
            f"quarantined, no keys, {label}",
            "is_quarantined",
            params,
            quorum_trust.is_quarantined(
                sk_distress,
                target_did=bad,
                threshold=3,
                member_dids=set(members),
                window=(0, 100),
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )

    sk_transfers = [
        resign(
            bundle.build_bundle_custody_transfer(
                sk[0].signer, bundle_id="bundle-1", previous_custodian=origin, epoch=1
            ),
            sk[0],
        ),
        resign(
            bundle.build_bundle_custody_transfer(
                sk[1].signer, bundle_id="bundle-1", previous_custodian=sk[0].did, epoch=2
            ),
            sk[1],
        ),
    ]
    for label, trusted in (("no keys", None), ("named members", sk_dids)):
        params = {
            "transfers": sk_transfers,
            "bundleId": "bundle-1",
            "originator": origin,
            "now": NOW,
        }
        if trusted is not None:
            params["trustedIssuers"] = trusted
        add(
            f"custody chain did:key relays, {label}",
            "custody_chain_ok",
            params,
            bundle.bundle_custody_chain_ok(
                sk_transfers,
                bundle_id="bundle-1",
                originator=origin,
                trusted_issuers=set(trusted) if trusted is not None else None,
                now=NOW,
            ),
        )

    atk_ren = resign(
        dtn_revocation.build_revocation_renewal(
            atk.signer,
            target_credential_id=cr_subject["targetCredentialId"],
            subject_did=cr_subject["id"],
            renewal_epoch=130,
        ),
        atk,
    )
    add(
        "conditional revocation active, did:key renewal with no keys does not cancel it",
        "conditional_revocation_active",
        {
            "subject": cr_subject,
            "currentEpoch": 130,
            "authorityDid": atk.did,
            "renewals": [atk_ren],
            "now": NOW,
        },
        dtn_revocation.conditional_revocation_active(
            cr_subject, current_epoch=130, authority_did=atk.did, renewals=[atk_ren], now=NOW
        ),
    )

    # --- preserve-or-narrow: issuer, status, validFrom, top-level keys (M2) -------
    base_old = {
        "id": "urn:mission:1",
        "issuer": auth.did,
        "type": mission,
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2026-06-01T00:00:00Z",
        "credentialStatus": {"type": "BitstringStatusListEntry", "statusListIndex": "7"},
        "credentialSubject": {"id": "did:web:rover", "tasks": ["a", "b"]},
    }
    base_new = dict(copy.deepcopy(base_old), id="urn:mission:2")
    variants = [
        ("same issuer and status", base_new, None),
        ("backdated validFrom", dict(base_new, validFrom="2025-01-01T00:00:00Z"), None),
        ("another issuer", dict(base_new, issuer=a.did), None),
        ("the pre-delegating authority as issuer", dict(base_new, issuer=bb.did), bb.did),
        (
            "credentialStatus dropped",
            {k: v for k, v in base_new.items() if k != "credentialStatus"},
            None,
        ),
        ("an extra top-level field", dict(base_new, evidence=[{"id": "urn:x"}]), None),
    ]
    for label, reissued, authority_did in variants:
        params = {"original": base_old, "reissued": reissued}
        if authority_did is not None:
            params["authorityDid"] = authority_did
        add(
            f"preserves or narrows, {label}",
            "preserves_or_narrows",
            params,
            quorum_trust.preserves_or_narrows(base_old, reissued, authority_did=authority_did),
        )
    # A whole number past 2^53 - 1 never equals a float: the float may round.
    big_old = dict(copy.deepcopy(base_old))
    big_old["credentialSubject"] = dict(base_old["credentialSubject"], maxEpochGap=2**53 + 3)
    for label, value, want in (
        ("a float in place of a whole number past 2^53 - 1", 9007199254740996.0, False),
        ("a float equal to a safe whole number", None, True),
    ):
        old_c = big_old
        if value is None:
            old_c = dict(copy.deepcopy(base_old))
            old_c["credentialSubject"] = dict(base_old["credentialSubject"], maxEpochGap=12)
            value = 12.0
        new_c = dict(copy.deepcopy(old_c), id="urn:mission:2")
        new_c["credentialSubject"] = dict(old_c["credentialSubject"], maxEpochGap=value)
        got = quorum_trust.preserves_or_narrows(old_c, new_c)
        assert got is want, (label, got)
        add(
            f"preserves or narrows, {label}",
            "preserves_or_narrows",
            {"original": old_c, "reissued": new_c},
            got,
            json_number_grammar=True,
        )

    # --- integers: no integer beyond +-(2^53 - 1) (L6) ----------------------------
    add(
        "epoch acceptable refuses an epoch of 2^53",
        "epoch_acceptable",
        {"epoch": 2**53, "verifierEpoch": 2**53 - 1, "seenEpoch": None},
        freshness.epoch_acceptable(2**53, verifier_epoch=2**53 - 1, tier="critical"),
    )
    add(
        "epoch acceptable at 2^53 - 1",
        "epoch_acceptable",
        {"epoch": 2**53 - 1, "verifierEpoch": 2**53 - 1, "seenEpoch": None},
        freshness.epoch_acceptable(2**53 - 1, verifier_epoch=2**53 - 1, tier="critical"),
    )
    add(
        "epoch acceptable refuses an integral float (9.0)",
        "epoch_acceptable",
        {"epoch": 9.0, "verifierEpoch": 10, "seenEpoch": None},
        freshness.epoch_acceptable(9.0, verifier_epoch=10, tier="critical"),
        json_number_grammar=True,
    )

    # --- integrity chain against the verifier's last head (L11) -------------------
    fresh = resign(
        edge_trust.build_integrity_risk_attestation(
            a.signer, cumulative_risk=0.0, epoch=8, nonce="ir-f"
        ),
        a,
    )
    for label, chain, prior, seen in (
        ("continues from the prior head", [ir1, ir2], h1, 7),
        ("fresh chain ignoring the prior head", [fresh], h1, 7),
        ("older than the seen epoch", [ir1, ir2], None, 8),
    ):
        params = {
            "attestations": chain,
            "publicKeys": km(a),
            "verifierEpoch": 8,
            "expectedSubject": a.did,
            "seenEpoch": seen,
            "now": NOW,
        }
        if prior is not None:
            params["priorHead"] = prior
        add(
            f"integrity chain {label}",
            "verify_integrity_chain",
            params,
            verdict(
                edge_trust.verify_integrity_chain(
                    chain,
                    xs(km(a)),
                    verifier_epoch=8,
                    expected_subject=a.did,
                    prior_head=prior,
                    seen_epoch=seen,
                )
            ),
        )

    doc = {
        "description": (
            "Robotics edge vector: disconnected-edge, DTN and quorum-trust functions called through "
            "the JSON facade by name, with the Python reference's results."
        ),
        "now": NOW,
        "floatTolerance": 1e-9,
        "cases": cases,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edge_vector.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {out} with {len(cases)} cases")


if __name__ == "__main__":
    main()
