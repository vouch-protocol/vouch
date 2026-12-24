#!/usr/bin/env python3
"""
Generate the robotics parity vector (parity_vector.json).

Covers the robotics functions added to every language after the issuer-binding
work: operating-domain (ODD) credentials and conformance, the in-domain check,
robot-to-human handover and its acknowledgement, the PAD-120 validity witness,
the verified snapshot freshness gate, the signed status-list check on robot
credentials, a post-quantum robot credential checked with an ML-DSA-44 key map,
and the passport summary's issuer.

Each case names a `kind`, its inputs, and the verdict the Python reference
computed (`expect`). For the in-domain check the reason codes (the text before
the first ":") are compared, since number formatting differs by language.
Keys are raw Ed25519 public keys as base64url. Times are fixed.

Run:  PYTHONPATH=<repo> python test-vectors/robotics/parity_generate.py
"""

import copy
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from binding_generate import Party, b64u, resign  # noqa: E402

from vouch.status import list as sl
from vouch.profiles.robotics import dtn_revocation, handover, odd, passport  # noqa: E402
from vouch.profiles.robotics import pq, revocation, swarm, teleop  # noqa: E402
from vouch.profiles.robotics.identity import RoboticsError  # noqa: E402
from vouch.status.list import StatusListError  # noqa: E402

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NOW = "2026-01-01T00:02:00Z"
NOW_DT = datetime(2026, 1, 1, 0, 2, 0, tzinfo=timezone.utc)


def xs(keys):
    """A {did: JWK} map (a Python key source) from raw keys."""
    return {d: {"kty": "OKP", "crv": "Ed25519", "x": b64u(k)} for d, k in keys.items()}


def codes(reasons):
    return [r.split(":", 1)[0] for r in reasons]


def main():
    operator = Party(0x51, "did:web:operator.example.com")
    robot = Party(0x52, "did:web:robot.example.com")
    person = Party(0x53, "did:web:person.example.com")
    authority = Party(0x54, "did:web:authority.example.com")
    other = Party(0x55, "did:web:other.example.com")
    cases = []

    # --- ODD: domain credential -------------------------------------------------
    domain = {
        "allowedZones": ["cell-1", "cell-2"],
        "maxSpeedMps": 1.5,
        "conditions": {"maxWindMps": 10.0, "minVisibilityM": 50.0},
        "timeWindows": [{"start": "06:00", "end": "18:00"}],
    }
    odd_cred = odd.build_odd_credential(
        operator.signer,
        robot_did=robot.did,
        valid_seconds=3600,
        valid_from=T0,
        allowed_zones=domain["allowedZones"],
        max_speed_mps=domain["maxSpeedMps"],
        conditions=domain["conditions"],
        time_windows=domain["timeWindows"],
    )
    odd_cred = resign(odd_cred, operator)

    def odd_cred_case(name, cred, keys, robot_did=None, trusted=None, now=NOW):
        ok, dom = odd.verify_odd_credential(
            cred,
            xs(keys),
            robot_did=robot_did,
            trusted_operators=set(trusted) if trusted is not None else None,
            now=datetime.fromisoformat(now.replace("Z", "+00:00")),
        )
        cases.append(
            {
                "name": name,
                "kind": "odd_credential",
                "credential": cred,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "robotDid": robot_did,
                "trustedOperators": trusted,
                "now": now,
                "expect": {"ok": ok, "domain": dom},
            }
        )

    okeys = {operator.did: operator.raw}
    odd_cred_case("ODD credential verifies under the operator key", odd_cred, okeys, robot.did)
    odd_cred_case("ODD credential for another robot is refused", odd_cred, okeys, other.did)
    odd_cred_case(
        "ODD credential from an untrusted operator is refused",
        odd_cred,
        okeys,
        robot.did,
        trusted=[other.did],
    )
    odd_cred_case(
        "ODD credential under another key is refused", odd_cred, {operator.did: other.raw}
    )
    odd_cred_case("expired ODD credential is refused", odd_cred, okeys, now="2026-01-01T02:00:00Z")
    # A freshly minted did:key operator with no key source: never trusted by itself.
    attacker = Party(0x5A)
    odd_atk = resign(
        odd.build_odd_credential(
            attacker.signer,
            robot_did=robot.did,
            valid_seconds=3600,
            valid_from=T0,
            max_speed_mps=50.0,
        ),
        attacker,
    )
    odd_cred_case("did:key operator with no key source is refused", odd_atk, {}, robot.did)
    odd_cred_case(
        "did:key operator named in trusted operators verifies with no key",
        odd_atk,
        {},
        robot.did,
        trusted=[attacker.did],
    )

    # --- ODD: in-domain check ------------------------------------------------
    def in_domain(name, dom, observed):
        r = odd.check_in_domain(dom, observed)
        cases.append(
            {
                "name": name,
                "kind": "check_in_domain",
                "domain": dom,
                "observed": observed,
                "expect": {"ok": r.ok, "codes": codes(r.reasons)},
            }
        )

    good = {
        "maxSpeedMps": 1.0,
        "zones": ["cell-1"],
        "conditions": {"maxWindMps": 5.0, "minVisibilityM": 80.0},
        "timeHm": "09:30",
    }
    in_domain("all observations inside the domain", domain, good)
    in_domain(
        "an unknown domain dimension is out of domain",
        {**domain, "maxPayloadKg": 1.0},
        {**good, "maxPayloadKg": 500.0},
    )
    in_domain("speed above the cap", domain, {**good, "maxSpeedMps": 2.0})
    in_domain("a zone outside the domain", domain, {**good, "zones": ["cell-1", "dock"]})
    in_domain(
        "wind above the bound",
        domain,
        {**good, "conditions": {"maxWindMps": 12.0, "minVisibilityM": 80.0}},
    )
    in_domain(
        "visibility below the bound",
        domain,
        {**good, "conditions": {"maxWindMps": 5.0, "minVisibilityM": 10.0}},
    )
    in_domain("time outside every window", domain, {**good, "timeHm": "20:00"})
    in_domain("a constrained dimension not observed", domain, {"zones": ["cell-1"]})
    in_domain("a malformed observation", domain, {**good, "maxSpeedMps": "fast", "timeHm": "9:30"})
    in_domain(
        "a malformed domain",
        {
            "maxSpeedMps": -1,
            "allowedZones": "cell-1",
            "conditions": {"windMps": 3},
            "timeWindows": [{"start": "18:00", "end": "06:00"}],
        },
        good,
    )
    in_domain("an empty time-window list allows nothing", {"timeWindows": []}, {"timeHm": "10:00"})
    in_domain("a domain that limits nothing is out of domain", {}, {})
    in_domain(
        "a time window with an extra member is out of domain",
        {"timeWindows": [{"start": "06:00", "end": "18:00", "days": ["mon"]}]},
        {"timeHm": "10:00"},
    )
    in_domain(
        "a domain with only an empty conditions object is out of domain",
        {"conditions": {}},
        {"conditions": {}},
    )
    in_domain("a boolean is not a speed", {"maxSpeedMps": 2.0}, {"maxSpeedMps": True})

    # --- ODD: conformance attestation -----------------------------------------
    def conf_case(name, cred, keys, dom, now=NOW):
        ok, sub = odd.verify_odd_conformance(
            cred, xs(keys), domain=dom, now=datetime.fromisoformat(now.replace("Z", "+00:00"))
        )
        cases.append(
            {
                "name": name,
                "kind": "odd_conformance",
                "credential": cred,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "domain": dom,
                "now": now,
                "expect": {"ok": ok, "inDomain": sub.get("inDomain") if ok else None},
            }
        )

    rkeys = {robot.did: robot.raw}
    honest = odd.build_odd_conformance(
        robot.signer,
        robot_did=robot.did,
        domain=domain,
        observed=good,
        interval_index=1,
        attested_at=T0,
    )
    honest = resign(honest, robot)
    outside = odd.build_odd_conformance(
        robot.signer,
        robot_did=robot.did,
        domain=domain,
        observed={**good, "maxSpeedMps": 3.0},
        interval_index=2,
        attested_at=T0,
    )
    outside = resign(outside, robot)
    conf_case("in-domain conformance verifies", honest, rkeys, domain)
    conf_case("out-of-domain conformance verifies with inDomain false", outside, rkeys, domain)
    lie = copy.deepcopy(outside)
    lie["credentialSubject"]["inDomain"] = True
    conf_case(
        "a robot claiming in-domain against its own observations is refused",
        resign(lie, robot),
        rkeys,
        domain,
    )
    conf_case(
        "a stricter verifier domain refuses the robot's verdict",
        honest,
        rkeys,
        {**domain, "maxSpeedMps": 0.5},
    )
    about_other = copy.deepcopy(honest)
    about_other["credentialSubject"]["id"] = other.did
    conf_case(
        "a conformance attestation about another robot is refused",
        resign(about_other, robot),
        rkeys,
        domain,
    )

    # --- Handover ---------------------------------------------------------------
    scope = {"maxForceN": 20.0, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.25}

    def ho_case(name, cred, keys, scope_):
        ok, sub = handover.verify_human_handover(cred, xs(keys), scope=scope_, now=NOW_DT)
        cases.append(
            {
                "name": name,
                "kind": "human_handover",
                "credential": cred,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "scope": scope_,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    ho = handover.build_human_handover(
        robot.signer,
        robot_did=robot.did,
        recipient=person.did,
        object_id="cup-7",
        force_n=5.0,
        speed_mps=0.2,
        scope=scope,
        handover_at=T0,
    )
    fast = handover.build_human_handover(
        robot.signer,
        robot_did=robot.did,
        recipient=person.did,
        object_id="cup-8",
        force_n=5.0,
        speed_mps=0.5,
        scope=scope,
        handover_at=T0,
    )
    no_verdict = handover.build_human_handover(
        robot.signer,
        robot_did=robot.did,
        recipient=person.did,
        object_id="cup-9",
        force_n=5.0,
        speed_mps=0.5,
        handover_at=T0,
    )
    ho, fast, no_verdict = (resign(x, robot) for x in (ho, fast, no_verdict))
    ho_case("in-envelope handover verifies", ho, rkeys, scope)
    ho_case("an honestly out-of-envelope handover verifies", fast, rkeys, scope)
    ho_case(
        "a handover with no verdict outside the verifier scope is refused", no_verdict, rkeys, scope
    )
    ho_case("a handover with no verdict verifies without a scope", no_verdict, rkeys, None)
    lie = copy.deepcopy(fast)
    lie["credentialSubject"]["inEnvelope"] = True
    ho_case("a false in-envelope claim is refused", resign(lie, robot), rkeys, scope)
    ho_case("a malformed verifier scope fails closed", ho, rkeys, {"maxForceN": "20"})
    ho_case("a misspelt verifier scope fails closed", ho, rkeys, {"maxForceNN": 20.0})
    ho_case("an empty verifier scope fails closed", ho, rkeys, {})
    ho_case(
        "a verifier scope with no force or speed limit fails closed",
        ho,
        rkeys,
        {"allowedZones": ["cell-1"]},
    )

    def ack_case(name, ack, keys, ho_):
        ok, _ = handover.verify_handover_ack(ack, xs(keys), handover=ho_, now=NOW_DT)
        cases.append(
            {
                "name": name,
                "kind": "handover_ack",
                "credential": ack,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "handover": ho_,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    pkeys = {person.did: person.raw, other.did: other.raw}
    ack = resign(
        handover.build_handover_ack(
            person.signer, recipient_did=person.did, handover=ho, acknowledged_at=T0
        ),
        person,
    )
    ack_case("the recipient's acknowledgement verifies", ack, pkeys, ho)
    ack_case("an acknowledgement reused for another handover is refused", ack, pkeys, fast)
    stranger = resign(
        handover.build_handover_ack(
            other.signer, recipient_did=other.did, handover=ho, acknowledged_at=T0
        ),
        other,
    )
    ack_case(
        "an acknowledgement from someone other than the recipient is refused", stranger, pkeys, ho
    )

    # --- PAD-120 validity witness ---------------------------------------------
    valid_ids = [f"urn:cred:{i}" for i in range(9)]
    root = resign(
        dtn_revocation.build_validity_root(authority.signer, valid_ids=valid_ids, epoch=40),
        authority,
    )
    akeys = {authority.did: authority.raw}

    def wit_case(
        name,
        witness,
        signed_root,
        keys,
        cid,
        verifier_epoch=41,
        tier="critical",
        max_gap=None,
        seen=None,
    ):
        try:
            ok, epoch = dtn_revocation.verify_validity_witness(
                witness=witness,
                signed_root_credential=signed_root,
                authority_public_key=xs(keys),
                credential_id=cid,
                verifier_epoch=verifier_epoch,
                tier=tier,
                max_epoch_gap=max_gap,
                seen_epoch=seen,
            )
        except RoboticsError:
            ok, epoch = False, None
        cases.append(
            {
                "name": name,
                "kind": "validity_witness",
                "witness": witness,
                "signedRoot": signed_root,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "credentialId": cid,
                "verifierEpoch": verifier_epoch,
                "tier": tier,
                "maxEpochGap": max_gap,
                "seenEpoch": seen,
                "expect": {"ok": ok, "epoch": epoch},
            }
        )

    w3 = dtn_revocation.build_validity_witness(valid_ids=valid_ids, credential_id="urn:cred:3")
    wit_case("a valid credential's witness verifies", w3, root, akeys, "urn:cred:3")
    atk_root = resign(
        dtn_revocation.build_validity_root(attacker.signer, valid_ids=valid_ids, epoch=40),
        attacker,
    )
    wit_case(
        "a root signed by a did:key attacker with no key source is refused",
        w3,
        atk_root,
        {},
        "urn:cred:3",
    )
    wit_case("a witness presented for another credential is refused", w3, root, akeys, "urn:cred:4")
    wit_case("a stale root is refused", w3, root, akeys, "urn:cred:3", verifier_epoch=45)
    wit_case(
        "a routine tier tolerates an older root",
        w3,
        root,
        akeys,
        "urn:cred:3",
        verifier_epoch=45,
        tier="routine",
    )
    wit_case("a rolled-back root is refused", w3, root, akeys, "urn:cred:3", seen=41)
    wit_case(
        "a root under another key is refused", w3, root, {authority.did: other.raw}, "urn:cred:3"
    )
    long = copy.deepcopy(w3)
    long["steps"] = long["steps"] * 30
    wit_case("a witness longer than 64 steps is refused", long, root, akeys, "urn:cred:3")
    bad_step = copy.deepcopy(w3)
    bad_step["steps"][0]["isRight"] = 1
    wit_case("a step side that is not a boolean is refused", bad_step, root, akeys, "urn:cred:3")
    foreign = copy.deepcopy(root)
    foreign["credentialSubject"]["id"] = other.did
    wit_case(
        "a root naming another subject is refused",
        w3,
        resign(foreign, authority),
        akeys,
        "urn:cred:3",
    )
    tampered = copy.deepcopy(w3)
    tampered["steps"][0]["sibling"] = "u" + b64u(bytes(32))
    wit_case("a tampered sibling is refused", tampered, root, akeys, "urn:cred:3")

    # --- Status lists: verified snapshot freshness and the signed check --------
    lst = sl.StatusList(status_list_id="https://authority.example.com/status/1")
    lst.revoke(7)
    snap_body = sl.build_status_list_credential(
        issuer_did=authority.did,
        status_list=lst,
        credential_id="https://authority.example.com/status/1",
        valid_seconds=3600,
        valid_from=T0,
    )
    snapshot = resign(snap_body, authority)
    old_body = sl.build_status_list_credential(
        issuer_did=authority.did,
        status_list=lst,
        credential_id="https://authority.example.com/status/1",
        valid_seconds=30 * 24 * 3600,
        valid_from=T0 - timedelta(days=5),
    )
    old_snapshot = resign(old_body, authority, created=T0 - timedelta(days=5))
    other_body = copy.deepcopy(snap_body)
    other_body["issuer"] = other.did
    other_snapshot = resign(other_body, other)
    edited = copy.deepcopy(snapshot)
    edited["validFrom"] = "2026-01-01T00:01:00Z"
    entry_clear = sl.build_status_list_entry(
        status_list_credential="https://authority.example.com/status/1", status_list_index=3
    )
    entry_set = sl.build_status_list_entry(
        status_list_credential="https://authority.example.com/status/1", status_list_index=7
    )
    entry_misfit = sl.build_status_list_entry(
        status_list_credential="https://authority.example.com/status/1", status_list_index=999999
    )

    def resolver(issuer, vm):
        k = {authority.did: authority.raw, other.did: other.raw}.get(issuer)
        if k is None:
            return None
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        return Ed25519PublicKey.from_public_bytes(k)

    rk = {authority.did: b64u(authority.raw), other.did: b64u(other.raw)}

    def snap_case(name, tier, status, snap, issuer=authority.did, now=NOW_DT):
        v = sl.evaluate_snapshot_freshness(
            tier=tier,
            credential_status=status,
            snapshot=snap,
            credential_issuer=issuer,
            key_resolver=resolver,
            now=now,
        )
        cases.append(
            {
                "name": name,
                "kind": "snapshot_freshness",
                "tier": tier,
                "credentialStatus": status,
                "snapshot": snap,
                "credentialIssuer": issuer,
                "keys": rk,
                "now": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expect": {
                    "allow": v.allow,
                    "tier": v.tier,
                    "stalenessSeconds": int(v.staleness.total_seconds())
                    if v.staleness is not None
                    else None,
                },
            }
        )

    snap_case(
        "a fresh verified snapshot with a clear bit allows a critical action",
        "critical",
        entry_clear,
        snapshot,
    )
    snap_case("a set bit always denies", "routine", entry_set, snapshot)
    snap_case("an entry that does not fit the snapshot denies", "routine", entry_misfit, snapshot)
    snap_case(
        "a snapshot older than the critical budget denies", "critical", entry_clear, old_snapshot
    )
    snap_case("the same old snapshot is fine for routine", "routine", entry_clear, old_snapshot)
    snap_case(
        "a snapshot from another issuer counts as none (critical)",
        "critical",
        entry_clear,
        other_snapshot,
    )
    snap_case(
        "a snapshot from another issuer counts as none (routine)",
        "routine",
        entry_clear,
        other_snapshot,
    )
    snap_case("a re-dated snapshot no longer verifies", "critical", entry_clear, edited)
    snap_case("no snapshot denies a sensitive action", "sensitive", None, None)
    snap_case("an unknown tier is critical", "urgent", entry_clear, snapshot)
    snap_case(
        "a snapshot dated in the future is unusable",
        "critical",
        entry_clear,
        snapshot,
        now=T0 - timedelta(minutes=5),
    )

    cred_body = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "RobotIdentityCredential"],
        "issuer": authority.did,
        "credentialSubject": {"id": robot.did},
    }

    def status_case(name, cred, snap, with_resolver=True):
        try:
            res = revocation.check_credential_status(
                cred, snap, key_resolver=resolver if with_resolver else None
            )
            out = {"result": res, "error": False}
        except StatusListError:
            out = {"result": None, "error": True}
        cases.append(
            {
                "name": name,
                "kind": "status_check",
                "credential": cred,
                "statusList": snap,
                "keys": rk if with_resolver else None,
                "expect": out,
            }
        )

    status_case(
        "a set bit in a signed list is revoked",
        {**cred_body, "credentialStatus": entry_set},
        snapshot,
    )
    status_case(
        "a clear bit in a signed list is not revoked",
        {**cred_body, "credentialStatus": entry_clear},
        snapshot,
    )
    status_case(
        "an edited list fails its signature check",
        {**cred_body, "credentialStatus": entry_set},
        edited,
    )
    status_case(
        "an edited list is read when no keys are given",
        {**cred_body, "credentialStatus": entry_set},
        edited,
        with_resolver=False,
    )
    status_case(
        "a list from another issuer is an error",
        {**cred_body, "credentialStatus": entry_set},
        other_snapshot,
    )
    status_case("no entry for the purpose is not revoked", cred_body, snapshot)

    # --- PQ with an ML-DSA-44 key map, and the passport issuer ------------------
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "vector.json"), encoding="utf-8") as f:
        v = json.load(f)
    pq_cred = v["pq_robot_identity_credential"]
    ml = v["robot_mldsa44_public_multikey"]
    ed_x = v["robot_public_key_jwk"]["x"]
    pq_issuer = pq_cred["issuer"] if isinstance(pq_cred["issuer"], str) else pq_cred["issuer"]["id"]

    def pq_case(name, ml_keys):
        ok = pq.verify_robot_credential(
            pq_cred, {pq_issuer: v["robot_public_key_jwk"]}, mldsa44_public_key=ml_keys, now=NOW
        )
        cases.append(
            {
                "name": name,
                "kind": "pq_mldsa_map",
                "credential": pq_cred,
                "edKeys": {pq_issuer: ed_x},
                "mldsaKeys": ml_keys,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    pq_case("an ML-DSA-44 key map keyed by the issuer verifies", {pq_issuer: ml})
    pq_case("an ML-DSA-44 key map for another DID is refused", {other.did: ml})
    pq_case("a bare ML-DSA-44 key still verifies", ml)

    pp = (
        passport.build_passport(
            operator.signer,
            robot_did=robot.did,
            make="Acme",
            model="AR-7",
            owner="did:web:owner.example.com",
            authorized_actions=["carry"],
            valid_from=T0,
            valid_seconds=3600,
        )
        if "valid_from" in passport.build_passport.__code__.co_varnames
        else None
    )
    if pp is not None:
        pp = resign(pp, operator)
        ok, summary = passport.verify_passport(pp, xs({operator.did: operator.raw}), now=NOW_DT)
        cases.append(
            {
                "name": "a passport summary names its verified issuer",
                "kind": "passport_issuer",
                "credential": pp,
                "keys": {operator.did: b64u(operator.raw)},
                "now": NOW,
                "expect": {"ok": ok, "issuer": summary["issuer"] if ok else None},
            }
        )

    # --- Swarm membership and collective action ---------------------------------
    coord = Party(0x56, "did:web:coordinator.example.com")
    m1 = resign(
        swarm.build_swarm_membership(
            coord.signer,
            swarm_id="swarm-1",
            robot_did=robot.did,
            role="scout",
            valid_seconds=3600,
            valid_from=T0,
        ),
        coord,
    )
    m2 = resign(
        swarm.build_swarm_membership(
            coord.signer,
            swarm_id="swarm-1",
            robot_did=person.did,
            valid_seconds=3600,
            valid_from=T0,
        ),
        coord,
    )
    m_other = resign(
        swarm.build_swarm_membership(
            coord.signer, swarm_id="swarm-2", robot_did=other.did, valid_seconds=3600, valid_from=T0
        ),
        coord,
    )
    ckeys = {coord.did: coord.raw}

    def mem_case(name, cred, keys, swarm_id=None, coordinator=None):
        ok, _ = swarm.verify_swarm_membership(
            cred, xs(keys), swarm_id=swarm_id, coordinator_did=coordinator, now=NOW_DT
        )
        cases.append(
            {
                "name": name,
                "kind": "swarm_membership",
                "credential": cred,
                "keys": {d: b64u(k) for d, k in keys.items()},
                "swarmId": swarm_id,
                "coordinatorDid": coordinator,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    mem_case("a swarm membership verifies", m1, ckeys, "swarm-1", coord.did)
    mem_case("a membership in another swarm is refused", m1, ckeys, "swarm-2")
    mem_case("a membership from another coordinator is refused", m1, ckeys, None, other.did)
    m_atk = resign(
        swarm.build_swarm_membership(
            attacker.signer,
            swarm_id="swarm-1",
            robot_did=robot.did,
            valid_seconds=3600,
            valid_from=T0,
        ),
        attacker,
    )
    mem_case("a did:key coordinator with no key source is refused", m_atk, {}, "swarm-1")
    mem_case(
        "a did:key coordinator named by coordinatorDid verifies with no key",
        m_atk,
        {},
        "swarm-1",
        attacker.did,
    )
    act = resign(
        swarm.build_collective_action(
            coord.signer,
            swarm_id="swarm-1",
            action="lift-beam",
            participants=[robot.did, person.did],
            action_at=T0 + timedelta(minutes=1),
        ),
        coord,
    )
    act_out = resign(
        swarm.build_collective_action(
            coord.signer,
            swarm_id="swarm-1",
            action="lift-beam",
            participants=[robot.did, other.did],
            action_at=T0 + timedelta(minutes=1),
        ),
        coord,
    )

    def act_case(name, cred, memberships):
        ok, unverified = swarm.verify_collective_action(
            cred, xs(ckeys), memberships=memberships, now=NOW_DT
        )
        cases.append(
            {
                "name": name,
                "kind": "collective_action",
                "credential": cred,
                "keys": {d: b64u(k) for d, k in ckeys.items()},
                "memberships": memberships,
                "now": NOW,
                "expect": {"ok": ok, "unverified": unverified},
            }
        )

    act_case("a collective action by members verifies", act, [m1, m2])
    act_case("a participant from another swarm is unverified", act_out, [m1, m2, m_other])
    act_case("without memberships only the proof is checked", act, None)

    # --- Teleoperation control handoff ------------------------------------------
    ctl_a = Party(0x57, "did:web:pilot-a.example.com")
    ctl_b = Party(0x58, "did:web:pilot-b.example.com")
    h1 = resign(
        teleop.build_control_handoff(
            ctl_a.signer,
            robot_did=robot.did,
            from_controller="did:web:autopilot",
            to_controller=ctl_a.did,
            mode="teleoperated",
            handoff_at=T0,
            credential_id="urn:uuid:ctl-1",
        ),
        ctl_a,
    )
    h2 = resign(
        teleop.build_control_handoff(
            ctl_b.signer,
            robot_did=robot.did,
            from_controller=ctl_a.did,
            to_controller=ctl_b.did,
            mode="shared",
            handoff_at=T0 + timedelta(seconds=30),
            prev_handoff_id="urn:uuid:ctl-1",
            credential_id="urn:uuid:ctl-2",
        ),
        ctl_b,
    )
    h2_spliced = resign(
        teleop.build_control_handoff(
            ctl_b.signer,
            robot_did=robot.did,
            from_controller=ctl_a.did,
            to_controller=ctl_b.did,
            mode="shared",
            handoff_at=T0 + timedelta(seconds=30),
            prev_handoff_id="urn:uuid:other",
            credential_id="urn:uuid:ctl-3",
        ),
        ctl_b,
    )
    tkeys = {ctl_a.did: ctl_a.raw, ctl_b.did: ctl_b.raw}

    def chain_case(name, chain, origin=None, robot_did=robot.did):
        ok, cur = teleop.verify_control_chain(
            chain, xs(tkeys), robot_did=robot_did, origin_controller=origin, now=NOW_DT
        )
        cases.append(
            {
                "name": name,
                "kind": "control_chain",
                "handoffs": chain,
                "keys": {d: b64u(k) for d, k in tkeys.items()},
                "robotDid": robot_did,
                "originController": origin,
                "now": NOW,
                "expect": {
                    "ok": ok,
                    "currentController": cur if ok else None,
                    "controllerAt": teleop.controller_at(chain, "2026-01-01T00:00:10Z"),
                    "continuous": teleop.check_control_continuity(chain).ok,
                },
            }
        )

    chain_case(
        "a control chain verifies and names the current controller", [h1, h2], "did:web:autopilot"
    )
    chain_case("a spliced control chain is refused", [h1, h2_spliced])
    chain_case("a control chain for another robot is refused", [h1, h2], robot_did=other.did)
    chain_case("a control chain out of order is refused", [h2, h1])
    chain_case("a control chain with no origin controller is refused", [h1, h2])
    h_list_mode = copy.deepcopy(h1)
    h_list_mode["credentialSubject"]["mode"] = ["teleoperated"]
    h_list_mode = resign(h_list_mode, ctl_a)
    chain_case(
        "a control handoff whose mode is a list is refused",
        [h_list_mode],
        "did:web:autopilot",
    )

    doc = {
        "description": (
            "Robotics parity vector: ODD, handover, PAD-120 validity witness, verified snapshot "
            "freshness, signed status-list check, ML-DSA-44 key map, passport issuer, swarm membership and "
            "collective action, teleoperation control handoff. Python-signed "
            "cases with the Python reference's verdicts; every language must reach the same verdict."
        ),
        "version": "1.0",
        "cases": cases,
    }
    out = os.path.join(here, "parity_vector.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {len(cases)} cases to {out}")


if __name__ == "__main__":
    main()
