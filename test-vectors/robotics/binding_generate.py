#!/usr/bin/env python3
"""
Generate the robotics issuer-binding interop vector (binding_vector.json).

Every robotics verifier binds a credential's proof to its issuer: the proof
purpose is assertionMethod, the verification method belongs to the issuer DID,
and the key comes from that DID (the key inside a did:key, or a {did: key} map
for any other DID; a bare key is refused for a did:web issuer). Threshold
predicates count verified issuers, never names written in a subject.

This vector carries Python-signed cases other languages run through the same
checks. Each case names a `kind`, its inputs, and the verdict the Python
reference computed (`expect`). Keys are raw Ed25519 public keys as base64url
(the JWK `x` value). Times are fixed, so the verdicts never depend on the
wall clock.

Run:  PYTHONPATH=<repo> python test-vectors/robotics/binding_generate.py
"""

import base64
import copy
import json
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests"))

import _classical  # noqa: E402

from vouch import Signer  # noqa: E402
from vouch.crypto import data_integrity  # noqa: E402
from vouch.profiles.robotics import blackbox, bundle, custody, lifecycle, localization  # noqa: E402
from vouch.profiles.robotics import perception_consensus as pc  # noqa: E402
from vouch.profiles.robotics import physical_quorum, quorum_trust  # noqa: E402
from vouch.profiles.robotics._verify import (  # noqa: E402
    WINDOW_FROM_REQUIRED,
    WINDOW_IF_PRESENT,
    WINDOW_REQUIRED,
    verify_robotics_credential,
)

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NOW = "2026-01-01T00:02:00Z"
TYPE = "RoboticsBindingTestCredential"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class Party:
    def __init__(self, seed_byte: int, did: str = None):
        seed = bytes([seed_byte]) * 32
        sk = Ed25519PrivateKey.from_private_bytes(seed)
        self.raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.x = b64u(self.raw)
        jwk = {"kty": "OKP", "crv": "Ed25519", "d": b64u(seed), "x": self.x}
        if did is None:
            from vouch.crypto import multikey

            did = "did:key:" + multikey.encode_ed25519_public(self.raw)
        self.did = did
        self.signer = Signer(private_key=json.dumps(jwk), did=did)
        self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": self.x}


def resign(cred, party, *, purpose="assertionMethod", vm=None, created=T0):
    c = copy.deepcopy(cred)
    c.pop("proof", None)
    c["proof"] = data_integrity.build_proof(
        c,
        party.signer._raw_priv,
        verification_method=vm or data_integrity.signer_verification_method(party.did),
        proof_purpose=purpose,
        created=created,
    )
    return c


def base_cred(issuer, **extra):
    cred = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "type": ["VerifiableCredential", TYPE],
        "issuer": issuer,
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": issuer, "note": "binding"},
    }
    cred.update(extra)
    return cred


def keymap(*parties):
    return {p.did: p.x for p in parties}


def jwkmap(*parties):
    return {p.did: p.jwk for p in parties}


def _entry_hash(body):
    """A forger re-hashing an edited black-box entry (multibase SHA-256 of its JCS form)."""
    import hashlib

    from vouch.crypto.jcs import canonicalize

    clean = {k: v for k, v in body.items() if k != "entryHash"}
    digest = hashlib.sha256(canonicalize(clean)).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def main():
    # The cases are about binding a proof to its issuer, with the Ed25519 proof
    # alone, as every language runs them.
    _classical.apply_here()
    web = Party(1, "did:web:issuer.example.com")
    other = Party(2, "did:web:other.example.com")
    dk = Party(3)  # did:key
    dk2 = Party(4)
    cases = []

    def credential_case(
        name,
        cred,
        keys_mode,
        keys,
        window,
        expect_type=TYPE,
        now=NOW,
        issuer_did=None,
        trusted=None,
    ):
        if keys_mode == "map":
            py_keys = {
                d: next(p.jwk for p in (web, other, dk, dk2) if p.x == x) for d, x in keys.items()
            }
        elif keys_mode == "bare":
            py_keys = next(p.jwk for p in (web, other, dk, dk2) if p.x == keys)
        else:
            py_keys = None
        res = verify_robotics_credential(
            cred,
            py_keys,
            expect_type,
            now=now,
            window=window,
            issuer_did=issuer_did,
            trusted_issuers=set(trusted) if trusted is not None else None,
        )
        case = {
            "name": name,
            "kind": "credential",
            "credential": cred,
            "keysMode": keys_mode,
            "keys": keys,
            "expectedType": expect_type,
            "window": window,
            "now": now,
            "expect": {"ok": res.ok, "issuer": res.issuer},
        }
        # issuerDid pins the expected issuer (a self-attestation); trustedIssuers
        # is the caller's trusted set. With no key source, a did:key issuer
        # verifies only when one of them names it.
        if issuer_did is not None:
            case["issuerDid"] = issuer_did
        if trusted is not None:
            case["trustedIssuers"] = trusted
        cases.append(case)
        return case

    good = resign(base_cred(web.did), web)
    credential_case(
        "did:web issuer with a {did: key} map verifies",
        good,
        "map",
        keymap(web),
        WINDOW_FROM_REQUIRED,
    )
    credential_case(
        "did:web issuer with a bare key is refused", good, "bare", web.x, WINDOW_FROM_REQUIRED
    )
    credential_case(
        "did:web issuer missing from the key map is refused",
        good,
        "map",
        keymap(other),
        WINDOW_FROM_REQUIRED,
    )
    credential_case(
        "key map entry for the issuer holds another DID's key",
        good,
        "map",
        {web.did: other.x},
        WINDOW_FROM_REQUIRED,
    )
    forged_vm = resign(base_cred(web.did), web, vm=f"{other.did}#key-1")
    credential_case(
        "verificationMethod of another DID is refused",
        forged_vm,
        "map",
        keymap(web),
        WINDOW_FROM_REQUIRED,
    )
    auth = resign(base_cred(web.did), web, purpose="authentication")
    credential_case(
        "authentication proof purpose is refused", auth, "map", keymap(web), WINDOW_FROM_REQUIRED
    )
    issuer_obj = resign(base_cred({"id": web.did, "name": "Issuer"}), web, vm=f"{web.did}#key-1")
    credential_case(
        "issuer object with an id verifies", issuer_obj, "map", keymap(web), WINDOW_FROM_REQUIRED
    )
    not_did = resign(
        base_cred("https://issuer.example.com"), web, vm="https://issuer.example.com#key-1"
    )
    credential_case(
        "issuer that is not a DID is refused",
        not_did,
        "map",
        {web.did: web.x},
        WINDOW_FROM_REQUIRED,
    )

    dk_good = resign(base_cred(dk.did), dk)
    credential_case(
        "did:key issuer with no key source is refused",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
    )
    credential_case(
        "did:key issuer with no key verifies when the caller pins it",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        issuer_did=dk.did,
    )
    credential_case(
        "did:key issuer with no key pinned to another DID is refused",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        issuer_did=dk2.did,
    )
    credential_case(
        "did:key issuer with no key in the trusted set verifies",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        trusted=[dk.did],
    )
    credential_case(
        "did:key attacker with no key and a trusted set naming others is refused",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        trusted=[dk2.did, web.did],
    )
    credential_case(
        "did:key issuer with no key and an empty trusted set is refused",
        dk_good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        trusted=[],
    )
    credential_case(
        "did:key issuer with an empty key map is refused",
        dk_good,
        "map",
        {},
        WINDOW_FROM_REQUIRED,
    )
    credential_case(
        "did:key issuer with an empty key map in the trusted set verifies",
        dk_good,
        "map",
        {},
        WINDOW_FROM_REQUIRED,
        trusted=[dk.did],
    )
    credential_case(
        "did:web issuer in the trusted set with no key is refused",
        good,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
        trusted=[web.did],
    )
    credential_case(
        "did:key issuer verifies with its own bare key", dk_good, "bare", dk.x, WINDOW_FROM_REQUIRED
    )
    credential_case(
        "did:key issuer with a different bare key is refused",
        dk_good,
        "bare",
        dk2.x,
        WINDOW_FROM_REQUIRED,
    )
    forged_dk = resign(base_cred(dk.did), dk2, vm=f"{dk.did}#key-1")
    credential_case(
        "did:key issuer signed by another key (forged issuer) is refused",
        forged_dk,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
    )
    forged_dk_vm = resign(base_cred(dk.did), dk, vm=f"{dk2.did}#key-1")
    credential_case(
        "did:key issuer with another did:key's verificationMethod is refused",
        forged_dk_vm,
        "none",
        None,
        WINDOW_FROM_REQUIRED,
    )

    dk_mb = dk.did[len("did:key:") :]
    dk2_mb = dk2.did[len("did:key:") :]
    for label, vm, mode, expected_ok in (
        ("the key value", f"{dk.did}#{dk_mb}", "accepted", True),
        ("#key-1", f"{dk.did}#key-1", "accepted", True),
        ("another key's value", f"{dk.did}#{dk2_mb}", "refused", False),
        ("an unknown label", f"{dk.did}#primary", "refused", False),
        ("no fragment", dk.did, "refused", False),
    ):
        case = credential_case(
            f"did:key proof that names {label} is {mode}",
            resign(base_cred(dk.did), dk, vm=vm),
            "bare",
            dk.x,
            WINDOW_FROM_REQUIRED,
        )
        assert case["expect"]["ok"] is expected_ok, case["name"]

    expired = resign(base_cred(web.did, validUntil="2026-01-01T00:01:00Z"), web)
    credential_case("expired window is refused", expired, "map", keymap(web), WINDOW_FROM_REQUIRED)
    future = resign(base_cred(web.did, validFrom="2026-01-01T00:05:00Z"), web)
    credential_case("future validFrom is refused", future, "map", keymap(web), WINDOW_FROM_REQUIRED)
    inverted = resign(
        base_cred(web.did, validFrom="2026-01-01T00:01:00Z", validUntil="2026-01-01T00:00:30Z"), web
    )
    credential_case("inverted window is refused", inverted, "map", keymap(web), WINDOW_IF_PRESENT)
    for label, value in (
        ("number", 1767225660),
        ("null", None),
        ("list", ["2026-01-01T00:03:00Z"]),
        ("not-a-date", "not-a-date"),
    ):
        c = resign(base_cred(web.did, validUntil=value), web)
        credential_case(
            f"non-string validUntil ({label}) is refused", c, "map", keymap(web), WINDOW_IF_PRESENT
        )
    frac = resign(base_cred(web.did, validUntil="2026-01-01T00:03:00.000Z"), web)
    credential_case(
        "fractional-second validUntil in the future verifies",
        frac,
        "map",
        keymap(web),
        WINDOW_IF_PRESENT,
    )
    no_from = base_cred(web.did)
    del no_from["validFrom"]
    no_from = resign(no_from, web)
    credential_case(
        "missing validFrom is refused where it is required",
        no_from,
        "map",
        keymap(web),
        WINDOW_FROM_REQUIRED,
    )
    credential_case(
        "missing validFrom verifies where bounds are optional",
        no_from,
        "map",
        keymap(web),
        WINDOW_IF_PRESENT,
    )
    credential_case("required window needs validUntil", good, "map", keymap(web), WINDOW_REQUIRED)
    dict_type = resign(dict(base_cred(web.did), type={"0": TYPE}), web)
    credential_case(
        "type as an object is refused", dict_type, "map", keymap(web), WINDOW_FROM_REQUIRED
    )
    wrong_type = resign(base_cred(web.did), web)
    credential_case(
        "expected type missing is refused",
        wrong_type,
        "map",
        keymap(web),
        WINDOW_FROM_REQUIRED,
        expect_type="OtherType",
    )

    # ---- threshold predicates: one key cannot be many voters ---------------
    a = Party(11, "did:web:node-a.example.com")
    b = Party(12, "did:web:node-b.example.com")
    c = Party(13, "did:web:node-c.example.com")
    sybil = Party(14, "did:web:sybil-1.example.com")
    target = "did:web:target.example.com"

    def distress(observer_party, observer_name, epoch=5):
        cred = quorum_trust.build_distress_attestation(
            observer_party.signer,
            target_did=target,
            reason="erratic",
            evidence_ref="u1",
            epoch=epoch,
        )
        if observer_name != observer_party.did:
            cred["credentialSubject"]["observer"] = observer_name
            cred = resign(cred, observer_party)
        return cred

    def quarantine_case(name, creds, keys, members, threshold, dedupe, trusted=None):
        py_keys = {d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in keys.items()}
        expect = quorum_trust.is_quarantined(
            creds,
            target_did=target,
            threshold=threshold,
            member_dids=set(members),
            window=(0, 100),
            public_keys=py_keys,
            dedupe_by_key=bool(dedupe),
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "quarantine",
                "credentials": creds,
                "keys": keys,
                "targetDid": target,
                "members": members,
                "threshold": threshold,
                "window": [0, 100],
                "dedupeByKey": dedupe,
                "now": NOW,
                "expect": {"quarantined": expect},
            }
        )
        if trusted is not None:
            cases[-1]["trustedIssuers"] = trusted

    members = [a.did, b.did, c.did]
    quarantine_case(
        "two distinct members quarantine",
        [distress(a, a.did), distress(b, b.did)],
        keymap(a, b, c),
        members,
        2,
        False,
    )
    quarantine_case(
        "one signer naming two observers counts once",
        [distress(a, a.did), distress(a, b.did)],
        keymap(a, b, c),
        members,
        2,
        False,
    )
    quarantine_case(
        "two member DIDs sharing one key count once (Sybil)",
        [distress(a, a.did), distress(a, a.did)],
        {a.did: a.x, b.did: a.x, c.did: c.x},
        members,
        2,
        True,
    )
    sybil_b = copy.deepcopy(distress(a, a.did))
    sybil_b["issuer"] = b.did
    sybil_b["credentialSubject"]["observer"] = b.did
    sybil_b = resign(sybil_b, a, vm=f"{b.did}#key-1")
    quarantine_case(
        "two member DIDs sharing one key count once (Sybil, both signed)",
        [distress(a, a.did), sybil_b],
        {a.did: a.x, b.did: a.x, c.did: c.x},
        members,
        2,
        True,
    )
    quarantine_case(
        "non-member signer does not count",
        [distress(a, a.did), distress(sybil, sybil.did)],
        keymap(a, b, c, sybil),
        members,
        2,
        False,
    )

    # Trust-state update (quorum of orbits).
    def tsu(party, scope="anchors", epoch=7, change=None):
        return quorum_trust.build_trust_state_update(
            party.signer,
            scope=scope,
            change=change or {"add": "did:web:new-anchor"},
            epoch=epoch,
            failure_domain="self-declared",
        )

    def trust_case(name, updates, anchors, current_epoch, threshold):
        py_anchors = {
            d: (next(p.jwk for p in (a, b, c, sybil) if p.x == v["x"]), v["domain"])
            for d, v in anchors.items()
        }
        expect = quorum_trust.accept_trust_state_update(
            updates, anchors=py_anchors, current_epoch=current_epoch, threshold=threshold, now=NOW
        )
        cases.append(
            {
                "name": name,
                "kind": "trust_update",
                "updates": updates,
                "anchors": anchors,
                "currentEpoch": current_epoch,
                "threshold": threshold,
                "now": NOW,
                "expect": {"accepted": expect},
            }
        )

    anchors = {
        a.did: {"x": a.x, "domain": "orbit-1"},
        b.did: {"x": b.x, "domain": "orbit-2"},
        c.did: {"x": c.x, "domain": "orbit-2"},
    }
    trust_case("two anchors in distinct domains accept", [tsu(a), tsu(b)], anchors, 6, 2)
    trust_case(
        "conflicting signed changes refuse",
        [tsu(a), tsu(b, change={"add": "did:web:evil"})],
        anchors,
        6,
        2,
    )
    trust_case("equal epoch is refused (replay)", [tsu(a), tsu(b)], anchors, 7, 2)
    trust_case(
        "two anchors in one domain do not reach two domains", [tsu(b), tsu(c)], anchors, 6, 2
    )
    trust_case("unprovisioned anchor does not count", [tsu(a), tsu(sybil)], anchors, 6, 2)

    # Key continuity.
    authority = Party(15, "did:web:authority.example.com")
    robot_did_c = "did:web:robot.example.com"
    pre = quorum_trust.build_key_continuity_predelegation(
        authority.signer,
        mission_credential_id="urn:mission:1",
        member_dids=members,
        threshold=2,
        epoch_window=(10, 20),
    )

    def approval(party, epoch=12, supersedes="urn:mission:1"):
        return quorum_trust.build_continuity_approval(
            party.signer, reissuance_id="urn:mission:2", supersedes=supersedes, epoch=epoch
        )

    mission_type = ["VerifiableCredential", "MissionCredential"]
    superseded = {
        "id": "urn:mission:1",
        "type": mission_type,
        "validUntil": "2026-06-01T00:00:00Z",
        "credentialSubject": {
            "id": robot_did_c,
            "physicalScope": {"maxForceN": 80.0, "allowedZones": ["A", "B"]},
            "tasks": ["survey", "relay"],
        },
    }
    narrowed = {
        "id": "urn:mission:2",
        "type": mission_type,
        "validUntil": "2026-05-01T00:00:00Z",
        "credentialSubject": {
            "id": robot_did_c,
            "physicalScope": {"maxForceN": 50.0, "allowedZones": ["A"]},
            "tasks": ["survey"],
        },
    }
    broadened = copy.deepcopy(narrowed)
    broadened["credentialSubject"]["tasks"] = ["survey", "strike"]

    def continuity_case(name, approvals_, member_keys, supersedes="urn:mission:1", reissued=None):
        reissued = reissued or narrowed
        py_keys = {
            d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in member_keys.items()
        }
        expect = quorum_trust.verify_key_continuity(
            predelegation=pre,
            authority_public_key={authority.did: authority.jwk},
            reissuance_id="urn:mission:2",
            supersedes=supersedes,
            approvals=approvals_,
            member_keys=py_keys,
            superseded_credential=superseded,
            reissued_credential=reissued,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "key_continuity",
                "predelegation": pre,
                "authorityKeys": keymap(authority),
                "reissuanceId": "urn:mission:2",
                "supersedes": supersedes,
                "approvals": approvals_,
                "memberKeys": member_keys,
                "supersededCredential": superseded,
                "reissuedCredential": reissued,
                "now": NOW,
                "expect": {"confirmed": expect},
            }
        )

    continuity_case(
        "two members in the window confirm", [approval(a), approval(b)], keymap(a, b, c)
    )
    continuity_case(
        "approval epoch outside the window does not count",
        [approval(a), approval(b, epoch=25)],
        keymap(a, b, c),
    )
    continuity_case(
        "wrong supersedes is refused",
        [approval(a, supersedes="urn:mission:9"), approval(b, supersedes="urn:mission:9")],
        keymap(a, b, c),
        supersedes="urn:mission:9",
    )
    continuity_case(
        "members sharing one key count once",
        [approval(a), approval(a)],
        {a.did: a.x, b.did: a.x, c.did: c.x},
    )
    continuity_case(
        "re-issuance that broadens the mission is refused",
        [approval(a), approval(b)],
        keymap(a, b, c),
        reissued=broadened,
    )

    # Perception cross-check.
    def claim(party, value, id_override=None):
        cred = pc.build_perception_claim(
            party.signer, scene_nonce="scene-1", feature="obstacle-range", value=value, epoch=3
        )
        if id_override:
            cred["credentialSubject"]["id"] = id_override
            cred = resign(cred, party)
        return cred

    def perception_case(name, claims, keys, tolerance, threshold, trusted=None):
        py_keys = {d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in keys.items()}
        res = pc.cross_check_perception(
            claims,
            tolerance=tolerance,
            threshold=threshold,
            public_keys=py_keys,
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "perception_cross_check",
                "claims": claims,
                "keys": keys,
                "tolerance": tolerance,
                "threshold": threshold,
                "now": NOW,
                "expect": res,
            }
        )
        if trusted is not None:
            cases[-1]["trustedIssuers"] = trusted

    perception_case(
        "three agreeing nodes corroborate each other",
        [claim(a, 10.0), claim(b, 10.2), claim(c, 9.9)],
        keymap(a, b, c),
        0.5,
        2,
    )
    perception_case(
        "one signer claiming for another node counts for nobody",
        [claim(a, 10.0), claim(a, 10.0, id_override=b.did), claim(c, 10.1)],
        keymap(a, b, c),
        0.5,
        2,
    )
    perception_case(
        "equivocating node is flagged",
        [claim(a, 10.0), claim(a, 30.0), claim(b, 10.1), claim(c, 10.0)],
        keymap(a, b, c),
        0.5,
        1,
    )

    # Localization.
    def obs(party, pos, rng, observer_name=None):
        cred = localization.build_range_observation(
            party.signer,
            target_did=target,
            observer_position=pos,
            measured_range_m=rng,
            nonce="n1",
            epoch=3,
        )
        if observer_name:
            cred["credentialSubject"]["observer"] = observer_name
            cred = resign(cred, party)
        return cred

    def location_case(name, observations, keys, threshold, trusted=None):
        py_keys = {d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in keys.items()}
        expect = localization.location_confirmed(
            observations,
            [0.0, 0.0, 0.0],
            tolerance_m=1.0,
            threshold=threshold,
            target_did=target,
            public_keys=py_keys,
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=NOW,
        )
        count = localization.count_consistent(
            observations,
            [0.0, 0.0, 0.0],
            tolerance_m=1.0,
            target_did=target,
            public_keys=py_keys,
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "location",
                "observations": observations,
                "keys": keys,
                "claimedPosition": [0.0, 0.0, 0.0],
                "toleranceM": 1.0,
                "threshold": threshold,
                "targetDid": target,
                "now": NOW,
                "expect": {"confirmed": expect, "count": count},
            }
        )
        if trusted is not None:
            cases[-1]["trustedIssuers"] = trusted

    location_case(
        "two distinct observers confirm",
        [obs(a, [3.0, 4.0, 0.0], 5.0), obs(b, [6.0, 8.0, 0.0], 10.0)],
        keymap(a, b),
        2,
    )
    location_case(
        "one observer signing twice counts once",
        [obs(a, [3.0, 4.0, 0.0], 5.0), obs(a, [6.0, 8.0, 0.0], 10.0)],
        keymap(a, b),
        2,
    )
    location_case(
        "observer naming another observer does not count",
        [obs(a, [3.0, 4.0, 0.0], 5.0), obs(a, [6.0, 8.0, 0.0], 10.0, observer_name=b.did)],
        keymap(a, b),
        2,
    )

    # Bundle custody.
    originator = Party(16, "did:web:origin.example.com")

    def transfer(party, prev, epoch, custodian_name=None):
        cred = bundle.build_bundle_custody_transfer(
            party.signer, bundle_id="bundle-1", previous_custodian=prev, epoch=epoch
        )
        if custodian_name:
            cred["credentialSubject"]["custodian"] = custodian_name
            cred = resign(cred, party)
        return cred

    def bundle_case(name, transfers, keys, trusted=None):
        py_keys = {d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in keys.items()}
        expect = bundle.bundle_custody_chain_ok(
            transfers,
            bundle_id="bundle-1",
            originator=originator.did,
            public_keys=py_keys,
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "bundle_custody",
                "transfers": transfers,
                "keys": keys,
                "bundleId": "bundle-1",
                "originator": originator.did,
                "now": NOW,
                "expect": {"ok": expect},
            }
        )
        if trusted is not None:
            cases[-1]["trustedIssuers"] = trusted

    bundle_case(
        "two relays form a chain",
        [transfer(a, originator.did, 1), transfer(b, a.did, 2)],
        keymap(a, b),
    )
    bundle_case(
        "relay writing another custodian breaks the chain",
        [transfer(a, originator.did, 1), transfer(a, a.did, 2, custodian_name=b.did)],
        keymap(a, b),
    )
    bundle_case(
        "non-increasing epochs break the chain",
        [transfer(a, originator.did, 2), transfer(b, a.did, 2)],
        keymap(a, b),
    )

    # Physical quorum (key-byte dedupe, short life, reject veto).
    robot = "did:web:robot.example.com"

    def approval_q(party, decision="approve", seconds=300, did=None, at=T0):
        cred = physical_quorum.build_action_approval(
            party.signer,
            action_id="act-1",
            robot_did=robot,
            decision=decision,
            valid_seconds=seconds,
            valid_from=at,
        )
        if did:
            cred["issuer"] = did
            cred["credentialSubject"]["id"] = did
            cred = resign(cred, party, vm=f"{did}#key-1")
        return cred

    def quorum_case(name, approvals_, keys, threshold, approver_set=None):
        py_keys = {d: next(p.jwk for p in (a, b, c, sybil) if p.x == x) for d, x in keys.items()}
        ok, who = physical_quorum.verify_action_authorization(
            approvals_,
            action_id="act-1",
            robot_did=robot,
            approver_keys=py_keys,
            threshold=threshold,
            approver_set=set(approver_set) if approver_set is not None else None,
            now=NOW,
        )
        cases.append(
            {
                "name": name,
                "kind": "physical_quorum",
                "approvals": approvals_,
                "keys": keys,
                "actionId": "act-1",
                "robotDid": robot,
                "threshold": threshold,
                "now": NOW,
                "expect": {"authorized": ok, "approvers": who},
            }
        )
        if approver_set is not None:
            cases[-1]["approverSet"] = approver_set

    quorum_case(
        "two approvers with distinct keys authorize",
        [approval_q(a), approval_q(b)],
        keymap(a, b),
        2,
    )
    quorum_case(
        "two DIDs sharing one key count once",
        [approval_q(a), approval_q(a, did=b.did)],
        {a.did: a.x, b.did: a.x},
        2,
    )
    quorum_case(
        "a later rejection vetoes",
        [approval_q(a), approval_q(b), approval_q(b, "reject", at=T0 + timedelta(seconds=30))],
        keymap(a, b),
        1,
    )
    quorum_case(
        "an approval lasting over 900 seconds does not count",
        [approval_q(a, seconds=3600), approval_q(b)],
        keymap(a, b),
        2,
    )

    quorum_case(
        "a rejection dated just after now still vetoes",
        [approval_q(a), approval_q(b), approval_q(b, "reject", at=T0 + timedelta(seconds=125))],
        keymap(a, b),
        1,
    )

    # ---- no key source: freshly minted did:key identities count for nobody --
    sy = [Party(0x31 + i) for i in range(3)]
    sy_dids = [p.did for p in sy]

    def dk_distress(p):
        return resign(
            quorum_trust.build_distress_attestation(
                p.signer, target_did=target, reason="erratic", evidence_ref="u1", epoch=5
            ),
            p,
        )

    quarantine_case(
        "did:key distress with no keys or member set counts for nobody",
        [dk_distress(p) for p in sy],
        {},
        sy_dids,
        3,
        False,
    )
    quarantine_case(
        "did:key distress from a named member set counts",
        [dk_distress(p) for p in sy],
        {},
        sy_dids,
        3,
        False,
        trusted=sy_dids,
    )

    def dk_claim(p, value):
        return resign(
            pc.build_perception_claim(
                p.signer, scene_nonce="scene-1", feature="obstacle-range", value=value, epoch=3
            ),
            p,
        )

    perception_case(
        "did:key claims with no keys or member set count for nobody",
        [dk_claim(p, 42.0) for p in sy],
        {},
        0.5,
        2,
    )
    perception_case(
        "did:key claims from a named member set are cross-checked",
        [dk_claim(p, 42.0) for p in sy],
        {},
        0.5,
        2,
        trusted=sy_dids,
    )

    def dk_obs(p, pos, rng):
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

    dk_observations = [dk_obs(sy[0], [3.0, 4.0, 0.0], 5.0), dk_obs(sy[1], [6.0, 8.0, 0.0], 10.0)]
    location_case(
        "did:key observers with no keys or member set confirm nothing", dk_observations, {}, 2
    )
    location_case(
        "did:key observers from a named member set confirm",
        dk_observations,
        {},
        2,
        trusted=sy_dids,
    )

    def dk_transfer(p, prev, epoch):
        return resign(
            bundle.build_bundle_custody_transfer(
                p.signer, bundle_id="bundle-1", previous_custodian=prev, epoch=epoch
            ),
            p,
        )

    dk_chain = [dk_transfer(sy[0], originator.did, 1), dk_transfer(sy[1], sy[0].did, 2)]
    bundle_case("did:key relays with no keys or member set form no chain", dk_chain, {})
    bundle_case(
        "did:key relays from a named member set form a chain", dk_chain, {}, trusted=sy_dids
    )

    def dk_approval(p):
        return resign(
            physical_quorum.build_action_approval(
                p.signer, action_id="act-1", robot_did=robot, valid_seconds=300, valid_from=T0
            ),
            p,
        )

    quorum_case(
        "did:key approvers with no keys or approver set authorize nothing",
        [dk_approval(p) for p in sy],
        {},
        2,
    )
    quorum_case(
        "did:key approvers from a named approver set authorize",
        [dk_approval(p) for p in sy],
        {},
        2,
        approver_set=sy_dids,
    )

    # ---- authority credentials signed by a freshly minted did:key -----------
    from vouch.profiles.robotics import access, capability, conformance, lease

    attacker = Party(0x40)

    def dated(cred, party, until=True):
        cred = copy.deepcopy(cred)
        cred["validFrom"] = "2026-01-01T00:00:00Z"
        if until:
            cred["validUntil"] = "2026-01-01T01:00:00Z"
        else:
            cred.pop("validUntil", None)
        return resign(cred, party)

    report = conformance.check_conformance([], "ul-3300")
    authority_creds = {
        "killswitch": dated(
            blackbox.build_killswitch_credential(attacker.signer, target=robot, reason="x"),
            attacker,
        ),
        "decommission": dated(
            lifecycle.build_decommission(attacker.signer, robot_did=robot, reason="x"), attacker
        ),
        "access_grant": dated(
            access.build_access_grant(
                attacker.signer,
                robot_did=robot,
                resource="door",
                operations=["open"],
                valid_seconds=60,
            ),
            attacker,
        ),
        "lease": dated(
            lease.build_delegation_lease(
                attacker.signer,
                robot_did=robot,
                lease_id="L",
                scope={"maxForceN": 5000.0},
                valid_seconds=60,
            ),
            attacker,
        ),
        "physical_scope": dated(
            capability.build_physical_scope_credential(
                attacker.signer, subject_did=robot, max_force_n=5000.0
            ),
            attacker,
        ),
        "conformance_attestation": dated(
            conformance.build_conformance_attestation(
                attacker.signer, robot_did=robot, report=report
            ),
            attacker,
        ),
    }

    def authority_verdict(fn, cred, trusted):
        t = set(trusted) if trusted is not None else None
        if fn == "killswitch":
            return blackbox.verify_killswitch_credential(cred, None, trusted_authorities=t, now=NOW)
        if fn == "decommission":
            return lifecycle.verify_decommission(
                cred, None, trusted_authorities=t, robot_did=robot, now=NOW
            )
        if fn == "access_grant":
            return access.verify_access_grant(cred, None, now=NOW, trusted_operators=t)
        if fn == "lease":
            return lease.verify_delegation_lease(
                cred, None, expected_robot=robot, now=NOW, trusted_issuers=t
            )
        if fn == "physical_scope":
            return capability.verify_physical_scope_credential(
                cred, None, subject_did=robot, now=NOW
            )
        return conformance.verify_conformance_attestation(
            cred, None, robot_did=robot, trusted_issuers=t, now=NOW
        )

    for fn, cred in authority_creds.items():
        for label, trusted in (("no key source", None), ("trusted set", [attacker.did])):
            if fn == "physical_scope" and trusted is not None:
                continue
            ok, _ = authority_verdict(fn, cred, trusted)
            case = {
                "name": f"{fn}: did:key attacker with {label}",
                "kind": "authority",
                "fn": fn,
                "credential": cred,
                "robotDid": robot,
                "now": NOW,
                "expect": {"ok": ok},
            }
            if trusted is not None:
                case["trustedIssuers"] = trusted
            cases.append(case)

    # Custody handoff chain (release signatures, id linkage).
    picker = Party(17, "did:web:worker.example.com")

    def handoff(receiver, from_party, cid, prev=None, release=True, at=T0, task="tote-1"):
        rel = None
        if release:
            rel = custody.build_release(
                from_party.signer, task_id=task, to_actor=receiver.did, released_at=at
            )
        return custody.build_handoff(
            receiver.signer,
            task_id=task,
            from_actor=from_party.did,
            to_actor=receiver.did,
            handoff_at=at,
            release=rel,
            prev_handoff_id=prev,
            credential_id=cid,
        )

    def handoff_case(name, handoffs, keys, origin):
        py_keys = {
            d: next(p.jwk for p in (a, b, c, sybil, picker) if p.x == x) for d, x in keys.items()
        }
        ok, holder = custody.verify_handoff_chain(
            handoffs, py_keys, task_id="tote-1", origin_actor=origin, now=NOW
        )
        cases.append(
            {
                "name": name,
                "kind": "handoff_chain",
                "handoffs": handoffs,
                "keys": keys,
                "taskId": "tote-1",
                "originActor": origin,
                "requireRelease": True,
                "now": NOW,
                "expect": {"ok": ok, "currentHolder": holder},
            }
        )

    h1 = handoff(a, picker, "urn:uuid:00000000-0000-4000-8000-000000000001")
    h2 = handoff(
        b,
        a,
        "urn:uuid:00000000-0000-4000-8000-000000000002",
        prev="urn:uuid:00000000-0000-4000-8000-000000000001",
        at=T0 + timedelta(seconds=10),
    )
    keys_h = keymap(a, b, picker)
    handoff_case("released and linked chain verifies", [h1, h2], keys_h, picker.did)
    handoff_case(
        "handoff without a release is refused",
        [
            h1,
            handoff(
                b,
                a,
                "urn:uuid:00000000-0000-4000-8000-000000000003",
                prev="urn:uuid:00000000-0000-4000-8000-000000000001",
                release=False,
                at=T0 + timedelta(seconds=10),
            ),
        ],
        keys_h,
        picker.did,
    )
    handoff_case("chain with no origin actor is refused", [h1, h2], keys_h, None)
    handoff_case(
        "spliced link (wrong prevHandoffId) is refused",
        [
            h1,
            handoff(
                b,
                a,
                "urn:uuid:00000000-0000-4000-8000-000000000004",
                prev="urn:uuid:00000000-0000-4000-8000-0000000000ff",
                at=T0 + timedelta(seconds=10),
            ),
        ],
        keys_h,
        picker.did,
    )
    handoff_case(
        "link from another task is refused",
        [
            h1,
            handoff(
                b,
                a,
                "urn:uuid:00000000-0000-4000-8000-000000000005",
                prev="urn:uuid:00000000-0000-4000-8000-000000000001",
                at=T0 + timedelta(seconds=10),
                task="tote-2",
            ),
        ],
        keys_h,
        picker.did,
    )

    # Ownership chain.
    owner_b = Party(18, "did:web:owner-b.example.com")

    def own(seller, buyer, cid, prev=None, at=T0, robot_did=robot):
        return lifecycle.build_ownership_transfer(
            seller.signer,
            robot_did=robot_did,
            to_owner=buyer.did,
            prev_transfer_id=prev,
            transferred_at=at,
            credential_id=cid,
        )

    robot_owner_party = Party(20, robot)

    def ownership_case(name, transfers, keys, origin, head=None, history_only=True):
        parties = (a, b, c, sybil, owner_b, robot_owner_party)
        py_keys = {d: next(p.jwk for p in parties if p.x == x) for d, x in keys.items()}
        ok, owner = lifecycle.verify_ownership_chain(
            transfers,
            py_keys,
            robot_did=robot,
            origin_owner=origin,
            custody_head=head,
            history_only=history_only,
            now=NOW,
        )
        last = None
        if ok and history_only and head is None:
            last = transfers[-1]["credentialSubject"]["toOwner"] if transfers else origin
        elif ok:
            last = owner
        cases.append(
            {
                "name": name,
                "kind": "ownership_chain",
                "transfers": transfers,
                "keys": keys,
                "robotDid": robot,
                "originOwner": origin,
                "custodyHead": head,
                "historyOnly": history_only,
                "now": NOW,
                "expect": {"ok": ok, "currentOwner": owner, "lastOwner": last},
            }
        )

    t1 = own(a, owner_b, "urn:uuid:00000000-0000-4000-8000-0000000000a1")
    t2 = own(
        owner_b,
        c,
        "urn:uuid:00000000-0000-4000-8000-0000000000a2",
        prev="urn:uuid:00000000-0000-4000-8000-0000000000a1",
        at=T0 + timedelta(seconds=5),
    )
    keys_o = keymap(a, owner_b, c)
    ownership_case("linked transfers verify", [t1, t2], keys_o, a.did)
    keys_or = keymap(a, owner_b, c, robot_owner_party)

    def custody_head(owner, head_id, at, party=None):
        return lifecycle.build_ownership_head(
            (party or robot_owner_party).signer,
            robot_did=robot,
            owner=owner,
            head_transfer_id=head_id,
            attested_at=at,
        )

    good_head = custody_head(c.did, t2["id"], T0 + timedelta(seconds=60))
    ownership_case(
        "the robot's fresh head names the current owner",
        [t1, t2],
        keys_or,
        a.did,
        head=good_head,
        history_only=False,
    )
    ownership_case(
        "links without the robot's head are refused",
        [t1, t2],
        keys_or,
        a.did,
        history_only=False,
    )
    ownership_case(
        "a chain cut before the last sale is refused",
        [t1],
        keys_or,
        a.did,
        head=good_head,
        history_only=False,
    )
    ownership_case(
        "a head naming a former owner is refused",
        [t1, t2],
        keys_or,
        a.did,
        head=custody_head(owner_b.did, t1["id"], T0 + timedelta(seconds=60)),
        history_only=False,
    )
    ownership_case(
        "a head signed by someone other than the robot is refused",
        [t1, t2],
        keys_or,
        a.did,
        head=custody_head(c.did, t2["id"], T0 + timedelta(seconds=60), party=c),
        history_only=False,
    )
    ownership_case(
        "spliced transfer (wrong prevTransferId) is refused",
        [
            t1,
            own(
                owner_b,
                c,
                "urn:uuid:00000000-0000-4000-8000-0000000000a3",
                prev="urn:uuid:00000000-0000-4000-8000-0000000000ff",
                at=T0 + timedelta(seconds=5),
            ),
        ],
        keys_o,
        a.did,
    )
    ownership_case(
        "transfer for another robot is refused",
        [
            t1,
            own(
                owner_b,
                c,
                "urn:uuid:00000000-0000-4000-8000-0000000000a4",
                prev="urn:uuid:00000000-0000-4000-8000-0000000000a1",
                at=T0 + timedelta(seconds=5),
                robot_did="did:web:other-robot.example.com",
            ),
        ],
        keys_o,
        a.did,
    )
    ownership_case("chain with no origin owner is refused", [t1, t2], keys_o, None)
    ownership_case(
        "transfer dated before the previous one is refused",
        [
            own(
                a,
                owner_b,
                "urn:uuid:00000000-0000-4000-8000-0000000000a5",
                at=T0 + timedelta(seconds=9),
            ),
            own(
                owner_b,
                c,
                "urn:uuid:00000000-0000-4000-8000-0000000000a6",
                prev="urn:uuid:00000000-0000-4000-8000-0000000000a5",
                at=T0,
            ),
        ],
        keys_o,
        a.did,
    )

    # Key rotation.
    robot_party = Party(19, robot)
    new_party = Party(20)
    rot = lifecycle.build_key_rotation(
        robot_party.signer,
        robot_did=robot,
        new_key_multibase=new_party.signer.get_public_key_multikey(),
        rotated_at=T0,
    )

    def rotation_case(name, credential, trusted):
        tr = next(p.jwk for p in (robot_party, new_party, a) if p.x == trusted)
        ok, _ = lifecycle.verify_key_rotation(credential, tr, robot_did=robot, now=NOW)
        cases.append(
            {
                "name": name,
                "kind": "key_rotation",
                "credential": credential,
                "trustedKey": trusted,
                "robotDid": robot,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    rotation_case("rotation signed by the trusted key verifies", rot, robot_party.x)
    rotation_case("rotation checked against another trusted key is refused", rot, a.x)
    self_rot = copy.deepcopy(rot)
    self_rot["credentialSubject"]["newKey"] = self_rot["credentialSubject"]["previousKey"]
    self_rot = resign(self_rot, robot_party)
    rotation_case("rotation to the same key is refused", self_rot, robot_party.x)

    # Black box: a signed head, a truncated log, and a relabeled entry.
    bb_key = bytes(range(32))
    log = blackbox.BlackBoxLog(bb_key)
    log.append("start", {"mode": "auto"}, timestamp="2026-01-01T00:00:00Z")
    log.append("estop", {"by": "operator"}, timestamp="2026-01-01T00:00:05Z")
    log.append("resume", {"mode": "manual"}, timestamp="2026-01-01T00:00:09Z")
    head = blackbox.build_blackbox_head(robot_party.signer, log, valid_from=T0)
    entries = log.entries()

    def head_case(name, ents):
        ok, _ = blackbox.verify_blackbox_head(head, {robot: robot_party.jwk}, entries=ents, now=NOW)
        cases.append(
            {
                "name": name,
                "kind": "blackbox_head",
                "head": head,
                "keys": {robot: robot_party.x},
                "entries": ents,
                "now": NOW,
                "expect": {"ok": ok},
            }
        )

    head_case("full log matches the signed head", entries)
    head_case("truncated log does not match the signed head", entries[:2])
    relabeled = copy.deepcopy(entries[1])
    relabeled["event"] = "routine"
    relabeled["entryHash"] = _entry_hash(relabeled)
    try:
        blackbox.open_entry(relabeled, bb_key)
        opens = True
    except blackbox.BlackBoxError:
        opens = False
    cases.append(
        {
            "name": "relabeled entry does not decrypt (header bound as AAD)",
            "kind": "blackbox_open",
            "entry": relabeled,
            "aesKeyB64Url": b64u(bb_key),
            "expect": {"opens": opens},
        }
    )
    cases.append(
        {
            "name": "untouched 1.1 entry decrypts",
            "kind": "blackbox_open",
            "entry": entries[1],
            "aesKeyB64Url": b64u(bb_key),
            "expect": {"opens": True, "payload": {"by": "operator"}},
        }
    )

    doc = {
        "description": (
            "Robotics issuer-binding interop vector. Each case is a Python-signed input with the "
            "verdict the Python reference computed. Every language must reach the same verdict: "
            "proofs bound to the issuer DID (assertionMethod, verificationMethod of the issuer, key "
            "from the DID or a {did: key} map, never a bare key for a did:web issuer), strict "
            "validity windows, and threshold predicates that count verified issuers (deduplicated by "
            "key where a key map is given). Keys are raw Ed25519 public keys in base64url."
        ),
        "version": "1.0",
        "cases": cases,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "binding_vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {path} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
