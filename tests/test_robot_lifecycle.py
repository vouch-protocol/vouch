"""
Tests for the robot lifecycle: ownership transfer (chain of custody), key
rotation (key history), and decommissioning.
"""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_decommission,
    build_ownership_head,
    build_key_rotation,
    build_ownership_transfer,
    verify_ownership_chain,
    verify_decommission,
    verify_key_history,
    verify_key_rotation,
    verify_ownership_transfer,
)
from vouch.profiles.robotics.identity import RoboticsError

ROBOT = "did:web:robot.example.com"


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


# ---------------------------------------------------------------------------
# Ownership transfer
# ---------------------------------------------------------------------------


class TestOwnershipTransfer:
    def test_build_and_verify(self):
        kp, owner = _party("owner-a.example.com")
        t = build_ownership_transfer(owner, robot_did=ROBOT, to_owner="did:web:owner-b.example.com")
        assert "RobotOwnershipTransferCredential" in t["type"]
        ok, subject = verify_ownership_transfer(t, {kp.did: kp.public_key_jwk})
        assert ok is True
        assert subject["fromOwner"] == owner.get_did()
        assert subject["toOwner"] == "did:web:owner-b.example.com"

    def test_issuer_must_be_from_owner(self):
        kp, owner = _party("owner-a.example.com")
        t = build_ownership_transfer(
            owner, robot_did=ROBOT, to_owner="did:web:b", from_owner="did:web:someone-else"
        )
        # signed by owner-a but claims fromOwner someone-else: rejected
        ok, _ = verify_ownership_transfer(t, {kp.did: kp.public_key_jwk})
        assert ok is False

    def test_wrong_key_fails(self):
        _, owner = _party("owner-a.example.com")
        other = generate_identity(domain="x.example.com")
        t = build_ownership_transfer(owner, robot_did=ROBOT, to_owner="did:web:b")
        ok, _ = verify_ownership_transfer(t, {other.did: other.public_key_jwk})
        assert ok is False

    def test_custody_chain(self):
        kpa, a = _party("owner-a.example.com")
        kpb, b = _party("owner-b.example.com")
        t1 = build_ownership_transfer(a, robot_did=ROBOT, to_owner=b.get_did())
        t2 = build_ownership_transfer(
            b, robot_did=ROBOT, to_owner="did:web:owner-c.example.com", prev_transfer_id=t1["id"]
        )
        keys = {a.get_did(): kpa.public_key_jwk, b.get_did(): kpb.public_key_jwk}
        # The links alone name no current owner, and are refused unless asked for.
        ok, _ = verify_ownership_chain([t1, t2], keys, robot_did=ROBOT, origin_owner=a.get_did())
        assert ok is False
        ok, current = verify_ownership_chain(
            [t1, t2], keys, robot_did=ROBOT, origin_owner=a.get_did(), history_only=True
        )
        assert ok is True and current is None
        # The robot's own head confirms who owns it now.
        kpr, robot = _party("robot.example.com")
        keys[ROBOT] = kpr.public_key_jwk
        head = build_ownership_head(
            robot, robot_did=ROBOT, owner="did:web:owner-c.example.com", head_transfer_id=t2["id"]
        )
        ok, current = verify_ownership_chain(
            [t1, t2], keys, robot_did=ROBOT, origin_owner=a.get_did(), custody_head=head
        )
        assert ok is True
        assert current == "did:web:owner-c.example.com"

    def test_former_owner_cannot_cut_the_chain(self):
        kpa, a = _party("owner-a.example.com")
        kpb, b = _party("owner-b.example.com")
        kpr, robot = _party("robot.example.com")
        t1 = build_ownership_transfer(a, robot_did=ROBOT, to_owner=b.get_did())
        t2 = build_ownership_transfer(
            b, robot_did=ROBOT, to_owner="did:web:owner-c.example.com", prev_transfer_id=t1["id"]
        )
        keys = {a.get_did(): kpa.public_key_jwk, b.get_did(): kpb.public_key_jwk}
        keys[ROBOT] = kpr.public_key_jwk
        # B sold to C, then shows only t1 with an old head naming itself.
        old = build_ownership_head(
            robot,
            robot_did=ROBOT,
            owner=b.get_did(),
            head_transfer_id=t1["id"],
            attested_at=datetime.now(timezone.utc) - timedelta(days=30),
        )
        ok, _ = verify_ownership_chain(
            [t1], keys, robot_did=ROBOT, origin_owner=a.get_did(), custody_head=old
        )
        assert ok is False
        # The robot's current head names t2, so it can't vouch for the cut chain.
        now_head = build_ownership_head(
            robot, robot_did=ROBOT, owner="did:web:owner-c.example.com", head_transfer_id=t2["id"]
        )
        ok, _ = verify_ownership_chain(
            [t1], keys, robot_did=ROBOT, origin_owner=a.get_did(), custody_head=now_head
        )
        assert ok is False
        # A head signed by B instead of the robot is refused.
        forged = build_ownership_head(
            b, robot_did=ROBOT, owner=b.get_did(), head_transfer_id=t1["id"]
        )
        ok, _ = verify_ownership_chain(
            [t1], keys, robot_did=ROBOT, origin_owner=a.get_did(), custody_head=forged
        )
        assert ok is False
        # A challenge must match.
        fresh = build_ownership_head(
            robot,
            robot_did=ROBOT,
            owner="did:web:owner-c.example.com",
            head_transfer_id=t2["id"],
            challenge="buyer-1",
        )
        for ch, want in (("buyer-1", True), ("buyer-2", False)):
            ok, _ = verify_ownership_chain(
                [t1, t2],
                keys,
                robot_did=ROBOT,
                origin_owner=a.get_did(),
                custody_head=fresh,
                challenge=ch,
            )
            assert ok is want

    def test_custody_chain_broken_link(self):
        kpa, a = _party("owner-a.example.com")
        kpx, x = _party("owner-x.example.com")  # not the recipient of t1
        t1 = build_ownership_transfer(a, robot_did=ROBOT, to_owner="did:web:owner-b.example.com")
        # x was never given the robot, so its transfer does not chain
        t2 = build_ownership_transfer(x, robot_did=ROBOT, to_owner="did:web:owner-c.example.com")
        keys = {a.get_did(): kpa.public_key_jwk, x.get_did(): kpx.public_key_jwk}
        ok, _ = verify_ownership_chain([t1, t2], keys, robot_did=ROBOT, origin_owner=a.get_did())
        assert ok is False


# ---------------------------------------------------------------------------
# Key rotation
# ---------------------------------------------------------------------------


class TestKeyRotation:
    def test_build_and_verify(self):
        kp_old, old = _party("robot.example.com")
        new = generate_identity(domain="robot.example.com")
        new_mb = Signer(private_key=new.private_key_jwk, did=ROBOT).get_public_key_multikey()
        rot = build_key_rotation(old, robot_did=ROBOT, new_key_multibase=new_mb, reason="scheduled")
        assert "RobotKeyRotationCredential" in rot["type"]
        ok, subject = verify_key_rotation(rot, {kp_old.did: kp_old.public_key_jwk})
        assert ok is True
        assert subject["newKey"] == new_mb
        assert subject["previousKey"] == old.get_public_key_multikey()

    def test_new_key_not_yet_trusted_by_old_verifier(self):
        kp_old, old = _party("robot.example.com")
        other = generate_identity(domain="x.example.com")
        new_mb = Signer(private_key=other.private_key_jwk, did=ROBOT).get_public_key_multikey()
        rot = build_key_rotation(old, robot_did=ROBOT, new_key_multibase=new_mb)
        # rotation must be signed by the OLD key; verifying with a stranger key fails
        ok, _ = verify_key_rotation(rot, {other.did: other.public_key_jwk})
        assert ok is False

    def test_key_history_chain(self):
        kp1, k1 = _party("robot.example.com")
        n2 = generate_identity(domain="robot.example.com")
        s2 = Signer(private_key=n2.private_key_jwk, did=ROBOT)
        n3 = generate_identity(domain="robot.example.com")
        mb1 = k1.get_public_key_multikey()
        mb2 = s2.get_public_key_multikey()
        mb3 = Signer(private_key=n3.private_key_jwk, did=ROBOT).get_public_key_multikey()
        r1 = build_key_rotation(k1, robot_did=ROBOT, new_key_multibase=mb2)
        r2 = build_key_rotation(s2, robot_did=ROBOT, new_key_multibase=mb3)
        keys = {mb1: kp1.public_key_jwk, mb2: n2.public_key_jwk}
        ok, current = verify_key_history([r1, r2], mb1, keys)
        assert ok is True
        assert current == mb3


# ---------------------------------------------------------------------------
# Decommission
# ---------------------------------------------------------------------------


class TestDecommission:
    def test_build_and_verify(self):
        kp, authority = _party("authority.example.com")
        d = build_decommission(
            authority, robot_did=ROBOT, reason="end of service life", final_disposition="recycled"
        )
        assert "RobotDecommissionCredential" in d["type"]
        ok, subject = verify_decommission(d, {kp.did: kp.public_key_jwk})
        assert ok is True
        assert subject["reason"] == "end of service life"
        assert subject["finalDisposition"] == "recycled"

    def test_trusted_authority_enforced(self):
        kp, authority = _party("authority.example.com")
        d = build_decommission(authority, robot_did=ROBOT, reason="scrapped")
        ok, _ = verify_decommission(
            d, {kp.did: kp.public_key_jwk}, trusted_authorities={authority.get_did()}
        )
        assert ok is True
        ok, _ = verify_decommission(
            d, {kp.did: kp.public_key_jwk}, trusted_authorities={"did:web:other"}
        )
        assert ok is False

    def test_reason_required(self):
        _, authority = _party("authority.example.com")
        with pytest.raises(RoboticsError):
            build_decommission(authority, robot_did=ROBOT, reason="")

    def test_wrong_key_fails(self):
        _, authority = _party("authority.example.com")
        other = generate_identity(domain="x.example.com")
        d = build_decommission(authority, robot_did=ROBOT, reason="scrapped")
        ok, _ = verify_decommission(d, {other.did: other.public_key_jwk})
        assert ok is False
