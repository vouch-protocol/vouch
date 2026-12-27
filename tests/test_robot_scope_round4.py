"""Robot limits: each part of a check has one job, and nothing is read past.

- A geoscoped sub-grant is checked with two key sets: the parties trusted to
  issue a root grant, and the parent holder's own key. A holder key never
  checks a root grant, and a grant is never its own parent.
- A robotics request member a call does not read is refused, so a misspelt
  pin (robotDid, subjectDid) or limit is never skipped.
- A re-issue reads 100 and 100.0 as one number, the way every language reads
  the JSON, and still never reads true as 1.
- A geoscope subject with a member the grant does not define permits nothing.
- The OpenVLA example leaves near_humans unsaid when the caller does not say.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.crypto import multikey
from vouch.profiles.robotics import geoscope
from vouch.profiles.robotics.capability import (
    PhysicalAction,
    build_physical_scope_credential,
    check_physical_action,
)
from vouch.profiles.robotics.quorum_trust import preserves_or_narrows

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOW = datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc)
BIG = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 100.0}
SMALL = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}
HUGE = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 1.0e7}


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _grant(signer, holder, grant_id, region, scope, parent_id=None, seconds=1800):
    return geoscope.build_geoscoped_grant(
        signer,
        holder_did=holder,
        grant_id=grant_id,
        region=region,
        physical_scope=scope,
        parent_grant_id=parent_id,
        valid_seconds=seconds,
        valid_from=T0,
    )


class TestSubGrantRoots:
    def setup_method(self):
        self.auth, self.auth_signer = _party("authority.example.com")
        self.holder, self.holder_signer = _party("holder.example.com")
        self.roots = {self.auth.did: self.auth.public_key_jwk}
        self.holders = {self.holder.did: self.holder.public_key_jwk}
        self.parent = _grant(
            self.auth_signer,
            self.holder.did,
            "g1",
            BIG,
            {"maxForceN": 50.0, "maxSpeedMps": 2.0},
            seconds=3600,
        )

    def _check(self, child, parent=None, roots=None, holders=None):
        return geoscope.verify_geoscoped_sub_grant(
            child,
            self.parent if parent is None else parent,
            root_keys=self.roots if roots is None else roots,
            holder_keys=self.holders if holders is None else holders,
            now=NOW,
        )

    def _holder_sub(self, region=SMALL, scope=None, grant_id="g2", parent_id="g1"):
        scope = {"maxForceN": 20.0, "maxSpeedMps": 1.0} if scope is None else scope
        return _grant(
            self.holder_signer, "did:web:helper.example.com", grant_id, region, scope, parent_id
        )

    def test_the_holder_can_still_hand_part_of_the_grant_on(self):
        ok, subject = self._check(self._holder_sub())
        assert ok is True and subject["id"] == "did:web:helper.example.com"

    def test_a_root_grant_the_holder_signs_for_herself_is_not_a_parent(self):
        fake_parent = _grant(self.holder_signer, self.holder.did, "g1", HUGE, None, seconds=3600)
        child = _grant(
            self.holder_signer, "did:web:helper.example.com", "g2", HUGE, None, parent_id="g1"
        )
        assert self._check(child, parent=fake_parent) == (False, None)
        # Even when the caller lists the holder among its holder keys.
        assert self._check(child, parent=fake_parent, holders=self.holders) == (False, None)
        # The same wide child under the real parent is refused too.
        assert self._check(child) == (False, None)

    def test_a_grant_is_never_its_own_parent(self):
        for signer, holder in (
            (self.holder_signer, self.holder.did),
            (self.auth_signer, self.holder.did),
        ):
            selfish = _grant(signer, holder, "g1", HUGE, None, parent_id="g1", seconds=3600)
            assert self._check(selfish, parent=selfish) == (False, None)
            assert self._check(selfish, parent=selfish, roots={**self.roots, **self.holders}) == (
                False,
                None,
            )

    def test_a_sub_grant_with_the_parent_grant_id_is_refused(self):
        assert self._check(self._holder_sub(grant_id="g1")) == (False, None)

    def test_a_parent_that_is_a_sub_grant_is_refused(self):
        middle = _grant(
            self.auth_signer,
            self.holder.did,
            "g-mid",
            BIG,
            {"maxForceN": 50.0, "maxSpeedMps": 2.0},
            parent_id="g0",
            seconds=3600,
        )
        child = self._holder_sub(parent_id="g-mid")
        assert self._check(child, parent=middle) == (False, None)

    def test_the_holder_key_must_come_from_the_holder_keys(self):
        child = self._holder_sub()
        # The holder is a did:web: with no holder key the sub-grant cannot be checked.
        assert geoscope.verify_geoscoped_sub_grant(
            child, self.parent, root_keys=self.roots, now=NOW
        ) == (False, None)
        # A holder key placed in the root keys alone does not count for the holder.
        both = {**self.roots, **self.holders}
        assert geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=both, now=NOW) == (
            False,
            None,
        )

    def test_a_did_key_holder_needs_no_holder_key(self):
        seed = bytes([0x5A]) * 32
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        raw = (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        did = "did:key:" + multikey.encode_ed25519_public(raw)
        import base64

        def b64u(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

        jwk = {"kty": "OKP", "crv": "Ed25519", "d": b64u(seed), "x": b64u(raw)}
        key_signer = Signer(private_key=json.dumps(jwk), did=did)
        parent = _grant(
            self.auth_signer, did, "g1", BIG, {"maxForceN": 50.0, "maxSpeedMps": 2.0}, seconds=3600
        )
        child = _grant(
            key_signer,
            "did:web:helper.example.com",
            "g2",
            SMALL,
            {"maxForceN": 20.0, "maxSpeedMps": 1.0},
            parent_id="g1",
        )
        ok, _ = geoscope.verify_geoscoped_sub_grant(child, parent, root_keys=self.roots, now=NOW)
        assert ok is True

    def test_root_keys_are_required_and_the_old_key_set_is_refused(self):
        child = self._holder_sub()
        with pytest.raises(TypeError):
            geoscope.verify_geoscoped_sub_grant(child, self.parent)  # type: ignore[call-arg]
        for params in (
            {"credential": child, "parent": self.parent},
            {"credential": child, "parent": self.parent, "publicKeys": {}},
        ):
            with pytest.raises(_corecall.CoreError):
                _corecall.robotics("verify_geoscoped_sub_grant", {"params": params})


class TestRequestMembersAreKnown:
    def setup_method(self):
        self.auth, self.auth_signer = _party("authority.example.com")
        self.cred = build_physical_scope_credential(
            self.auth_signer,
            subject_did="did:web:robot-b.example.com",
            max_force_n=500.0,
            valid_from=T0,
            valid_seconds=3600,
        )
        from vouch.profiles.robotics._verify import raw_key_bytes
        import base64

        self.key = base64.b64encode(raw_key_bytes(self.auth.public_key_jwk)).decode()

    def _request(self, **extra):
        return {
            "credential": self.cred,
            "publicKey": self.key,
            "issuerDid": self.auth.did,
            "now": "2026-01-01T00:10:00Z",
            **extra,
        }

    def test_the_right_pin_on_another_robot_gives_nothing(self):
        out = _corecall.robotics(
            "verify_physical_scope_credential",
            self._request(subjectDid="did:web:robot-a.example.com"),
        )
        assert out is None

    @pytest.mark.parametrize("member", ["subjectDID", "subject_did", "robotDid"])
    def test_a_misspelt_pin_is_refused(self, member):
        with pytest.raises(_corecall.CoreError, match=member):
            _corecall.robotics(
                "verify_physical_scope_credential",
                self._request(**{member: "did:web:robot-a.example.com"}),
            )

    def test_a_misspelt_robot_pin_on_the_signed_check_is_refused(self):
        request = {
            "scopeCredential": self.cred,
            "action": {"forceN": 400.0, "nearHumans": False},
            "publicKey": self.key,
            "issuerDid": self.auth.did,
            "now": "2026-01-01T00:10:00Z",
        }
        assert (
            _corecall.robotics(
                "check_physical_action", {**request, "robotDid": "did:web:robot-a.example.com"}
            )["ok"]
            is False
        )
        with pytest.raises(_corecall.CoreError, match="robotDID"):
            _corecall.robotics(
                "check_physical_action", {**request, "robotDID": "did:web:robot-a.example.com"}
            )

    def test_a_misspelt_scope_on_the_motion_digest_is_refused(self):
        samples = [{"speedMps": 5.0}]
        good = _corecall.robotics(
            "motion_digest", {"params": {"scope": {"maxSpeedMps": 1.0}, "samples": samples}}
        )
        assert good["breachCount"] == 1 and good["withinEnvelope"] is False
        with pytest.raises(_corecall.CoreError, match="scopee"):
            _corecall.robotics(
                "motion_digest", {"params": {"scopee": {"maxSpeedMps": 1.0}, "samples": samples}}
            )

    def test_every_call_refuses_a_member_it_does_not_read(self):
        with pytest.raises(_corecall.CoreError):
            _corecall.robotics("genesis_prev_hash", {"extra": 1})
        with pytest.raises(_corecall.CoreError):
            _corecall.robotics("config_hash", {"config": {}, "configg": {}})
        # now is read by every call.
        assert isinstance(
            _corecall.robotics("genesis_prev_hash", {"now": "2026-01-01T00:00:00Z"}), str
        )


class TestReissueNumbers:
    def _cred(self, **subject):
        return {
            "type": ["VerifiableCredential", "EphemerisScopedGrantCredential"],
            "issuer": "did:web:a.example.com",
            "credentialSubject": {"id": "did:web:r.example.com", **subject},
        }

    def test_a_canonical_copy_of_the_original_still_matches(self):
        mem = self._cred(region={**BIG, "centerM": [0.0, 0.0, 0.0]}, tier=1.0)
        wire = json.loads(
            json.dumps(mem).replace(".0,", ",").replace(".0]", "]").replace(".0}", "}")
        )
        assert wire["credentialSubject"]["region"]["radiusM"] == 100
        assert isinstance(wire["credentialSubject"]["region"]["radiusM"], int)
        assert preserves_or_narrows(mem, mem) is True
        assert preserves_or_narrows(wire, mem) is True
        assert preserves_or_narrows(mem, wire) is True

    @pytest.mark.parametrize(
        "original, reissued, want",
        [
            ({"tier": 1}, {"tier": 1.0}, True),
            ({"tier": 1}, {"tier": True}, False),
            ({"tier": True}, {"tier": 1}, False),
            ({"tier": 1}, {"tier": "1"}, False),
            ({"tier": 1}, {"tier": 1.5}, False),
            ({"ops": [1, 2]}, {"ops": [2.0]}, True),
            ({"ops": [1, 2]}, {"ops": [True]}, False),
            ({"note": {"a": 1}}, {"note": {"a": 1.0}}, True),
            ({"note": {"a": 1}}, {"note": {"a": 1, "b": 2}}, False),
            ({"big": 9007199254740993}, {"big": 9007199254740992}, False),
        ],
    )
    def test_numbers_compare_by_value(self, original, reissued, want):
        assert preserves_or_narrows(self._cred(**original), self._cred(**reissued)) is want


@pytest.mark.parametrize(
    "subject",
    [
        {"id": "did:web:r", "region": BIG, "physicalScopee": {"maxForceN": 1.0}},
        {"id": "did:web:r", "region": BIG, "zones": ["A"]},
        {"id": "did:web:r", "region": BIG, "note": None},
    ],
)
def test_a_geoscope_subject_with_an_unknown_member_permits_nothing(subject):
    assert geoscope.geoscope_permits({"id": "did:web:r", "region": BIG}, [0.0, 0.0, 0.0]) is True
    assert geoscope.geoscope_permits(subject, [0.0, 0.0, 0.0]) is False


def test_the_openvla_mapping_leaves_near_humans_unsaid():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples"))
    import robotics_openvla_gated_loop as loop

    vector = [0.015, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0]
    action = loop.action_vector_to_physical_action(vector, zone="cell-3")
    assert action.near_humans is None
    scope = {"maxSpeedMps": 2.0, "maxSpeedNearHumansMps": 0.5}
    fast = PhysicalAction(speed_mps=1.5, zone="cell-3")
    assert check_physical_action(scope, fast).ok is False
    said = PhysicalAction(speed_mps=1.5, zone="cell-3", near_humans=False)
    assert check_physical_action(scope, said).ok is True
