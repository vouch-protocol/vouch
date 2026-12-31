"""
Unit tests for Vitals service Quorum (Specification §11.6).
"""

import pytest

from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.heartbeat.quorum import (
    ROLE_BEHAVIORAL,
    ROLE_BUDGET,
    ROLE_POLICY,
    HeartbeatQuorum,
    QuorumError,
    QuorumPolicy,
    QuorumVitals,
)
from _heartbeat_keys import resolve, signed_session  # noqa: E402


AGENT_DID = "did:web:agent.example.com"


def _vitals(did: str, **overrides) -> HeartbeatVitals:
    defaults = dict(
        vitals_did=did,
        initial_trust=1.0,
        decay_lambda=0.01,
        max_ttl_seconds=3600,
        live_pass_valid_seconds=120,
        scope=["agent_actions"],
        key_resolver=resolve,
    )
    defaults.update(overrides)
    return HeartbeatVitals(**defaults)


class TestQuorumConstruction:
    def test_requires_at_least_one_vitals(self):
        with pytest.raises(QuorumError):
            HeartbeatQuorum(vitals_services=[], threshold=1)

    def test_threshold_must_be_positive(self):
        with pytest.raises(QuorumError):
            HeartbeatQuorum(
                vitals_services=[QuorumVitals(vitals=_vitals("did:web:v1.example.com"))],
                threshold=0,
            )

    def test_threshold_above_total_weight_rejected(self):
        with pytest.raises(QuorumError):
            HeartbeatQuorum(
                vitals_services=[
                    QuorumVitals(vitals=_vitals("did:web:v1.example.com")),
                    QuorumVitals(vitals=_vitals("did:web:v2.example.com")),
                ],
                threshold=3,
            )

    def test_weights_are_added_exactly(self):
        # Added one after another, ten times 0.1 is just under 1.0, and Python's
        # own sum gives that or 1.0 depending on its version.
        def tenths(count, threshold):
            return HeartbeatQuorum(
                vitals_services=[
                    QuorumVitals(vitals=_vitals(f"did:web:v{i}.example.com"), weight=0.1)
                    for i in range(count)
                ],
                threshold=threshold,
            )

        quorum = tenths(10, 1.0)
        assert quorum.total_weight == 1.0
        result = quorum.validate(signed_session(AGENT_DID).build_request().to_dict())
        assert result.ok
        assert result.votes_for == 1.0
        with pytest.raises(QuorumError):
            tenths(9, 1.0)

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1.0, 0])
    def test_weights_and_thresholds_are_positive_finite_numbers(self, bad):
        vitals = _vitals("did:web:v1.example.com")
        with pytest.raises(QuorumError):
            QuorumVitals(vitals=vitals, weight=bad)
        with pytest.raises(QuorumError):
            HeartbeatQuorum(vitals_services=[QuorumVitals(vitals=vitals)], threshold=bad)

    def test_weights_too_large_to_add_are_refused(self):
        with pytest.raises(QuorumError):
            HeartbeatQuorum(
                vitals_services=[
                    QuorumVitals(vitals=_vitals(f"did:web:v{i}.example.com"), weight=1e308)
                    for i in range(2)
                ],
                threshold=1,
            )

    def test_the_server_adds_weights_as_the_quorum_does(self):
        # Python's own sum of these falls short of 1.0 up to version 3.11.
        pytest.importorskip("fastapi")
        from vouch.servers.vitals.server import _session_latch

        quorum = HeartbeatQuorum(
            vitals_services=[
                QuorumVitals(vitals=_vitals(f"did:web:v{i}.example.com"), weight=0.1)
                for i in range(10)
            ],
            threshold=1.0,
        )
        session = signed_session(AGENT_DID)
        assert quorum.validate(session.build_request().to_dict()).ok
        assert _session_latch(quorum, AGENT_DID, session.session_id) is None

    def test_duplicate_vitals_dids_rejected(self):
        with pytest.raises(QuorumError):
            HeartbeatQuorum(
                vitals_services=[
                    QuorumVitals(vitals=_vitals("did:web:v1.example.com")),
                    QuorumVitals(vitals=_vitals("did:web:v1.example.com")),
                ],
                threshold=1,
            )

    def test_negative_weight_rejected(self):
        with pytest.raises(QuorumError):
            QuorumVitals(vitals=_vitals("did:web:v1.example.com"), weight=-1.0)


class TestQuorumValidation:
    def _build_2_of_3(self):
        v1 = QuorumVitals(vitals=_vitals("did:web:v1.example.com"), role=ROLE_POLICY)
        v2 = QuorumVitals(vitals=_vitals("did:web:v2.example.com"), role=ROLE_BEHAVIORAL)
        v3 = QuorumVitals(vitals=_vitals("did:web:v3.example.com"), role=ROLE_BUDGET)
        return HeartbeatQuorum(vitals_services=[v1, v2, v3], threshold=2)

    def test_three_of_three_approve(self):
        quorum = self._build_2_of_3()
        session = signed_session(AGENT_DID)
        req = session.build_request().to_dict()
        result = quorum.validate(req)
        assert result.ok is True
        assert result.votes_for == 3
        assert len(result.approving_dids) == 3
        assert result.rejections == {}

    def test_two_of_three_approve_when_one_vitals_has_canary_break(self):
        # Make the first vitals service process a prior chain that will then
        # disagree with the agent's actual chain.
        quorum = self._build_2_of_3()
        session = signed_session(AGENT_DID)

        # Seed v1 with a different agent's chain to corrupt its view.
        other_session = signed_session(AGENT_DID)
        other_session.build_request()  # advance other_session's chain
        # Now feed v1 a heartbeat from other_session under the SAME (subject, session_id)
        # by manually setting session_id (simulating a competing emitter).
        spoof_req = other_session.build_request().to_dict()
        spoof_req["session_id"] = session.session_id
        quorum.vitals_services[0].vitals.validate(spoof_req)

        # Now the legitimate agent submits its first real heartbeat.
        real_req = session.build_request().to_dict()
        result = quorum.validate(real_req)
        # v1 sees a stale interval (already saw index 1); v2 and v3 are fresh.
        # With threshold=2 and 2 fresh vitals services approving, the quorum still issues.
        assert result.ok is True
        assert result.votes_for >= 2

    def test_below_threshold_rejects(self):
        # 3-of-3 quorum
        v1 = QuorumVitals(vitals=_vitals("did:web:v1.example.com"))
        v2 = QuorumVitals(vitals=_vitals("did:web:v2.example.com"))
        v3 = QuorumVitals(vitals=_vitals("did:web:v3.example.com"))
        quorum = HeartbeatQuorum(vitals_services=[v1, v2, v3], threshold=3)

        session = signed_session(AGENT_DID)

        # Pre-poison v1 so it rejects the next request as stale.
        first_req = session.build_request().to_dict()
        v1.vitals.validate(first_req)
        # Replay it (stale interval) - v1 will reject, others have not seen it.
        result = quorum.validate(first_req)
        assert result.ok is False
        assert result.votes_for < 3
        assert "did:web:v1.example.com" in result.rejections


class TestWeightedQuorum:
    def test_weighted_vitals_counts_more(self):
        v1 = QuorumVitals(vitals=_vitals("did:web:senior.example.com"), weight=2.0)
        v2 = QuorumVitals(vitals=_vitals("did:web:junior.example.com"), weight=1.0)
        # Threshold 2 means the senior alone meets the quorum.
        quorum = HeartbeatQuorum(vitals_services=[v1, v2], threshold=2)
        session = signed_session(AGENT_DID)

        # Poison v2 so it rejects (stale interval after first observation).
        first = session.build_request().to_dict()
        v2.vitals.validate(first)
        result = quorum.validate(first)
        # v2 rejects (stale), v1 sees this for the first time and approves
        # with weight 2.0, which meets threshold=2.
        assert result.ok is True
        assert result.votes_for == 2.0


class TestTrustAggregation:
    def test_conservative_aggregation_defaults(self):
        v1 = QuorumVitals(
            vitals=_vitals(
                "did:web:v1.example.com",
                initial_trust=1.0,
                decay_lambda=0.005,
                live_pass_valid_seconds=300,
                scope=["read", "write"],
            )
        )
        v2 = QuorumVitals(
            vitals=_vitals(
                "did:web:v2.example.com",
                initial_trust=0.8,
                decay_lambda=0.01,
                live_pass_valid_seconds=120,
                scope=["read"],
            )
        )
        quorum = HeartbeatQuorum(vitals_services=[v1, v2], threshold=2)
        session = signed_session(AGENT_DID)
        result = quorum.validate(session.build_request().to_dict())

        assert result.ok is True
        cs = result.live_pass["credentialSubject"]
        assert cs["initialTrust"] == 0.8  # min
        assert cs["decayLambda"] == 0.01  # max
        assert cs["scope"] == ["read"]  # intersection
        # Validity window is the minimum of the two configured windows.
        from datetime import datetime, timezone

        valid_from = datetime.strptime(result.live_pass["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
        valid_until = datetime.strptime(
            result.live_pass["validUntil"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)
        assert (valid_until - valid_from).total_seconds() == 120

    def test_custom_aggregation_policy(self):
        # Caller wants average initial_trust instead of min.
        v1 = QuorumVitals(
            vitals=_vitals(
                "did:web:v1.example.com",
                initial_trust=1.0,
                decay_lambda=0.01,
            )
        )
        v2 = QuorumVitals(
            vitals=_vitals(
                "did:web:v2.example.com",
                initial_trust=0.6,
                decay_lambda=0.02,
            )
        )

        def avg(values):
            return sum(values) / len(values)

        policy = QuorumPolicy(
            initial_trust_aggregator=avg,
            decay_lambda_aggregator=avg,
        )
        quorum = HeartbeatQuorum(vitals_services=[v1, v2], threshold=2, policy=policy)
        session = signed_session(AGENT_DID)
        result = quorum.validate(session.build_request().to_dict())

        cs = result.live_pass["credentialSubject"]
        assert cs["initialTrust"] == pytest.approx(0.8)
        assert cs["decayLambda"] == pytest.approx(0.015)


class TestQuorumIssuerField:
    def test_issuer_lists_only_approving_vitals(self):
        v1 = QuorumVitals(vitals=_vitals("did:web:v1.example.com"))
        v2 = QuorumVitals(vitals=_vitals("did:web:v2.example.com"))
        v3 = QuorumVitals(vitals=_vitals("did:web:v3.example.com"))
        quorum = HeartbeatQuorum(vitals_services=[v1, v2, v3], threshold=2)

        session = signed_session(AGENT_DID)

        # Make v3 disagree by feeding it a stale (replayed) interval first.
        first = session.build_request().to_dict()
        v3.vitals.validate(first)
        result = quorum.validate(first)
        assert result.ok is True
        # The aggregate live pass should issuer-list only v1 and v2.
        assert result.live_pass["issuer"] == [
            "did:web:v1.example.com",
            "did:web:v2.example.com",
        ]
        assert "did:web:v3.example.com" in result.rejections


class TestEndToEndQuorum:
    def test_multiple_intervals_succeed(self):
        v1 = QuorumVitals(vitals=_vitals("did:web:v1.example.com"), role=ROLE_POLICY)
        v2 = QuorumVitals(vitals=_vitals("did:web:v2.example.com"), role=ROLE_BEHAVIORAL)
        v3 = QuorumVitals(vitals=_vitals("did:web:v3.example.com"), role=ROLE_BUDGET)
        quorum = HeartbeatQuorum(vitals_services=[v1, v2, v3], threshold=2)

        session = signed_session(AGENT_DID)
        for i in range(5):
            session.record_action(f"action_{i}".encode())
            req = session.build_request().to_dict()
            result = quorum.validate(req)
            assert result.ok, f"interval {i} failed: {result.rejections}"
            assert len(result.approving_dids) == 3  # all three approve when chain intact


class TestQuorumAuthorityEpoch:
    def test_aggregate_live_pass_never_carries_an_epoch_the_agent_reports(self):
        quorum = HeartbeatQuorum(
            vitals_services=[
                QuorumVitals(vitals=_vitals(f"did:web:e{i}.example.com")) for i in range(3)
            ],
            threshold=2,
        )
        session = signed_session(AGENT_DID, authority_epoch=7)
        result = quorum.validate(session.build_request().to_dict())
        assert result.ok, result.rejections
        assert "authorityEpoch" not in result.live_pass["credentialSubject"]

    def test_aggregate_live_pass_without_epoch_omits_it(self):
        quorum = HeartbeatQuorum(
            vitals_services=[
                QuorumVitals(vitals=_vitals(f"did:web:f{i}.example.com")) for i in range(3)
            ],
            threshold=2,
        )
        result = quorum.validate(signed_session(AGENT_DID).build_request().to_dict())
        assert result.ok
        assert "authorityEpoch" not in result.live_pass["credentialSubject"]
