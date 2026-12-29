"""
Unit tests for Behavioral Attestation digest builder (Specification §11.3).
"""

import pytest

from vouch.heartbeat.behavioral import (
    BehavioralAttestationError,
    BehavioralCollector,
    DEFAULT_MAX_RESOURCES,
    validate_behavioral_digest,
)


class TestDefaultCollector:
    def test_empty_collector_digest(self):
        c = BehavioralCollector()
        d = c.digest()
        assert d == {
            "apiCalls": 0,
            "tokensConsumed": 0,
            "resourcesAccessed": [],
        }

    def test_record_api_call_increments_counter(self):
        c = BehavioralCollector()
        c.record_api_call("https://api.example.com/orders", tokens=100)
        c.record_api_call("https://api.example.com/users", tokens=50)
        d = c.digest()
        assert d["apiCalls"] == 2
        assert d["tokensConsumed"] == 150

    def test_resource_access_dedup(self):
        c = BehavioralCollector()
        c.record_resource_access("order:1")
        c.record_resource_access("order:1")
        c.record_resource_access("order:2")
        d = c.digest()
        assert sorted(d["resourcesAccessed"]) == ["order:1", "order:2"]

    def test_record_api_call_with_resource(self):
        c = BehavioralCollector()
        c.record_api_call("https://api.example.com/orders/42", resource="order:42", tokens=10)
        d = c.digest()
        assert d["resourcesAccessed"] == ["order:42"]
        assert d["apiCalls"] == 1

    def test_reset_clears_state(self):
        c = BehavioralCollector()
        c.record_api_call("/x", tokens=5)
        c.record_resource_access("r:1")
        c.reset()
        d = c.digest()
        assert d == {
            "apiCalls": 0,
            "tokensConsumed": 0,
            "resourcesAccessed": [],
        }


class TestLastCallAt:
    def test_a_call_sets_the_time_of_the_last_call(self):
        from unittest import mock

        c = BehavioralCollector()
        with mock.patch("vouch.heartbeat.behavioral._now_ns", return_value=1_767_225_600 * 10**9):
            c.record_api_call("/x", tokens=1)
        with mock.patch(
            "vouch.heartbeat.behavioral._now_ns", return_value=1_767_225_661 * 10**9 + 999
        ):
            c.record_api_call("/y", tokens=1)
        assert c.digest()["lastCallAt"] == "2026-01-01T00:01:01Z"
        c.reset()
        assert "lastCallAt" not in c.digest()

    def test_tokens_or_resources_alone_set_no_time(self):
        c = BehavioralCollector()
        c.record_tokens(5)
        c.record_resource_access("r:1")
        assert "lastCallAt" not in c.digest()

    def test_the_collector_takes_no_drift(self):
        c = BehavioralCollector()
        with pytest.raises(TypeError):
            c.record_api_call("/x", drift=0.5)  # type: ignore[call-arg]
        assert not hasattr(c, "record_drift_sample")
        with pytest.raises(TypeError):
            BehavioralCollector(intent_drift_scorer=max)  # type: ignore[call-arg]


class TestResourceCap:
    def test_resources_capped_at_max(self):
        c = BehavioralCollector(max_resources=4)
        for i in range(10):
            c.record_resource_access(f"r:{i}")
        d = c.digest()
        assert len(d["resourcesAccessed"]) == 4
        # The cap preserves the FIRST distinct resources seen, not last.
        assert d["resourcesAccessed"] == ["r:0", "r:1", "r:2", "r:3"]

    def test_default_cap(self):
        c = BehavioralCollector()
        for i in range(DEFAULT_MAX_RESOURCES + 10):
            c.record_resource_access(f"r:{i}")
        d = c.digest()
        assert len(d["resourcesAccessed"]) == DEFAULT_MAX_RESOURCES


class TestValidation:
    def test_validate_accepts_well_formed_digest(self):
        validate_behavioral_digest(
            {
                "apiCalls": 10,
                "tokensConsumed": 500,
                "resourcesAccessed": ["r:1"],
                "lastCallAt": "2026-01-01T00:00:00Z",
            }
        )  # should not raise

    def test_validate_rejects_missing_field(self):
        with pytest.raises(BehavioralAttestationError):
            validate_behavioral_digest(
                {
                    "apiCalls": 10,
                    "tokensConsumed": 500,
                    # resourcesAccessed missing
                }
            )

    def test_validate_rejects_negative_counter(self):
        with pytest.raises(BehavioralAttestationError):
            validate_behavioral_digest(
                {
                    "apiCalls": -1,
                    "tokensConsumed": 0,
                    "resourcesAccessed": [],
                }
            )

    def test_validate_refuses_the_old_drift_score(self):
        # Facts only: a digest that still carries a drift score is refused,
        # whatever its value.
        for score in (0.0, 0.5, 1.0):
            with pytest.raises(BehavioralAttestationError, match="intentDriftScore"):
                validate_behavioral_digest(
                    {
                        "apiCalls": 0,
                        "tokensConsumed": 0,
                        "resourcesAccessed": [],
                        "intentDriftScore": score,
                    }
                )

    def test_validate_refuses_any_unknown_member(self):
        with pytest.raises(BehavioralAttestationError, match="digest.extra is not a digest member"):
            validate_behavioral_digest(
                {"apiCalls": 0, "tokensConsumed": 0, "resourcesAccessed": [], "extra": 1}
            )

    def test_validate_refuses_a_bad_last_call_time(self):
        for bad in (1, "2026-01-01 00:00:00", "", True):
            with pytest.raises(BehavioralAttestationError, match="lastCallAt"):
                validate_behavioral_digest(
                    {"apiCalls": 0, "tokensConsumed": 0, "resourcesAccessed": [], "lastCallAt": bad}
                )

    def test_validate_rejects_non_string_resource(self):
        with pytest.raises(BehavioralAttestationError):
            validate_behavioral_digest(
                {
                    "apiCalls": 0,
                    "tokensConsumed": 0,
                    "resourcesAccessed": ["r:1", 42],
                }
            )


class TestSampleSnapshot:
    def test_snapshot_returns_samples(self):
        c = BehavioralCollector()
        c.record_api_call("/x", tokens=10, resource="r:1")
        c.record_api_call("/y", tokens=20)
        samples = c.snapshot_samples()
        assert len(samples) == 2
        assert samples[0].api_call == "/x"
        assert samples[0].tokens == 10
        assert samples[0].resource == "r:1"
        assert samples[1].api_call == "/y"


# ---- Wave 2 hardening -------------------------------------------------------
def test_l3_truncation_is_flagged_and_validate_caps_the_list():
    import pytest

    from vouch.heartbeat.behavioral import (
        DEFAULT_MAX_RESOURCES,
        BehavioralAttestationError,
        BehavioralCollector,
        validate_behavioral_digest,
    )

    c = BehavioralCollector()
    for i in range(DEFAULT_MAX_RESOURCES + 10):
        c.record_resource_access(f"r:{i}")
    d = c.digest()
    assert len(d["resourcesAccessed"]) == DEFAULT_MAX_RESOURCES
    assert d["resourcesTruncated"] is True
    assert d["resourcesTotal"] == DEFAULT_MAX_RESOURCES + 10
    validate_behavioral_digest(d)

    small = BehavioralCollector()
    small.record_resource_access("a")
    sd = small.digest()
    assert "resourcesTruncated" not in sd and "resourcesTotal" not in sd
    validate_behavioral_digest(sd)

    big = dict(d, resourcesAccessed=[f"r:{i}" for i in range(DEFAULT_MAX_RESOURCES + 1)])
    with pytest.raises(BehavioralAttestationError):
        validate_behavioral_digest(big)
    # an operator who raised max_resources says so explicitly
    validate_behavioral_digest(
        dict(big, resourcesTotal=DEFAULT_MAX_RESOURCES + 1, resourcesTruncated=False),
        max_resources=DEFAULT_MAX_RESOURCES + 1,
    )
    # a digest that hides truncation is refused
    lying = dict(d, resourcesTruncated=False)
    with pytest.raises(BehavioralAttestationError):
        validate_behavioral_digest(lying)
    with pytest.raises(BehavioralAttestationError):
        validate_behavioral_digest(dict(d, resourcesTotal=3))
    with pytest.raises(BehavioralAttestationError):
        validate_behavioral_digest(dict(d, apiCalls=True))


def test_tokens_stay_below_2_to_the_53():
    """A count the vitals service would refuse is refused when it is recorded."""
    c = BehavioralCollector()
    c.record_tokens(2**53 - 1)
    with pytest.raises(BehavioralAttestationError, match=r"below 2\^53"):
        c.record_tokens(1)
    with pytest.raises(BehavioralAttestationError, match=r"below 2\^53"):
        c.record_api_call("https://api.example.com/orders", tokens=1, resource="urn:x")
    digest = c.digest()
    assert digest["tokensConsumed"] == 2**53 - 1
    assert digest["apiCalls"] == 0
    assert digest["resourcesAccessed"] == []
