"""Conformance runner: L1 through L3 must fully pass against the reference SDK."""

from vouch.tools import conformance
from vouch.tools.conformance import Status, run_conformance


def test_all_levels_pass():
    report = run_conformance()
    failures = [
        (level, r.name, r.status.value, r.detail)
        for level, results in report.results.items()
        for r in results
        if r.status is not Status.PASS
    ]
    assert not failures, f"conformance checks did not all pass: {failures}"
    assert report.achieved == "L3"


def test_each_check_passes():
    checks = [
        conformance.check_canonicalization,
        conformance.check_sign_verify,
        conformance.check_validity_window,
        conformance.check_nonce_replay,
        conformance.check_revocation,
        conformance.check_delegation_narrowing,
        conformance.check_sidecar_allow_deny,
        conformance.check_audit_trail,
        conformance.check_hybrid_pq,
        conformance.check_heartbeat,
        conformance.check_vitals_quorum,
    ]
    for check in checks:
        result = check()
        assert result.status is Status.PASS, f"{result.name}: {result.detail}"


def test_runs_outside_a_checkout(monkeypatch, tmp_path):
    from pathlib import Path

    monkeypatch.delenv("VOUCH_TEST_VECTORS", raising=False)
    monkeypatch.setattr(conformance, "VECTORS_DIR", Path(tmp_path / "missing"))
    result = conformance.check_canonicalization()
    assert result.status is Status.PASS
    assert conformance._jcs_vectors_path() == conformance.PACKAGED_JCS_VECTORS


def test_vectors_folder_can_be_named(monkeypatch, tmp_path):
    from pathlib import Path

    (tmp_path / "jcs").mkdir()
    target = tmp_path / "jcs" / "vectors.json"
    target.write_text(conformance.PACKAGED_JCS_VECTORS.read_text(encoding="utf-8"))
    monkeypatch.setenv("VOUCH_TEST_VECTORS", str(tmp_path))
    monkeypatch.setattr(conformance, "VECTORS_DIR", Path(tmp_path / "missing"))
    assert conformance._jcs_vectors_path() == target


def test_packaged_jcs_vectors_match_the_shared_vectors():
    shared = conformance.VECTORS_DIR / "jcs" / "vectors.json"
    assert shared.read_bytes() == conformance.PACKAGED_JCS_VECTORS.read_bytes()


def test_replay_check_fails_for_a_verifier_without_replay_protection(monkeypatch):
    real = conformance.Verifier.verify

    def forgetful(credential, *args, **kwargs):
        # Replay protection is on by default, so "forgetful" turns it off.
        kwargs["replay_store"] = False
        return real(credential, *args, **kwargs)

    monkeypatch.setattr(conformance.Verifier, "verify", staticmethod(forgetful))
    assert conformance.check_nonce_replay().status is Status.FAIL


def test_revocation_check_fails_for_a_verifier_that_skips_status(monkeypatch):
    real = conformance.Verifier.verify

    def blind(credential, *args, **kwargs):
        kwargs["check_status"] = False
        return real(credential, *args, **kwargs)

    monkeypatch.setattr(conformance.Verifier, "verify", staticmethod(blind))
    assert conformance.check_revocation().status is Status.FAIL


def test_validity_check_fails_for_a_verifier_that_ignores_valid_from(monkeypatch):
    real = conformance.Verifier.verify

    def no_future(credential, *args, **kwargs):
        cred = dict(credential)
        if cred.get("validFrom", "") > conformance.datetime.now(conformance.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ):
            return True, None
        return real(cred, *args, **kwargs)

    monkeypatch.setattr(conformance.Verifier, "verify", staticmethod(no_future))
    assert conformance.check_validity_window().status is Status.FAIL


def test_the_guard_check_records_nothing_where_it_runs(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert conformance.check_sidecar_allow_deny().status is Status.PASS
    assert list(tmp_path.iterdir()) == []
