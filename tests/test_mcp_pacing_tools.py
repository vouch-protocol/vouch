"""The MCP signer server's three pacing tools.

Each tool is driven the way a client's call reaches it, against records built
with the Python reference and signed by throwaway keys. Each gets a good case,
a wrong key, a tampered record, text that is not JSON and a non-object.
"""

import json

import pytest

from vouch import Signer, generate_identity
from vouch.crypto.multikey import encode_ed25519_public
from vouch.profiles.pacing import fuse, oversight, redline


pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK (Python 3.10 or later)")

LOG_ROOT = "uLogRootAAAA"
REGISTRATION = "uRegistrationBBBB"
# A short wait, so the hash chain is quick to build and redo.
FAST = {"baseSteps": 1000, "stepsPerUnit": 500.0, "exponent": 1.5, "maxSteps": 100_000_000}


@pytest.fixture(autouse=True)
def _own_server_state(monkeypatch, tmp_path):
    """No identity, policy or state from this machine reaches the tools."""
    from vouch.servers import mcp_signer

    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_POLICY", "VOUCH_GRANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    monkeypatch.setattr(mcp_signer, "_STATE_DIR", None)
    mcp_signer._use_policy(None)
    yield
    mcp_signer._use_policy(None)


@pytest.fixture()
def server():
    from vouch.servers import mcp_signer

    return mcp_signer


def _operator():
    pair = generate_identity("operator.example.com")
    return Signer(private_key=pair.private_key_jwk, did=pair.did), pair


@pytest.fixture()
def operator():
    return _operator()


def _multikey(pair):
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(pair.public_key_jwk)
    return encode_ed25519_public(key.public_bytes_raw())


def _advancement(signer):
    return fuse.advancement_credential(
        signer,
        step_id="step-1",
        increment=1.0,
        reference_point=2.0,
        measurement=3.0,
        log_root=LOG_ROOT,
        registration_digest=REGISTRATION,
        parameters=FAST,
    )


def _threshold(signer):
    commitment = redline.commit_policy(
        [
            redline.Threshold("autonomy", "eval/autonomy", redline.OP_AT_LEAST, 0.5, "halt"),
            redline.Threshold("cyber", "eval/cyber", redline.OP_ABOVE, 0.9, "review"),
        ]
    )
    return redline.open_threshold(commitment, "autonomy"), redline.publish_policy(
        signer, commitment
    )


def _authorization(signer):
    reviewer, pair = _operator()
    receipt = oversight.oversight_receipt(
        reviewer,
        work_class=next(iter(oversight.DEFAULT_CLASS_WEIGHTS)),
        measure=1000.0,
        period="2026-Q4",
        artifact_digests=["uArtifact"],
        nonce="receipt-1",
    )
    ledger = oversight.NonceLedger()
    total = oversight.accumulate(
        [receipt],
        step_artifacts=["uArtifact"],
        period="2026-Q4",
        public_keys={pair.did: pair.public_key_jwk},
        ledger=ledger,
    )
    return oversight.authorize_step(
        signer,
        step_id="step-1",
        compute_measure=10.0,
        accumulation=total,
        ratio=2.0,
        ledger=ledger,
    )


def _tampered(record, field, value):
    changed = json.loads(json.dumps(record))
    changed["credentialSubject"][field] = value
    return json.dumps(changed)


# --- pacing_check_advancement ----------------------------------------------


def test_advancement_allows_a_record_that_waited(server, operator):
    signer, pair = operator
    record = json.dumps(_advancement(signer))
    for key in (pair.public_key_jwk, _multikey(pair)):
        said = server.pacing_check_advancement(record, key, LOG_ROOT, REGISTRATION, 1.0)
        assert said.startswith("ALLOW:"), said


def test_advancement_refuses(server, operator):
    signer, pair = operator
    record = _advancement(signer)
    text, key = json.dumps(record), pair.public_key_jwk
    check = server.pacing_check_advancement

    wrong_key = _operator()[1].public_key_jwk
    assert check(text, wrong_key, LOG_ROOT, REGISTRATION).startswith("DENY: invalid_proof")
    changed = _tampered(record, "increment", 0.1)
    assert check(changed, key, LOG_ROOT, REGISTRATION).startswith("DENY: invalid_proof")
    assert check(text, key, "uOtherRoot", REGISTRATION).startswith("DENY: seed_mismatch")
    for expected in (5.0, float("nan")):
        said = check(text, key, LOG_ROOT, REGISTRATION, expected)
        assert said.startswith("DENY: increment_mismatch"), said
    assert check("{not json", key, LOG_ROOT, REGISTRATION).startswith("Error:")
    for other in ("[]", "1", '"x"', "null"):
        assert check(other, key, LOG_ROOT, REGISTRATION).startswith("DENY:")


def test_advancement_refuses_a_wait_longer_than_the_tool_redoes(server, operator):
    """A record that asks for a very long chain is refused before any hashing."""
    signer, pair = operator
    record = _advancement(signer)
    steps = record["credentialSubject"]["requiredSteps"]
    text, key = json.dumps(record), pair.public_key_jwk
    said = server.pacing_check_advancement(text, key, LOG_ROOT, REGISTRATION, max_steps=steps - 1)
    assert said.startswith("DENY:") and "limit" in said, said
    said = server.pacing_check_advancement(text, key, LOG_ROOT, REGISTRATION, max_steps=steps)
    assert said.startswith("ALLOW:"), said
    assert server.PACING_TOOL_MAX_STEPS < fuse.DEFAULT_PARAMETERS["maxSteps"]


# --- pacing_verify_threshold -----------------------------------------------


def test_threshold_opens_against_its_commitment(server, operator):
    signer, pair = operator
    reveal, policy = _threshold(signer)
    said = server.pacing_verify_threshold(
        json.dumps(reveal), json.dumps(policy), pair.public_key_jwk
    )
    assert said.startswith("VALID:"), said
    for part in ('"autonomy"', '">="', "0.5", '"halt"'):
        assert part.strip('"') in said
    assert "cyber" not in said


def test_threshold_refuses(server, operator):
    signer, pair = operator
    reveal, policy = _threshold(signer)
    opened, committed, key = json.dumps(reveal), json.dumps(policy), pair.public_key_jwk
    check = server.pacing_verify_threshold

    wrong_key = _operator()[1].public_key_jwk
    assert check(opened, committed, wrong_key).startswith("INVALID: invalid_proof")
    changed_policy = _tampered(policy, "cardinality", 1)
    assert check(opened, changed_policy, key).startswith("INVALID: invalid_proof")
    changed_reveal = dict(reveal, threshold=dict(reveal["threshold"], value=0.99))
    assert check(json.dumps(changed_reveal), committed, key).startswith("INVALID:")
    assert check("{not json", committed, key).startswith("Error:")
    assert check(opened, "{not json", key).startswith("Error:")
    for other in ("[]", "1", '"x"', "null"):
        assert check(other, committed, key).startswith("INVALID:")
        assert check(opened, other, key).startswith("INVALID:")


# --- pacing_verify_oversight -----------------------------------------------


def test_oversight_verifies_an_authorization(server, operator):
    signer, pair = operator
    record = json.dumps(_authorization(signer))
    said = server.pacing_verify_oversight(record, pair.public_key_jwk, 2.0)
    assert said.startswith("VALID:"), said
    assert "required ratio 2.0" in said and "compute measure 10.0" in said


def test_oversight_refuses(server, operator):
    signer, pair = operator
    record = _authorization(signer)
    text, key = json.dumps(record), pair.public_key_jwk
    check = server.pacing_verify_oversight

    assert check(text, _operator()[1].public_key_jwk).startswith("INVALID: invalid_proof")
    assert check(_tampered(record, "computeMeasure", 1.0), key).startswith("INVALID: invalid_proof")
    for expected in (3.0, float("nan"), float("inf"), -1.0):
        assert check(text, key, expected).startswith("INVALID:")
    assert check("{not json", key).startswith("Error:")
    for other in ("[]", "1", '"x"', "null"):
        assert check(other, key).startswith("INVALID:")


@pytest.mark.parametrize("field", ["oversightMeasure", "computeMeasure", "requiredRatio"])
def test_oversight_refuses_a_figure_that_is_not_a_number(server, operator, field):
    """A signed "nan" compares false with everything, so it must not pass."""
    from vouch.profiles.pacing._common import base_credential

    signer, pair = operator
    subject = dict(_authorization(signer)["credentialSubject"], **{field: "nan"})
    record = base_credential(signer, oversight.AUTHORIZATION_TYPE, subject)
    said = server.pacing_verify_oversight(json.dumps(record), pair.public_key_jwk, 2.0)
    assert said.startswith("INVALID:"), said


def test_oversight_gives_the_reference_verdict_on_every_vector():
    """The tool and the shared vectors (so every SDK) agree on each record."""
    from pathlib import Path

    from vouch.servers import mcp_signer

    path = Path(__file__).resolve().parent.parent / "test-vectors/pacing/oversight.json"
    cases = [
        case
        for case in json.loads(path.read_text())["cases"]
        if case["name"].startswith("verifyAuthorization:")
        and isinstance(case["request"]["authorization"], dict)
    ]
    assert len(cases) > 20
    for case in cases:
        request = case["request"]
        said = mcp_signer.pacing_verify_oversight(
            json.dumps(request["authorization"]),
            request["publicKey"],
            request.get("expectedRatio"),
        )
        holds = case["answer"]["reasons"] == []
        assert said.startswith("VALID:") == holds, (case["name"], said)


def test_the_tools_answer_through_the_server(server, operator):
    """A record given as a JSON object, not as text, is read the same way."""
    import asyncio

    signer, pair = operator
    said = str(
        asyncio.run(
            server.mcp.call_tool(
                "pacing_verify_oversight",
                {
                    "authorization_json": _authorization(signer),
                    "operator_public_key": json.loads(pair.public_key_jwk),
                },
            )
        )
    )
    assert "VALID:" in said and "INVALID" not in said
