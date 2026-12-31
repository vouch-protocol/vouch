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


def _operator(domain="operator.example.com"):
    pair = generate_identity(domain)
    return Signer.from_keypair(pair), pair


@pytest.fixture()
def operator():
    return _operator()


def _multikey(pair):
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(pair.public_key_jwk)
    return encode_ed25519_public(key.public_bytes_raw())


def _advancement(signer, **options):
    return fuse.advancement_credential(
        signer,
        step_id="step-1",
        increment=1.0,
        reference_point=2.0,
        measurement=3.0,
        log_root=LOG_ROOT,
        registration_digest=REGISTRATION,
        parameters=FAST,
        **options,
    )


def _threshold(signer, **options):
    commitment = redline.commit_policy(
        [
            redline.Threshold("autonomy", "eval/autonomy", redline.OP_AT_LEAST, 0.5, "halt"),
            redline.Threshold("cyber", "eval/cyber", redline.OP_ABOVE, 0.9, "review"),
        ]
    )
    return redline.open_threshold(commitment, "autonomy"), redline.publish_policy(
        signer, commitment, **options
    )


def _reviewed(signer, step_id="step-1", stated=None):
    """An authorization, and the arguments that show the review behind it.
    ``stated`` is what the authorization says in place of its own figures."""
    reviewer, pair = _operator("reviewer.example.com")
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
    record = oversight.authorize_step(
        signer,
        step_id=step_id,
        compute_measure=10.0,
        accumulation=total,
        ratio=2.0,
        ledger=ledger,
    )
    if stated is not None:
        record = _signed(signer, dict(record["credentialSubject"], **stated))
    return record, {
        "receipts_json": json.dumps([receipt]),
        "reviewer_public_keys": json.dumps({pair.did: pair.public_key_jwk}),
        "step_artifacts": ["uArtifact"],
        "period": "2026-Q4",
    }


def _signed(signer, subject):
    from vouch.profiles.pacing._common import base_credential

    return base_credential(signer, oversight.AUTHORIZATION_TYPE, subject)


def _authorization(signer):
    return _reviewed(signer)[0]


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


def test_the_operator_sets_the_longest_wait_the_tool_redoes(server, operator, monkeypatch):
    """A longer chain is refused before any hashing, and no caller raises the limit."""
    import inspect
    import time

    signer, pair = operator
    record = _advancement(signer)
    steps = record["credentialSubject"]["requiredSteps"]
    text, key = json.dumps(record), pair.public_key_jwk
    check = server.pacing_check_advancement
    monkeypatch.setenv("VOUCH_MCP_PACING_MAX_STEPS", str(steps - 1))
    said = check(text, key, LOG_ROOT, REGISTRATION)
    assert said.startswith("DENY:") and "limit" in said, said
    monkeypatch.setenv("VOUCH_MCP_PACING_MAX_STEPS", str(steps))
    assert check(text, key, LOG_ROOT, REGISTRATION).startswith("ALLOW:")
    for unreadable in ("0", "-5", "many", "1e9", "1.5"):
        monkeypatch.setenv("VOUCH_MCP_PACING_MAX_STEPS", unreadable)
        said = check(text, key, LOG_ROOT, REGISTRATION)
        assert said.startswith("Error") and "VOUCH_MCP_PACING_MAX_STEPS" in said, said
    monkeypatch.delenv("VOUCH_MCP_PACING_MAX_STEPS")
    assert not [name for name in inspect.signature(check).parameters if "max" in name]
    longest = server.PACING_MAX_STEPS
    chain = fuse.CheckpointedHashChain()
    proof = chain.evaluate(b"seed", longest)
    started = time.perf_counter()
    assert chain.verify(b"seed", longest, proof)
    assert time.perf_counter() - started < 5  # about 0.2 s on a laptop


def test_advancement_is_held_to_the_agreed_parameters(server, operator):
    signer, pair = operator
    agreed = dict(FAST, baseSteps=2000)
    record = fuse.advancement_credential(
        signer,
        step_id="step-1",
        increment=1.0,
        reference_point=2.0,
        measurement=3.0,
        log_root=LOG_ROOT,
        registration_digest=REGISTRATION,
        parameters=agreed,
    )
    given = (json.dumps(record), pair.public_key_jwk, LOG_ROOT, REGISTRATION)
    check = server.pacing_check_advancement
    assert check(*given, parameters=json.dumps(agreed)).startswith("ALLOW:")
    assert check(*given, parameters='{"baseSteps": 2000}').startswith("ALLOW:")
    assert "delay_parameters_mismatch" in check(*given)
    longer = json.dumps(dict(agreed, baseSteps=3000))
    assert "delay_parameters_mismatch" in check(*given, parameters=longer)
    assert check(*given, parameters="{not json").startswith("Error:")
    for other in ("[]", "1", "null"):
        assert not check(*given, parameters=other).startswith("ALLOW:")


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


def test_oversight_adds_the_reviews_up_again(server, operator):
    signer, pair = operator
    record, reviews = _reviewed(signer)
    said = server.pacing_verify_oversight(json.dumps(record), pair.public_key_jwk, 2.0, **reviews)
    assert said.startswith("VALID:"), said
    for part in ('"step-1"', "1 signed review", "1000.0", "ratio 2.0", "compute measure 10.0"):
        assert part in said, (part, said)


def test_oversight_needs_the_reviews_or_says_they_were_not_checked(server, operator):
    signer, pair = operator
    record, reviews = _reviewed(signer, stated={"receipts": [], "oversightMeasure": 1e6})
    text, key = json.dumps(record), pair.public_key_jwk
    check = server.pacing_verify_oversight
    said = check(text, key, 2.0)
    assert said.startswith("INVALID:") and "operator_figures_only" in said, said
    for name in reviews:
        said = check(text, key, 2.0, **dict(reviews, **{name: None}))
        assert said.startswith("INVALID:") and name in said, said
    said = check(text, key, 2.0, operator_figures_only=True)
    assert said.startswith("VALID for the operator's own figures only"), said
    assert "not checked" in said
    assert check(text, key, operator_figures_only=True, **reviews).startswith("INVALID:")
    # No receipt is named, so none backs the figure.
    assert check(text, key, 2.0, **reviews).startswith("INVALID:")


@pytest.mark.parametrize(
    "stated, why",
    [
        ({"oversightMeasure": 1e6}, "add up to 1000.0"),
        ({"computeMeasure": 501.0, "oversightMeasure": 1002.0}, "oversight_ratio_not_met"),
        ({"receipts": ["receipt-1", "receipt-2"]}, '"receipt-2" is named but was not given'),
        ({"receipts": ["receipt-1", 2]}, "does not list its receipts"),
        ({"receipts": "receipt-1"}, "does not list its receipts"),
    ],
)
def test_oversight_refuses_figures_the_reviews_do_not_back(server, operator, stated, why):
    signer, pair = operator
    record, reviews = _reviewed(signer, stated=stated)
    check = server.pacing_verify_oversight
    said = check(json.dumps(record), pair.public_key_jwk, 2.0, **reviews)
    assert said.startswith("INVALID:") and why in said, said


def test_oversight_refuses_a_review_that_does_not_count(server, operator):
    signer, pair = operator
    record, reviews = _reviewed(signer)
    receipt = json.loads(reviews["receipts_json"])[0]
    reviewer = receipt["issuer"]
    other_key = json.dumps({reviewer: _operator()[1].public_key_jwk})
    for changed, why in (
        ({"receipts_json": f"[{_tampered(receipt, 'measure', 5000.0)}]"}, "invalid_proof"),
        ({"receipts_json": json.dumps([receipt, receipt])}, "receipt"),
        ({"receipts_json": "[]"}, "was not given"),
        ({"receipts_json": "[1]"}, "signed record"),
        ({"receipts_json": "{}"}, "receipts_json"),
        ({"reviewer_public_keys": "{}"}, "no key was given"),
        ({"reviewer_public_keys": "[]"}, "reviewer_public_keys"),
        ({"reviewer_public_keys": other_key}, "invalid_proof"),
        ({"step_artifacts": ["uAnother"]}, "does not count"),
        ({"period": "2026-Q3"}, "does not count"),
        ({"reviewer_mldsa_public_keys": "[]"}, "reviewer_mldsa_public_keys"),
    ):
        said = server.pacing_verify_oversight(
            json.dumps(record), pair.public_key_jwk, 2.0, **dict(reviews, **changed)
        )
        assert said.startswith("INVALID:") and why in said, (changed, said)
    unreadable = dict(reviews, receipts_json="{not json")
    said = server.pacing_verify_oversight(json.dumps(record), pair.public_key_jwk, **unreadable)
    assert said.startswith("Error:")


def test_oversight_is_for_the_step_that_was_asked_about(server, operator):
    signer, pair = operator
    record, reviews = _reviewed(signer, step_id="step-7")
    for given in (reviews, {"operator_figures_only": True}):
        check = server.pacing_verify_oversight
        said = check(json.dumps(record), pair.public_key_jwk, 2.0, "step-7", **given)
        assert said.startswith("VALID") and '"step-7"' in said, said
        said = check(json.dumps(record), pair.public_key_jwk, 2.0, "step-8", **given)
        assert said.startswith("INVALID: wrong_step") and '"step-7"' in said, said


def test_oversight_refuses(server, operator):
    signer, pair = operator
    record, reviews = _reviewed(signer)
    text, key = json.dumps(record), pair.public_key_jwk

    def check(text, key, expected=None):
        return server.pacing_verify_oversight(text, key, expected, **reviews)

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
    signer, pair = operator
    record, reviews = _reviewed(signer, stated={field: "nan"})
    for given in (reviews, {"operator_figures_only": True}):
        said = server.pacing_verify_oversight(json.dumps(record), pair.public_key_jwk, 2.0, **given)
        assert said.startswith("INVALID:"), said


@pytest.mark.parametrize("field", ["oversightMeasure", "computeMeasure", "requiredRatio"])
def test_oversight_refuses_a_figure_that_is_left_out(server, operator, field):
    signer, pair = operator
    record, reviews = _reviewed(signer)
    subject = {k: v for k, v in record["credentialSubject"].items() if k != field}
    text = json.dumps(_signed(signer, subject))
    for given in (reviews, {"operator_figures_only": True}):
        said = server.pacing_verify_oversight(text, pair.public_key_jwk, **given)
        assert said.startswith("INVALID: oversight_ratio_not_met"), said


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
            request.get("expectedStep"),
            operator_figures_only=True,
        )
        holds = case.get("answer") == {"reasons": []}
        assert said.startswith("VALID") == holds, (case["name"], said)


def test_the_tools_answer_through_the_server(server, operator):
    """A record given as a JSON object, not as text, is read the same way."""
    import asyncio

    signer, pair = operator
    record, reviews = _reviewed(signer)
    keys = json.loads(reviews["reviewer_public_keys"])
    said = str(
        asyncio.run(
            server.mcp.call_tool(
                "pacing_verify_oversight",
                {
                    "authorization_json": record,
                    "operator_public_key": json.loads(pair.public_key_jwk),
                    "receipts_json": json.loads(reviews["receipts_json"]),
                    "reviewer_public_keys": {did: json.loads(key) for did, key in keys.items()},
                    "step_artifacts": reviews["step_artifacts"],
                    "period": reviews["period"],
                },
            )
        )
    )
    assert "VALID:" in said and "INVALID" not in said


# --- the two signatures, with the server's real default ---------------------


ONE_SIGNATURE = "Only one signature (Ed25519)"


@pytest.mark.post_quantum_default
def test_the_tools_say_when_one_signature_was_checked(server, operator):
    signer, pair = operator
    key = pair.public_key_jwk
    reveal, policy = _threshold(signer)
    authorization, reviews = _reviewed(signer)
    advancement = json.dumps(_advancement(signer))

    def answers():
        yield server.pacing_check_advancement(advancement, key, LOG_ROOT, REGISTRATION)
        yield server.pacing_verify_threshold(json.dumps(reveal), json.dumps(policy), key)
        text = json.dumps(authorization)
        yield server.pacing_verify_oversight(text, key, 2.0, **reviews)
        yield server.pacing_verify_oversight(text, key, 2.0, operator_figures_only=True)

    for said in answers():
        assert said.startswith(("ALLOW:", "VALID")) and ONE_SIGNATURE in said, said
    # A policy that says so asks for two, or takes one.
    server._use_policy({"version": 1, "credential": {"requirePostQuantum": True}})
    for said in answers():
        assert said.startswith(("DENY:", "INVALID:")) and "post-quantum proof" in said, said
    server._use_policy({"version": 1, "credential": {"requirePostQuantum": False}})
    for said in answers():
        assert said.startswith(("ALLOW:", "VALID")) and ONE_SIGNATURE not in said, said
    server._use_policy({"version": 1, "credential": {"requireSuites": ["mldsa44-jcs-2024"]}})
    for said in answers():
        assert said.startswith(("DENY:", "INVALID:")), said


@pytest.mark.post_quantum_default
def test_the_tools_say_which_key_two_signatures_need(server, operator):
    signer, pair = operator
    reveal, policy = _threshold(signer, post_quantum=True)
    said = server.pacing_verify_threshold(
        json.dumps(reveal), json.dumps(policy), pair.public_key_jwk
    )
    assert said.startswith("INVALID: mldsa_key_missing") and "ML-DSA key" in said, said


def _mldsa(signer):
    return signer.public_key_mldsa_multikey()


@pytest.mark.post_quantum_default
def test_the_tools_take_records_with_both_signatures(server, operator):
    signer, pair = operator
    key, mldsa = pair.public_key_jwk, _mldsa(signer)
    reviewer, reviewer_pair = _operator("reviewer.example.com")
    receipt = oversight.oversight_receipt(
        reviewer,
        work_class=next(iter(oversight.DEFAULT_CLASS_WEIGHTS)),
        measure=1000.0,
        period="2026-Q4",
        artifact_digests=["uArtifact"],
        nonce="receipt-1",
        post_quantum=True,
    )
    ledger = oversight.NonceLedger()
    total = oversight.accumulate(
        [receipt],
        step_artifacts=["uArtifact"],
        period="2026-Q4",
        public_keys={reviewer_pair.did: reviewer_pair.public_key_jwk},
        mldsa_keys={reviewer_pair.did: _mldsa(reviewer)},
        ledger=ledger,
    )
    authorization = oversight.authorize_step(
        signer,
        step_id="step-1",
        compute_measure=10.0,
        accumulation=total,
        ratio=2.0,
        ledger=ledger,
        post_quantum=True,
    )
    reviews = {
        "receipts_json": json.dumps([receipt]),
        "reviewer_public_keys": json.dumps({reviewer_pair.did: reviewer_pair.public_key_jwk}),
        "step_artifacts": ["uArtifact"],
        "period": "2026-Q4",
    }
    reveal, policy = _threshold(signer, post_quantum=True)
    advancement = _advancement(signer, post_quantum=True)
    reviewer_mldsa = json.dumps({reviewer_pair.did: _mldsa(reviewer)})

    def advance(record, mldsa):
        return server.pacing_check_advancement(
            json.dumps(record), key, LOG_ROOT, REGISTRATION, operator_mldsa_public_key=mldsa
        )

    def threshold(record, mldsa):
        return server.pacing_verify_threshold(
            json.dumps(reveal), json.dumps(record), key, operator_mldsa_public_key=mldsa
        )

    def reviewed(record, mldsa, **changed):
        given = dict(reviews, reviewer_mldsa_public_keys=reviewer_mldsa, **changed)
        return server.pacing_verify_oversight(
            json.dumps(record), key, 2.0, operator_mldsa_public_key=mldsa, **given
        )

    another = _mldsa(_operator()[0])
    for check, record in (
        (advance, advancement),
        (threshold, policy),
        (reviewed, authorization),
    ):
        assert isinstance(record["proof"], list) and len(record["proof"]) == 2
        said = check(record, mldsa)
        assert said.startswith(("ALLOW:", "VALID:")) and ONE_SIGNATURE not in said, said
        for proof in (record["proof"][0], record["proof"][1], record["proof"][:1]):
            said = check(dict(record, proof=proof), mldsa)
            assert said.startswith(("DENY:", "INVALID:")), said
        for wrong in (another, None):
            said = check(record, wrong)
            assert said.startswith(("DENY:", "INVALID:")), said
        # The operator pins both keys, so a caller need not give the second one.
        server._use_policy(
            {
                "version": 1,
                "trust": {"keys": {pair.did: {"ed25519": _multikey(pair), "mldsa": mldsa}}},
            }
        )
        assert check(record, another).startswith(("DENY:", "INVALID:"))
        said = check(record, None)
        server._use_policy(None)
        if check is not reviewed:  # the policy above does not pin the reviewer
            assert said.startswith(("ALLOW:", "VALID:")), said

    # A review needs both signatures too.
    alone = dict(receipt, proof=receipt["proof"][0])
    said = reviewed(authorization, mldsa, receipts_json=json.dumps([alone]))
    assert said.startswith("INVALID:") and "post_quantum_required" in said, said
