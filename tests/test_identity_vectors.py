"""The Python reference against the shared identity vectors it made:
test-vectors/identity-file, identity-sign and verify-steps. Python gives the
stored answers, and the rules their READMEs state hold for every case."""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import re
from pathlib import Path
from typing import Any, Dict

import pytest

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors"


def _load(folder: str) -> Any:
    path = VECTORS / folder / "generate.py"
    name = f"vectors_{folder}_generate".replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(*parts: str) -> Any:
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


files = _load("identity-file")
signing = _load("identity-sign")
steps = _load("verify-steps")

FILE = _read("identity-file", "vector.json")
SIGN = _read("identity-sign", "vector.json")
VERIFY = _read("verify-steps", "vector.json")
ROUNDS = {case["case"]: case["rounds"] for case in _read("verify-steps", "steps.json")["cases"]}


@pytest.fixture(autouse=True)
def nothing_from_outside(monkeypatch, tmp_path):
    """No case reads the network, the real home folder or the environment."""
    import socket

    def refuse(*given, **named):
        raise AssertionError("a case asked the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("VOUCH_GRANT", "VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_DIR"):
        monkeypatch.delenv(name, raising=False)


def _named(cases: Any) -> Dict[str, Any]:
    out = {case["name"]: case for case in cases}
    assert len(out) == len(cases), "two cases have one name"
    return out


# ---------------------------------------------------------------------------
# identity-file
# ---------------------------------------------------------------------------

OPENED = _named(FILE["openFile"])
BASES = FILE["bases"]
K_MEMBERS = {
    "did",
    "ed25519Seed",
    "ed25519PublicKey",
    "mldsa44SecretKey",
    "mldsa44PublicKey",
    "slhdsa128SecretKey",
    "slhdsa128PublicKey",
    "other",
}


@pytest.mark.parametrize("name", OPENED)
def test_a_saved_file_opens_as_the_vector_says(name):
    case = OPENED[name]
    raw = files.file_bytes(BASES, case["file"])
    assert files.open_file(raw, case["did"], case["passphrase"]) == case["expect"]


@pytest.mark.parametrize("name", OPENED)
def test_every_answer_has_a_known_form(name):
    expect = OPENED[name]["expect"]
    if "problem" in expect:
        assert set(expect) == {"problem"}
        assert expect["problem"]["kind"] in ("locked", "password", "damaged", "other")
        return
    assert set(expect) == {"keys", "locked"}
    assert set(expect["keys"]) <= K_MEMBERS
    assert expect["keys"]["did"] == OPENED[name]["did"]


@pytest.mark.parametrize("name", FILE["waiting"]["cases"])
def test_a_waiting_file_case_differs_in_python_today(name):
    """``waiting`` stays true: take a case out once Python gives the
    vector's answer."""
    case = OPENED[name]
    raw = files.file_bytes(BASES, case["file"])
    assert case["expect"]["problem"]["kind"] == "other"
    assert files.open_file(raw, case["did"], case["passphrase"], check_did=False) != case["expect"]


def test_the_splices_are_byte_offsets_of_ascii_bases():
    for case in FILE["openFile"]:
        if "at" in case["file"]:
            assert BASES[case["file"]["base"]]["text"].isascii()


@pytest.mark.parametrize("case", FILE["fileName"], ids=lambda c: repr(c["did"])[:60])
def test_a_did_gets_the_file_name_the_vector_says(case):
    assert files.file_name(case["did"]) == case["expect"]
    if "name" in case["expect"]:
        assert re.fullmatch(r"[A-Za-z0-9._-]+\.json", case["expect"]["name"])


@pytest.mark.parametrize("case", FILE["readKeyFile"], ids=lambda c: c["name"])
def test_a_key_file_reads_as_the_vector_says(case):
    assert files.read_key_file(case["text"]) == case["expect"]


@pytest.mark.parametrize("case", FILE["writeKeyFile"], ids=lambda c: c["name"])
def test_a_key_file_is_written_as_the_vector_says(case):
    made = files.write_key_file(case["keys"])
    assert made == case["expect"]
    if "text" in made:
        assert files.read_key_file(made["text"]) == {
            "keys": {k: v for k, v in case["keys"].items() if k != "other"}
        }


@pytest.mark.parametrize("case", FILE["sealFile"], ids=lambda c: c["name"])
def test_a_sealed_file_has_the_form_and_opens(case):
    if case["expect"].get("refused"):
        pytest.skip("with no passphrase the vector writes nothing; Python answers in its own way")
    keys, passphrase = case["keys"], case["passphrase"]
    text = files._saved(files.pair_of(keys), passphrase)
    data = json.loads(text)
    assert files.form_of(data) == case["expect"]["form"]
    assert files.opens_to(text, passphrase, keys["did"]) == case["expect"]["opens"]
    settings = FILE["scryptSettings"]
    params = data["kdf"]["params"]
    assert (params["n"], params["r"], params["p"]) == (settings["n"], settings["r"], settings["p"])
    assert len(base64.b64decode(params["salt"])) == settings["saltBytes"]
    nonces = [data["cipher"]["nonce"]] + [
        row["cipher"]["nonce"] for row in data.get("keys", []) if "cipher" in row
    ]
    assert all(len(base64.b64decode(n)) == settings["nonceBytes"] for n in nonces)
    assert len(set(nonces)) == len(nonces)


def test_a_sealed_file_opens_only_with_its_passphrase():
    case = FILE["sealFile"][0]
    text = files._saved(files.pair_of(case["keys"]), case["passphrase"])
    wrong = files.opens_to(text, case["passphrase"] + "x", case["keys"]["did"])
    assert wrong["problem"]["kind"] == "password"
    changed = json.loads(text)
    changed["id"] = "did:web:other.example"
    moved = files.opens_to(json.dumps(changed), case["passphrase"], case["keys"]["did"])
    assert moved["problem"]["kind"] == "other"


@pytest.mark.parametrize("case", FILE["bindings"], ids=lambda c: c["in"][0][:30])
def test_a_sealed_row_is_bound_as_the_vector_says(case):
    from vouch.keys import _row_binding

    assert _row_binding(*case["in"]).hex() == case["hex"]


# ---------------------------------------------------------------------------
# identity-sign
# ---------------------------------------------------------------------------

SIGNED = _named(SIGN["sign"])


@pytest.mark.parametrize("name", SIGNED)
def test_an_identity_signs_as_the_vector_says(name):
    case = SIGNED[name]
    assert json.loads(json.dumps(signing.sign(case["request"]))) == case["expect"]


@pytest.mark.parametrize("name", [n for n, c in SIGNED.items() if "credential" in c["expect"]])
def test_what_is_signed_verifies_under_the_identity_keys(name):
    from vouch.crypto import data_integrity_hybrid as hybrid
    from vouch.crypto.ed25519_check import public_key_from_bytes

    request = SIGNED[name]["request"]
    made = signing.sign(request, raw=True)["credential"]
    last = made[-1] if isinstance(made, list) else made
    assert re.fullmatch(
        r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", last["id"]
    )
    keys = request["keys"]
    ed = public_key_from_bytes(base64.b64decode(keys["ed25519PublicKey"]))
    if isinstance(last["proof"], list):
        suites = {p["cryptosuite"] for p in last["proof"]}
        assert hybrid.verify_proof_set(
            last,
            ed25519_public_key=ed,
            mldsa44_public_key=(
                base64.b64decode(keys["mldsa44PublicKey"])
                if hybrid.CRYPTOSUITE_MLDSA44 in suites
                else None
            ),
            slhdsa128_public_key=(
                base64.b64decode(keys["slhdsa128PublicKey"])
                if hybrid.CRYPTOSUITE_SLHDSA128 in suites
                else None
            ),
        )
    else:
        from vouch.crypto import data_integrity

        assert data_integrity.verify_proof(last, ed)


@pytest.mark.parametrize("name", SIGN["waiting"]["cases"])
def test_a_waiting_sign_case_differs_in_python_today(name):
    """``waiting`` stays true: take a case out once Python gives the
    vector's answer."""
    from vouch.agent import Agent

    request = SIGNED[name]["request"]
    agent = Agent.from_keypair(signing.files.pair_of(request["keys"]))
    given = request["sign"]
    made = agent.sign(
        action=given["action"],
        target=given["target"],
        resource=given["resource"],
        amount=given["amount"],
    )
    assert made["credentialSubject"]["intent"]["amount"] == given["amount"]


@pytest.mark.parametrize("case", SIGN["prepare"], ids=lambda c: c["name"])
def test_a_key_held_elsewhere_is_handed_what_the_vector_says(case):
    assert json.loads(json.dumps(signing.prepare(case["request"]))) == case["expect"]


@pytest.mark.parametrize("case", SIGN["attach"], ids=lambda c: c["name"])
def test_a_signature_is_attached_only_when_it_verifies(case):
    assert signing.attach(case["request"]) == case["expect"]


def test_the_signing_input_is_the_hash_of_what_was_prepared():
    from vouch.crypto import data_integrity

    good = next(c for c in SIGN["attach"] if c["name"] == "key: a good signature")
    prepared = good["request"]["prepared"]
    signing_input = data_integrity.hash_data(prepared["credential"], prepared["proof"])
    agent = signing.Party(1)
    assert (
        base64.b64encode(agent.sign_bytes(signing_input)).decode() == good["request"]["signature"]
    )


@pytest.mark.parametrize("case", SIGN["operatorGrant"], ids=lambda c: c["name"])
def test_an_operator_grant_is_judged_as_the_vector_says(case):
    assert signing.operator_grant(case["request"]) == case["expect"]


@pytest.mark.parametrize("case", SIGN["load"], ids=lambda c: c["name"])
def test_keys_load_only_when_they_belong_together(case):
    assert signing.load(case["request"]) == case["expect"]


def test_every_new_credential_leaves_its_id_and_proof_values_out():
    for case in SIGN["sign"]:
        made = case["expect"].get("credential")
        if made is None:
            continue
        last = made[-1] if isinstance(made, list) else made
        proofs = last["proof"] if isinstance(last["proof"], list) else [last["proof"]]
        assert last["id"] is None and all(p["proofValue"] is None for p in proofs)


# ---------------------------------------------------------------------------
# verify-steps
# ---------------------------------------------------------------------------

CHECKS = _named(VERIFY["cases"])


@pytest.mark.parametrize("name", CHECKS)
def test_a_credential_is_checked_as_the_vector_says(name):
    case = CHECKS[name]
    got = json.loads(json.dumps(steps.decide(case)))
    assert got == {key: case[key] for key in ("expect", "replay", "asked")}


@pytest.mark.parametrize("name", CHECKS)
def test_the_rounds_are_the_ones_the_vector_says(name):
    case = CHECKS[name]
    rounds = json.loads(json.dumps(steps.rounds_of(case)))
    assert rounds == ROUNDS[name]
    assert len(rounds) <= _read("verify-steps", "steps.json")["maxRounds"]
    for one in rounds[:-1]:
        fetch = one["reply"]["fetch"]
        assert set(fetch) <= {"documents", "statusLists"}
        assert len(fetch.get("documents", [])) <= 1


@pytest.mark.parametrize("name", [n for n, c in CHECKS.items() if c["replay"]])
def test_a_used_credential_is_kept_long_enough_for_every_guard(name):
    from vouch import timefmt

    case = CHECKS[name]
    until = timefmt.parse_protocol_time(json.loads(case["credential"])["validUntil"])
    assert case["replay"]["expiresAt"] == until.timestamp() + VERIFY["largestSkew"]


def test_a_stranger_is_never_fetched_for():
    for case in VERIFY["cases"]:
        if case["expect"]["reason"] == "the issuer is not one of the trusted keys":
            assert case["asked"] == {}, case["name"]


def test_nothing_is_marked_that_was_not_valid_first():
    for name, rounds in ROUNDS.items():
        last = rounds[-1]["reply"]
        if last["next"] == "mark":
            assert last["ifFirst"]["valid"] is True, name
            assert last["ifUsed"]["valid"] is False, name
            assert last["ifFailed"]["valid"] is False, name


def test_no_bad_reply_reads_as_valid():
    for bad in _read("verify-steps", "steps.json")["badReplies"]:
        try:
            reply = json.loads(bad["reply"])
        except ValueError:
            continue
        outcome = reply.get("outcome") if isinstance(reply, dict) else None
        assert not (
            isinstance(outcome, dict)
            and outcome.get("valid") is True
            and reply.get("next") == "done"
        )


def test_a_copy_of_a_case_gives_the_same_outcome():
    """The reference keeps nothing from one check to the next."""
    case = copy.deepcopy(CHECKS["its own credential"])
    assert steps.decide(case)["expect"] == steps.decide(case)["expect"]
