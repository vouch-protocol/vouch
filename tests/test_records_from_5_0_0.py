"""Records made by the published 5.0.0 are still good, for a caller who says so.

test-vectors/records-5.0.0/vector.json holds one record of each of the 23
kinds, made by the published package with its defaults. Its generator is a
5.0.0 user: it signs and checks with 5.0.0's arguments and no others. Those
records have one signature, so each is read with ``require_post_quantum=False``
and refused without it. What this version signs with ``post_quantum=False`` is
held to 5.0.0's rules as well.

:func:`one_signature` gives every call of the 5.0.0 user those two arguments.
"""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from vouch import _core
from vouch.crypto import data_integrity, multikey
from vouch.profiles.reputation.ledger import LedgerError
from vouch.verifier import _coerce_ed25519_public_key

from tests import _classical

pytestmark = pytest.mark.post_quantum_default

HERE = Path(__file__).resolve().parents[1] / "test-vectors" / "records-5.0.0"
VECTOR = json.loads((HERE / "vector.json").read_text(encoding="utf-8"))
KEYS = VECTOR["keys"]
KINDS = sorted(VECTOR["records"])

_spec = importlib.util.spec_from_file_location("records_5_0_0", HERE / "generate.py")
assert _spec is not None and _spec.loader is not None
user = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(user)


@pytest.fixture()
def one_signature(monkeypatch) -> None:
    """Every call signs with ``post_quantum=False`` and checks with
    ``require_post_quantum=False``."""
    _classical.apply(monkeypatch)


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The records this version makes with ``post_quantum=False``, and the keys."""
    signers = user.parties()
    with pytest.MonkeyPatch.context() as here:
        _classical.apply(here)
        here.setenv("VOUCH_DIR", str(tmp_path_factory.mktemp("vouch-dir")))
        records = user.make(signers, tmp_path_factory.mktemp("session"))
    return records, user.public_keys(signers)


def signed_parts(value: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[Any, ...]]:
    """Where each signed document is inside ``value``."""
    if isinstance(value, dict):
        if "proof" in value:
            yield path
        for name, inner in value.items():
            if name != "proof":
                yield from signed_parts(inner, path + (name,))
    elif isinstance(value, list):
        for n, inner in enumerate(value):
            yield from signed_parts(inner, path + (n,))


def at(value: Any, path: Tuple[Any, ...]) -> Any:
    for step in path:
        value = value[step]
    return value


def test_every_kind_is_here() -> None:
    assert len(KINDS) == 23
    assert set(KINDS) == set(user.CHECKS)


@pytest.mark.parametrize("kind", KINDS)
def test_a_record_from_5_0_0_is_read_with_the_opt_out(kind: str, one_signature) -> None:
    assert user.CHECKS[kind](copy.deepcopy(VECTOR["records"][kind]), KEYS) is True


#: Its check here reads the one proof itself: Amnesia attestations have no check
#: of their own.
NO_CHECK = {"amnesiaAttestation"}


@pytest.mark.parametrize("kind", sorted(set(KINDS) - NO_CHECK))
def test_a_record_from_5_0_0_is_refused_by_default(kind: str) -> None:
    try:
        answer = user.CHECKS[kind](copy.deepcopy(VECTOR["records"][kind]), KEYS)
    except LedgerError as refused:
        assert "post_quantum_required" in str(refused)
        return
    assert answer is not True


@pytest.mark.parametrize("kind", KINDS)
def test_a_changed_record_from_5_0_0_is_refused(kind: str, one_signature) -> None:
    kept = VECTOR["records"][kind]
    parts = list(signed_parts(kept))
    assert parts
    for path in parts:
        changed = copy.deepcopy(kept)
        proof = at(changed, path)["proof"]
        value = proof["proofValue"]
        proof["proofValue"] = value[:-2] + ("11" if value[-2:] != "11" else "22")
        try:
            answer = user.CHECKS[kind](changed, KEYS)
        except (LedgerError, ValueError):
            continue
        assert answer is not True, path


@pytest.mark.parametrize("kind", KINDS)
def test_a_record_with_one_signature_is_one_5_0_0_reads(kind: str, made, one_signature) -> None:
    records, keys = made
    assert user.CHECKS[kind](copy.deepcopy(records[kind]), keys) is True
    old, new = VECTOR["records"][kind], records[kind]
    known = {party["did"]: party["ed25519"] for party in keys.values()}
    if kind == "attributionManifest":
        proof = new["manifest"]["aiAttestations"][0]["proof"]
        ai = proof["verificationMethod"].split("#")[0]
        known[ai] = ai[len("did:key:") :]
    parts = list(signed_parts(new))
    assert parts == list(signed_parts(old))
    for path in parts:
        document = at(new, path)
        # The same members, one proof, and the proof 5.0.0's own check reads.
        assert set(document) == set(at(old, path))
        proof = document["proof"]
        assert set(proof) == set(at(old, path)["proof"])
        assert proof["cryptosuite"] == data_integrity.CRYPTOSUITE_ID
        did = proof["verificationMethod"].split("#")[0]
        key = _coerce_ed25519_public_key(known[did])
        assert data_integrity.verify_proof(document, key), path


def test_the_published_5_0_0_checks_what_this_version_makes(tmp_path, made) -> None:
    """Runs where a Python with the published package is at hand
    (VOUCH_5_0_0_PYTHON); the test above holds the same rules everywhere."""
    python = os.environ.get("VOUCH_5_0_0_PYTHON")
    if not python:
        pytest.skip("VOUCH_5_0_0_PYTHON names no Python with vouch-protocol 5.0.0")
    records, keys = made
    path = tmp_path / "made.json"
    path.write_text(json.dumps({"keys": keys, "records": records}), encoding="utf-8")
    clean = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = subprocess.run(
        [python, "-B", str(HERE / "generate.py"), "--check", str(path)],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=dict(clean, HOME=str(tmp_path)),
        timeout=120,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert set(json.loads(out.stdout)) == set(KINDS)


# --- the JSON doors ------------------------------------------------------------


def _call(name: str, request: Dict[str, Any]) -> Dict[str, Any]:
    call = _core.call if name == "authority_state_rules" else _core.call_secret
    return json.loads(call(name, json.dumps(request)))


ISSUER = KEYS["issuer"]
RECORDS = VECTOR["records"]
#: Which door of the core checks each kind, and what a request to it holds.
DOORS = json.loads((HERE.parent / "record-proofs" / "vector.json").read_text(encoding="utf-8"))


#: A 5.0.0 request to each door that checks a record, and what it answered.
def _requests() -> List[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
    doors = json.loads((HERE.parent / "record-proofs" / "vector.json").read_text(encoding="utf-8"))[
        "records"
    ]
    kinds = {
        "auditExport": RECORDS["auditExport"],
        "humanOversight": RECORDS["humanOversight"],
        "outcomeCommitment": RECORDS["outcome"]["commitment"],
        "treeHead": RECORDS["treeHead"],
        "stateReceipt": RECORDS["stateReceipt"],
        "penaltyReceipt": RECORDS["penaltyReceipt"],
        "disputeResolution": RECORDS["dispute"]["resolution"],
        "reputationSnapshot": RECORDS["reputationSnapshot"],
        "inferenceProvenance": RECORDS["inferenceProvenance"],
        "toolDescriptor": RECORDS["toolDescriptor"],
        "conformanceReceipt": RECORDS["conformanceReceipt"],
        "governorDecision": RECORDS["governorDecision"],
    }
    out = []
    for kind, record in sorted(kinds.items()):
        check = doors[kind]["check"]
        if not check["door"]:
            continue
        who = KEYS["person"] if kind == "disputeResolution" else ISSUER
        names = {
            "$document": json.dumps(record),
            "$key": who["ed25519"],
            "$keyBase64": _base64(who["ed25519"]),
        }
        swaps = {DOORS["keys"]["signer"]["did"]: who["did"]}
        request = _old_request(check["request"], names, swaps)
        assert "requirePostQuantum" not in json.dumps(request)
        out.append((kind, dict(request, _door=check["door"]), check["yes"]))
    return out


def _base64(key: str) -> str:
    return base64.b64encode(multikey.decode(key)[1]).decode()


def _old_request(value: Any, names: Dict[str, Any], swaps: Dict[str, str]) -> Any:
    """The request without the members 5.0.0 did not have."""
    if isinstance(value, dict) and set(value) == {"ed25519", "mldsa"}:
        return _old_request(value["ed25519"], names, swaps)  # a pin was one key
    if isinstance(value, dict):
        return {
            swaps.get(k, k): _old_request(v, names, swaps)
            for k, v in value.items()
            if v not in ("$mldsa", "$both")
        }
    if isinstance(value, list):
        return [_old_request(v, names, swaps) for v in value]
    if isinstance(value, str):
        return names.get(value, swaps.get(value, value))
    return value


@pytest.mark.parametrize("kind, request_, yes", _requests(), ids=lambda v: str(v)[:24])
def test_a_5_0_0_request_to_the_core_says_what_it_needs(kind, request_, yes) -> None:
    request = dict(request_)
    door = request.pop("_door")
    answer = _call(door, request)
    assert {name: answer.get(name) for name in yes} != yes
    assert "post_quantum_required" in json.dumps(answer)
    answer = _call(door, dict(request, requirePostQuantum=False))
    assert {name: answer.get(name) for name in yes} == yes, answer
