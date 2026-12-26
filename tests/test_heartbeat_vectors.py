"""The heartbeat vectors against the Python code that made them.

Each test reads one file in test-vectors/ and plays its cases from what the
file says, the way the other languages run them. The store cases are played
on a second store, written here from the rules in
test-vectors/heartbeat-store/README.md, apart from the generator's.

The files follow the Python code they were made from. To check them against
another checkout of that code, copy the tests/, scripts/ and test-vectors/
folders, keeping their names, into an empty folder (inside this checkout,
pytest loads this checkout's vouch first). Run pytest on
tests/test_heartbeat_vectors.py there, with PYTHONPATH set to the other one.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import pytest

pytest.importorskip("fastapi")

from vouch.timefmt import parse_protocol_time  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "test-vectors"


def _load_generator() -> Any:
    path = ROOT / "scripts" / "gen_heartbeat_vectors.py"
    spec = importlib.util.spec_from_file_location("gen_heartbeat_vectors", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load_generator()

VALIDATOR_FILES = ["heartbeat-validator/vector.json", "heartbeat-validator/random.json"]
FILES = VALIDATOR_FILES + [
    "heartbeat-files/vector.json",
    "heartbeat-store/cases.json",
    "heartbeat-routes/vector.json",
    "heartbeat-agent/vector.json",
    "conformance-receipt/vector.json",
]
DATA = {path: json.loads((VECTORS / path).read_text(encoding="utf-8")) for path in FILES}


def _cases(path: str) -> Dict[str, Dict[str, Any]]:
    return {case["name"]: case for case in DATA[path]["cases"]}


def _each(*paths: str) -> List[Tuple[str, str]]:
    return [(path, name) for path in paths for name in _cases(path)]


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value))


@pytest.fixture(autouse=True)
def no_network(monkeypatch: Any) -> None:
    """Everything a case needs is in it."""
    import socket

    def refuse(*given: Any, **named: Any) -> None:
        raise AssertionError("a case asked the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


# -- the validator ------------------------------------------------------------


@pytest.mark.parametrize("path,name", _each(*VALIDATOR_FILES))
def test_the_validator_answers_as_the_vector_says(path: str, name: str) -> None:
    case = _cases(path)[name]
    with gen.pinned(), gen.validator_of(case) as (validator, _):
        for number, step in enumerate(case["steps"]):
            gen.CLOCK.now = parse_protocol_time(step["now"])
            got = _plain(gen._run_event(validator, step["event"]))
            want = {k: step[k] for k in ("expect", "session", "lineage") if k in step}
            assert got == want, f"{name}, step {number}"


def test_a_first_heartbeat_no_proof_can_hold_has_cases() -> None:
    """A session's first heartbeat must be one a proof can hold, and a second
    opening after the same session freezes the key."""
    reasons = set()
    for case in DATA[VALIDATOR_FILES[0]]["cases"]:
        if case["name"].startswith(("opening_", "journal_successor_")):
            for step in case["steps"]:
                reasons.update(step["expect"]["reasons"])
    assert "schema_invalid:a session's first heartbeat must be one a proof can hold" in reasons
    assert "schema_invalid:a session's first heartbeat is at most 4096 bytes long" in reasons
    assert "agent_frozen" in reasons


def test_a_lapse_kept_until_a_reset_has_cases() -> None:
    """With lapseRequiresReset in enforce mode a full store keeps a lapsed
    session: newcomers are refused, and the agent's next session too."""
    cases = _cases(VALIDATOR_FILES[0])
    for name in ("full_store_quiet_session_enforce", "unlisted_lapses_fill_their_share_enforce"):
        reasons = [r for s in cases[name]["steps"] for r in s["expect"].get("reasons", [])]
        assert "too_many_sessions" in reasons, name
        assert "predecessor_lapsed" in reasons, name
        assert cases[name]["settings"]["maxSessions"] < 20_000, name


# Every reason the Python validator gives, by the part before its first ":".
VALIDATOR_REASONS = {
    "agent_not_accepted", "schema_invalid", "canary_chain_error", "signature_missing",
    "signature_invalid", "signature_key_unresolved", "audience_missing", "audience_mismatch",
    "issued_at_too_old", "issued_at_in_future", "action_leaf_hashes_missing",
    "action_leaf_hashes_invalid", "action_merkle_root_mismatch", "behavioral_digest_invalid",
    "agent_frozen", "session_lapsed", "canary_chain_broken", "session_superseded",
    "authority_state_missing", "authority_state_digest_mismatch", "authority_state_invalid",
    "authority_state_too_large", "authority_issuer_untrusted", "authority_revoked",
    "authority_state_subject_mismatch", "authority_state_lifetime_too_long",
    "authority_state_stale", "authority_status_not_active", "authority_epoch_mismatch",
    "lineage_required", "predecessor_mismatch", "predecessor_lapsed", "stale_interval_index",
    "missed_heartbeats", "missed_heartbeats_unverifiable", "too_many_sessions_for_agent",
    "too_many_sessions",
}  # fmt: skip


def _reason_kind(reason: str) -> str:
    return reason.split(":", 1)[0]


def test_every_validator_reason_has_a_case() -> None:
    seen = set()
    for path in VALIDATOR_FILES:
        for case in DATA[path]["cases"]:
            for step in case["steps"]:
                expect = step["expect"]
                for reason in expect.get("reasons", []) + expect.get("warnings", []):
                    seen.add(_reason_kind(reason))
                if "reason" in expect:
                    seen.add(expect["reason"])
    assert VALIDATOR_REASONS - seen == set()


def test_each_check_is_answered_before_the_one_after_it() -> None:
    ordered = [c for c in DATA[VALIDATOR_FILES[0]]["cases"] if c.get("beats")]
    assert len(ordered) >= 10
    for case in ordered:
        last = [s for s in case["steps"] if s["event"]["type"] == "heartbeat"][-1]
        kinds = [_reason_kind(r) for r in last["expect"]["reasons"]]
        assert kinds, case["name"]
        assert kinds[0] not in case["beats"], case["name"]


# -- the files -----------------------------------------------------------------


@pytest.mark.parametrize("path,name", _each("heartbeat-files/vector.json"))
def test_the_files_read_and_write_as_the_vector_says(path: str, name: str) -> None:
    from vouch.status.registry import RevocationRecord

    case = _cases(path)[name]
    kind = case["kind"]
    if kind == "journalWritten":
        script = _cases(VALIDATOR_FILES[0])[case["script"]]
        with gen.pinned():
            assert gen.journal_of(script) == case["text"]
    elif kind == "journal":
        raw = (
            base64.b64decode(case["textBase64"])
            if "textBase64" in case
            else case["text"].encode("utf-8")
        )
        assert _plain(gen._read_journal(raw, case["exempt"])) == case["expect"]
    elif kind == "agentWritten":
        assert gen.write_agent_file(case["did"], case["steps"]) == case["files"]
    elif kind == "agentFile":
        assert _plain(gen.read_agent_file(case["text"], case["did"])) == case["expect"]
    elif kind == "revocationsWritten":
        records = [RevocationRecord(**r) for r in case["records"]]
        assert gen.write_revocations(records) == case["text"]
    elif kind == "revocations":
        assert gen.read_revocations(case["text"]) == case["expect"]
    else:
        pytest.fail(f"unknown kind {kind}")


def test_every_journal_a_script_writes_is_read_back() -> None:
    cases = _cases("heartbeat-files/vector.json")
    written = {c["script"]: c["text"] for c in cases.values() if c["kind"] == "journalWritten"}
    assert written
    for script, text in written.items():
        assert cases[f"journal_read_{script}"]["text"] == text


# -- the store -------------------------------------------------------------------


class _Store:
    """The store of heartbeat-store/README.md, written apart from the
    generator's model. Versions are random tokens, so no case can rely on
    their form."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.records: Dict[str, Dict[str, Any]] = {}

    def _present(self, now: float) -> Dict[str, Dict[str, Any]]:
        return {
            k: r for k, r in self.records.items() if r["keepUntil"] is None or now < r["keepUntil"]
        }

    def read(self, keys: List[str], now: float) -> Dict[str, Optional[Tuple[str, str]]]:
        present = self._present(now)
        return {k: (present[k]["value"], present[k]["version"]) if k in present else None
                for k in keys}  # fmt: skip

    def commit(self, seen: Dict[str, Optional[str]], writes: List[Dict[str, Any]],
               now: float) -> str:  # fmt: skip
        present = self._present(now)
        if any((present[k]["version"] if k in present else None) != v for k, v in seen.items()):
            return "changed"
        after = dict(present)
        for w in writes:
            if w["value"] is None:
                after.pop(w["key"], None)
            else:
                after[w["key"]] = dict(w, version=uuid.uuid4().hex)
        written = {w["key"] for w in writes}
        while sum(1 for r in after.values() if r["dropAfter"] is not None) > self.limit:
            passed = [
                (r["dropAfter"], k)
                for k, r in after.items()
                if k not in written and r["dropAfter"] is not None and now >= r["dropAfter"]
            ]
            if not passed:
                return "full"
            del after[min(passed)[1]]
        self.records = after
        return "ok"


@pytest.mark.parametrize("path,name", _each("heartbeat-store/cases.json"))
def test_a_second_store_gives_the_store_cases(path: str, name: str) -> None:
    case = _cases(path)[name]
    store = _Store(case["limit"])
    reads: Dict[int, Dict[str, Any]] = {}
    for number, step in enumerate(case["steps"]):
        if step["do"] == "read":
            got = store.read(step["keys"], step["now"])
            reads[number] = got
            assert {k: v[0] if v else None for k, v in got.items()} == step["expect"]
        else:
            seen = {}
            for k, ref in step["seen"].items():
                found = reads[ref][k] if ref is not None else None
                seen[k] = found[1] if found else None
            assert store.commit(seen, step["writes"], step["now"]) == step["expect"], number


# -- the routes --------------------------------------------------------------------


@pytest.mark.parametrize("path,name", _each("heartbeat-routes/vector.json"))
def test_the_routes_answer_as_the_vector_says(path: str, name: str) -> None:
    case = _cases(path)[name]
    with gen.pinned(), mock.patch("vouch.status.registry.time", gen._PinnedTime()):
        got = _plain(gen.play_route(case))
    assert got == [step["expect"] for step in case["steps"]]


def test_every_route_has_a_case() -> None:
    routes = {
        ("GET", "/healthz"),
        ("POST", "/heartbeat"),
        ("GET", "/sessions"),
        ("GET", "/vouchers"),
        ("POST", "/revoke"),
        ("POST", "/reset"),
        ("POST", "/authority-state"),
        ("GET", "/equivocations"),
        ("GET", "/lineage"),
    }
    seen = set()
    for case in DATA["heartbeat-routes/vector.json"]["cases"]:
        for step in case["steps"]:
            request = step["request"]
            seen.add((request["method"], "/" + request["path"].split("/")[1]))
    assert routes <= seen


# -- the agent ----------------------------------------------------------------------


@pytest.mark.parametrize("path,name", _each("heartbeat-agent/vector.json"))
def test_the_agent_signs_what_the_vector_says(path: str, name: str) -> None:
    case = _cases(path)[name]
    inputs = [
        {k: v for k, v in step.items() if k not in ("expect", "lineageFile", "intervalIndex")}
        for step in case["steps"]
    ]
    with gen.pinned():
        secrets, played = gen.play_agent(dict(case, steps=inputs), secrets=case["secrets"])
    assert secrets == case["secrets"]
    for number, (step, got) in enumerate(zip(case["steps"], _plain(played))):
        want = {k: step[k] for k in ("expect", "lineageFile", "intervalIndex") if k in step}
        assert got == want, f"{name}, step {number}"


def test_no_agent_secret_is_used_twice_in_a_case() -> None:
    for case in DATA["heartbeat-agent/vector.json"]["cases"]:
        assert len(set(case["secrets"])) == len(case["secrets"]), case["name"]


# -- the receipts ---------------------------------------------------------------------


@pytest.mark.parametrize("path,name", _each("conformance-receipt/vector.json"))
def test_the_receipts_are_as_the_vector_says(path: str, name: str) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from jwcrypto import jwk

    from vouch.heartbeat import conformance as cr

    case = _cases(path)[name]
    kind = case["kind"]
    if kind == "build":
        given = case["input"]
        prober = gen.key(given["prober"])
        private = jwk.JWK.from_pyca(Ed25519PrivateKey.from_private_bytes(prober.seed))
        made_id = uuid.UUID(given["id"][9:]) if "id" in given else uuid.uuid4()
        observed = parse_protocol_time(given["observedAt"])
        try:
            with gen.pinned():
                with mock.patch("vouch.heartbeat.conformance.uuid.uuid4", return_value=made_id):
                    gen.CLOCK.now = observed  # the proof is made at the observation
                    got: Any = cr.build_conformance_receipt(
                        subject=given["subject"],
                        surface=given["surface"],
                        criteria=given["criteria"],
                        result=given["result"],
                        private_key=private.export_private(),
                        did=prober.did,
                        observed_at=observed,
                    )
        except cr.LivenessError as e:
            got = {"error": str(e)}
        assert _plain(got) == case["expect"]
    elif kind == "verify":
        ok, subject = cr.verify_conformance_receipt(case["receipt"], public_key=case["publicKey"])
        assert {"ok": ok, "subject": subject} == case["expect"]
    elif kind == "history":
        now = parse_protocol_time(case["at"])
        common = dict(prober_public_key=case["proberKey"], holder=case["holder"])
        try:
            last = cr.last_conformant(case["receipts"], at_time=now, **common)
            got = {
                "lastConformant": last.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if last else None,
                "trust": cr.consumable_trust(
                    case["receipts"],
                    at_time=now,
                    half_life_days=case["halfLifeDays"],
                    baseline=case["baseline"],
                    clock_skew_seconds=case["clockSkewSeconds"],
                    **common,
                ),
                "revoke": cr.should_revoke(
                    case["receipts"],
                    at_time=now,
                    lapse_threshold_days=case["lapseThresholdDays"],
                    clock_skew_seconds=case["clockSkewSeconds"],
                    **common,
                ),
            }
        except cr.LivenessError as e:
            got = {"error": str(e)}
        assert got == case["expect"]
    elif kind == "revocationEntry":
        given = case["input"]
        entry = cr.revocation_entry(
            status_list_credential=given["statusListCredential"],
            status_list_index=given["statusListIndex"],
            entry_id=given["id"],
        )
        assert entry == case["expect"]
    else:
        pytest.fail(f"unknown kind {kind}")


# -- every file ------------------------------------------------------------------------


@pytest.mark.parametrize("path", FILES)
def test_each_file_names_its_cases_once(path: str) -> None:
    data = DATA[path]
    assert set(data) == {"description", "made", "version", "keys", "cases"}
    names = [c["name"] for c in data["cases"]]
    assert len(names) == len(set(names))
    for case in data["cases"]:
        assert case["what"], case["name"]


def test_the_files_are_what_the_generator_makes() -> None:
    assert gen.main(["--check"]) == 0
