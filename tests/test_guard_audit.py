"""Audit by default: a guard writes one entry for each decision, allowed or
refused, to ``vouch-audit.jsonl`` next to its policy, before the answer goes
back (new in 5.0.0).

The place, the entry and the writing are the Rust core's
(core/vouch-core/src/guard_audit.rs), the same in every SDK. The shared
vector test-vectors/guard-audit/vector.json holds the entry bytes every
language checks.
"""

import json
import logging
import multiprocessing
import os
from pathlib import Path

import pytest

from _guard_kit import allow_all, identity, policy
from vouch import AuditTrail
from vouch._corecall import call as core_call
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.policy import Policy, load_policy
from vouch.replay import MemoryReplayStore

ROOT = Path(__file__).resolve().parents[1]
VECTOR = json.loads((ROOT / "test-vectors" / "guard-audit" / "vector.json").read_text("utf-8"))
TRAIL = "vouch-audit.jsonl"
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
not_root = pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere"
)


@pytest.fixture
def here(tmp_path, monkeypatch):
    """A fresh current folder, with no policy around."""
    for name in ("VOUCH_POLICY", "VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _guard(did, *, audit=None, **sections):
    sections.setdefault("checks", {"revocation": False})
    return Guard(
        policy({"issuers": [did]}, [allow_all()], **sections),
        replay_store=MemoryReplayStore(),
        audit=audit,
    )


def _entries(path):
    text = Path(path).read_text("utf-8")
    return [json.loads(line) for line in text.splitlines() if line]


def _signed(signer, action="read_events", resource="calendar/work"):
    return signer.sign({"action": action, "target": "calendar", "resource": resource})


# -- the default ---------------------------------------------------------------


def test_every_decision_is_recorded_in_the_current_folder_by_default(here, caplog):
    did, signer = identity()
    with caplog.at_level(logging.INFO, logger="vouch.audit"):
        guard = _guard(did)
    assert guard.audit_path == str(here / TRAIL)
    said = [r.getMessage() for r in caplog.records if r.name == "vouch.audit"]
    assert said == [
        f"Vouch Protocol records every decision in {here / TRAIL}. To change it, set "
        '"audit" in the policy file. To read it: vouch history <DID>.'
    ]
    credential = _signed(signer)
    assert guard.check(credential, Call("read_events", "calendar/work")).allowed
    assert not guard.check(credential, Call("read_events", "calendar/work")).allowed
    assert not guard.check("", Call("read_events", "calendar/work")).allowed
    entries = _entries(here / TRAIL)
    assert [e["decision"] for e in entries] == ["allowed", "denied", "denied"]
    assert [e["seq"] for e in entries] == [0, 1, 2]
    first, again, none = entries
    assert first["actor"] == did and first["resource"] == "calendar/work"
    assert first["metadata"]["verified"] is True
    assert first["metadata"]["credentialId"]
    assert first["metadata"]["policyId"].startswith("sha256:")
    assert again["metadata"]["reason"] == "credential already used"
    assert again["metadata"]["code"] == "nonce_replay"
    assert "actor" not in none and none["metadata"]["reason"] == "no credential"
    # The chain holds: the Python reader opens it and checks every line.
    assert len(AuditTrail(str(here / TRAIL))) == 3


def test_the_line_is_said_once_for_each_file(here, caplog):
    did, _ = identity()
    with caplog.at_level(logging.INFO, logger="vouch.audit"):
        _guard(did)
        _guard(did)
    assert len([r for r in caplog.records if r.name == "vouch.audit"]) == 1


def test_the_trail_is_next_to_the_policy_file_the_link_leads_to(here):
    did, signer = identity()
    real = here / "releases" / "1"
    real.mkdir(parents=True)
    document = {
        "version": 1,
        "target": "calendar",
        "trust": {"issuers": [did]},
        "checks": {"revocation": False},
        "rules": [allow_all()],
    }
    (real / "vouch-policy.json").write_text(json.dumps(document))
    os.chmod(real / "vouch-policy.json", 0o600)
    (here / "vouch-policy.json").symlink_to(real / "vouch-policy.json")
    guard = Guard(load_policy(str(here / "vouch-policy.json")), replay_store=MemoryReplayStore())
    assert guard.audit_path == str(real / TRAIL)
    guard.check(_signed(signer), Call("read_events", "calendar/work"))
    assert len(_entries(real / TRAIL)) == 1
    assert not (here / TRAIL).exists()


def test_vouch_history_reads_the_default_trail_with_no_flags(here, capsys):
    from vouch.cli import main

    did, signer = identity()
    guard = _guard(did)
    guard.check(_signed(signer), Call("read_events", "calendar/work"))
    os.environ.pop("VOUCH_POLICY", None)
    code = main(["history", did])
    shown = capsys.readouterr().out
    assert code == 0
    assert "read_events -> allowed on calendar/work" in shown


def test_policy_check_show_says_where_the_trail_is(here, capsys):
    from vouch.cli import main

    did, _ = identity()
    document = {"version": 1, "target": "calendar", "trust": {"issuers": [did]}}
    (here / "vouch-policy.json").write_text(json.dumps(document))
    os.chmod(here / "vouch-policy.json", 0o600)
    assert main(["policy", "check", "--show"]) == 0
    assert f"a guard records every decision in {here / TRAIL}" in capsys.readouterr().err


# -- what an entry holds -------------------------------------------------------


def test_an_entry_never_holds_the_arguments_or_the_credential(here):
    did, signer = identity()
    guard = _guard(did)
    secret = "4111-1111-1111-1111"
    arguments = json.dumps({"card": secret}, separators=(",", ":"))
    credential = _signed(signer, action="pay", resource=arguments)
    # An MCP call with no resource template: its resource is its arguments,
    # and the adapter sets what the log may show (nothing) and their digest.
    call = Call("pay", arguments, log_args="sha256:abc", log_resource=None)
    guard.check(credential, call)
    guard.check("not a credential " + secret, call)
    text = (here / TRAIL).read_text("utf-8")
    assert secret not in text
    assert "proofValue" not in text and "not a credential" not in text
    assert all("resource" not in e for e in _entries(here / TRAIL))


def test_text_a_caller_sends_is_kept_short_and_on_one_line(here):
    did, _ = identity()
    guard = _guard(did)
    guard.check("", Call("a\nb" * 400, "x\r" * 1000))
    (entry,) = _entries(here / TRAIL)
    assert "\n" not in entry["action"] and len(entry["action"]) <= 259
    assert "\r" not in entry["resource"] and len(entry["resource"]) <= 259


# -- turning it off, or naming the file ----------------------------------------


def test_audit_false_records_nothing(here):
    did, signer = identity()
    off = Guard(
        policy({"issuers": [did]}, [allow_all()], checks={"revocation": False}, audit=False),
        replay_store=MemoryReplayStore(),
    )
    assert off.audit_path is None
    off.check(_signed(signer), Call("read_events", "calendar/work"))
    in_code = _guard(did, audit=False)
    assert in_code.audit_path is None
    in_code.check(_signed(signer), Call("read_events", "calendar/work"))
    assert not (here / TRAIL).exists()


def test_a_file_named_in_the_policy_or_in_code(here):
    did, signer = identity()
    named = _guard(did, audit={"file": "logs/decisions.jsonl"})
    assert named.audit_path == str(here / "logs" / "decisions.jsonl")
    named.check(_signed(signer), Call("read_events", "calendar/work"))
    assert len(_entries(here / "logs" / "decisions.jsonl")) == 1
    in_policy = Guard(
        policy(
            {"issuers": [did]},
            [allow_all()],
            checks={"revocation": False},
            audit={"file": str(here / "other.jsonl")},
        ),
        replay_store=MemoryReplayStore(),
    )
    assert in_policy.audit_path == str(here / "other.jsonl")
    # The code wins over the policy.
    as_path = _guard(did, audit=here / "third.jsonl")
    assert as_path.audit_path == str(here / "third.jsonl")
    trail = AuditTrail(str(here / "fourth.jsonl"))
    assert _guard(did, audit=trail).audit_path == str(here / "fourth.jsonl")


def test_a_bad_setting_is_refused(here):
    did, _ = identity()
    for audit in (7, "", {"file": 1}, {"other": True}, AuditTrail()):
        with pytest.raises(PolicyError):
            _guard(did, audit=audit)
    for section in (7, "yes", {"file": ""}, {"required": "yes"}, {"x": 1}):
        with pytest.raises(PolicyError, match="/audit"):
            Policy.from_dict({"version": 1, "audit": section}, env={})


def test_the_setting_reads_back_from_the_policy():
    for section in (False, True, {"file": "a.jsonl"}, {"required": True}):
        read = Policy.from_dict({"version": 1, "audit": section}, env={})
        assert read.to_dict()["audit"] == section
    assert "audit" not in Policy.from_dict({"version": 1}, env={}).to_dict()


# -- when it cannot write -----------------------------------------------------


@posix
@not_root
def test_a_default_place_that_cannot_be_written_warns_and_keeps_serving(here, caplog):
    did, signer = identity()
    os.chmod(here, 0o500)
    try:
        with caplog.at_level(logging.INFO, logger="vouch.audit"):
            guard = _guard(did)
            decision = guard.check(_signed(signer), Call("read_events", "calendar/work"))
    finally:
        os.chmod(here, 0o700)
    assert decision.allowed
    warned = [r for r in caplog.records if r.name == "vouch.audit"]
    assert [r.levelno for r in warned] == [logging.WARNING]
    text = warned[0].getMessage()
    assert text.startswith(f"Vouch Protocol cannot record decisions in {here / TRAIL} (")
    assert '"audit": {"file": "..."}' in text and '"audit": false' in text
    assert not (here / TRAIL).exists()


@posix
@not_root
def test_a_named_file_that_cannot_be_written_stops_the_start(here):
    did, _ = identity()
    locked = here / "locked"
    locked.mkdir()
    os.chmod(locked, 0o500)
    try:
        with pytest.raises(PolicyError, match="cannot record decisions in"):
            _guard(did, audit=str(locked / "audit.jsonl"))
        with pytest.raises(PolicyError, match="cannot record decisions in"):
            Guard(
                policy(
                    {"issuers": [did]},
                    [allow_all()],
                    checks={"revocation": False},
                    audit={"file": str(locked / "audit.jsonl")},
                ),
                replay_store=MemoryReplayStore(),
            )
    finally:
        os.chmod(locked, 0o700)


@posix
@not_root
def test_required_refuses_a_call_whose_entry_is_not_written(here):
    did, signer = identity()
    os.chmod(here, 0o500)
    try:
        guard = _guard(did, audit={"required": True})
        decision = guard.check(_signed(signer), Call("read_events", "calendar/work"))
    finally:
        os.chmod(here, 0o700)
    assert not decision.allowed
    assert decision.reason == "audit not written"
    assert "audit trail" in decision.help
    # Once the folder can be written again, calls go through.
    assert guard.check(_signed(signer), Call("read_events", "calendar/work")).allowed
    assert [e["decision"] for e in _entries(here / TRAIL)] == ["allowed"]


@posix
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root writes anywhere")
def test_a_call_refused_for_its_entry_leaves_the_credential_unused(here, caplog):
    did, signer = identity()
    credential = _signed(signer)
    guard = _guard(did, audit={"required": True})
    (here / TRAIL).unlink()
    os.chmod(here, 0o500)
    try:
        with caplog.at_level(logging.INFO, logger="vouch.guard"):
            decision = guard.check(credential, Call("read_events", "calendar/work"))
    finally:
        os.chmod(here, 0o700)
    assert (decision.reason, decision.note) == ("audit not written", "audit_not_written")
    # One line for the call: the refusal.
    lines = [r for r in caplog.records if r.name == "vouch.guard"]
    assert len(lines) == 1 and "audit not written" in lines[0].getMessage()
    # The same credential goes through once its entry can be written, and
    # only once: a replay is one refused entry.
    assert guard.check(credential, Call("read_events", "calendar/work")).allowed
    again = guard.check(credential, Call("read_events", "calendar/work"))
    assert again.reason == "credential already used"
    assert [e["decision"] for e in _entries(here / TRAIL)] == ["allowed", "denied"]


@posix
def test_a_planted_link_is_never_followed(here, caplog):
    did, signer = identity()
    elsewhere = here / "elsewhere.jsonl"
    elsewhere.write_text("")
    os.chmod(elsewhere, 0o600)
    (here / TRAIL).symlink_to(elsewhere)
    with caplog.at_level(logging.WARNING, logger="vouch.audit"):
        guard = _guard(did)
        assert guard.check(_signed(signer), Call("read_events", "calendar/work")).allowed
    assert any("symbolic link" in r.getMessage() for r in caplog.records)
    assert elsewhere.read_text() == ""
    with pytest.raises(PolicyError, match="symbolic link"):
        _guard(did, audit=str(here / TRAIL))
    strict = _guard(did, audit={"required": True})
    refused = strict.check(_signed(signer), Call("read_events", "calendar/work"))
    assert refused.reason == "audit not written"
    assert elsewhere.read_text() == ""


@posix
def test_a_planted_file_others_can_write_or_a_broken_trail_is_refused(here):
    did, _ = identity()
    shared = here / "shared.jsonl"
    shared.write_text("")
    os.chmod(shared, 0o666)
    with pytest.raises(PolicyError, match="other users"):
        _guard(did, audit=str(shared))
    broken = here / "broken.jsonl"
    broken.write_text('{"not": "a trail"}\n')
    os.chmod(broken, 0o600)
    with pytest.raises(PolicyError, match="cannot record decisions in"):
        _guard(did, audit=str(broken))
    assert broken.read_text() == '{"not": "a trail"}\n'


# -- several writers -----------------------------------------------------------


def _write_many(folder, did, seed, count):
    os.chdir(folder)
    from vouch.keys import generate_identity  # noqa: F401 - loads the package in the child

    guard = Guard(
        policy({"issuers": [did]}, [allow_all()], checks={"revocation": False}),
        replay_store=MemoryReplayStore(),
    )
    for n in range(count):
        guard.check("", Call("read_events", f"calendar/{seed}/{n}"))


def test_two_processes_at_once_lose_nothing(here):
    did, _ = identity()
    context = multiprocessing.get_context("spawn")
    workers = [
        context.Process(target=_write_many, args=(str(here), did, seed, 40)) for seed in range(3)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(120)
        assert worker.exitcode == 0
    entries = _entries(here / TRAIL)
    assert len(entries) == 120
    assert sorted(e["resource"] for e in entries) == sorted(
        f"calendar/{s}/{n}" for s in range(3) for n in range(40)
    )
    assert len(AuditTrail(str(here / TRAIL))) == 120


def test_threads_of_one_process_lose_nothing(here):
    import threading

    did, _ = identity()
    guards = [_guard(did) for _ in range(2)]

    def run(guard, seed):
        for n in range(25):
            guard.check("", Call("read_events", f"calendar/{seed}/{n}"))

    threads = [threading.Thread(target=run, args=(g, i)) for i, g in enumerate(guards * 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(AuditTrail(str(here / TRAIL))) == 100


# -- the shared vector ---------------------------------------------------------


@pytest.mark.parametrize("case", VECTOR["entries"], ids=lambda c: c["name"])
def test_the_entry_bytes_of_the_shared_vector(case, tmp_path):
    request = {k: case[k] for k in ("now", "policyId", "call", "decision")}
    got = core_call("guard_audit", {"fn": "entry", **request})["entry"]
    assert got == case["entry"]
    # The core's writer, as a guard writes it, gives the vector's line.
    path = str(tmp_path / "trail.jsonl")
    core_call(
        "guard_audit",
        {"fn": "record", "path": path, **request},
    )
    assert Path(path).read_text("utf-8") == case["line"] + "\n"


@pytest.mark.parametrize("case", VECTOR["places"], ids=lambda c: c["name"])
def test_the_places_of_the_shared_vector(case):
    request = {k: case[k] for k in ("policy", "policyFile", "folder", "given")}
    got = core_call("guard_audit", {"fn": "place", **request})
    for name in ("path", "required", "named", "policyId"):
        assert got[name] == case[name], name


@pytest.mark.post_quantum_default  # the vector's ids come from the real defaults
def test_a_policy_read_by_python_has_the_id_the_core_gives():
    from vouch.guard._engine import _policy_text

    for case in VECTOR["places"]:
        if case["policyId"] is None:
            continue
        read = Policy.from_dict(json.loads(case["policy"]), env={})
        got = core_call(
            "guard_audit",
            {"fn": "place", "policy": _policy_text(read), "folder": "/srv/app", "given": None},
        )
        assert got["policyId"] == case["policyId"]


# -- refusals an adapter gives before it asks the guard ------------------------


def test_an_http_refusal_before_the_guard_is_asked_is_recorded(here, caplog):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, _signer = identity()
    route_guard = RouteGuard(_guard(did, credential={"maxBytes": 2048}))
    api = FastAPI()

    @api.post("/charge")
    async def charge(passport=Depends(route_guard())):  # noqa: B008
        return {"iss": passport.issuer}

    secret = "4111-1111-1111-1111"
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        r = TestClient(api).post("/charge", headers={"Vouch-Credential": secret + "a" * 5000})
    assert r.status_code == 413
    entries = _entries(here / TRAIL)
    assert [(e["decision"], e["metadata"]["reason"]) for e in entries] == [
        ("denied", "credential not readable")
    ]
    assert "resource" not in entries[0] and secret not in (here / TRAIL).read_text()
    assert len([r for r in caplog.records if r.name == "vouch.guard"]) == 1


def test_a_resource_is_shown_as_the_shared_vector_says():
    from vouch.guard._engine import short_resource

    vector = json.loads(
        (Path(__file__).parent.parent / "test-vectors/guard-audit/vector.json").read_text("utf-8")
    )
    assert len(vector["shown"]) >= 10
    for case in vector["shown"]:
        assert (short_resource(case["resource"]) is not None) == case["shown"], case["resource"]
