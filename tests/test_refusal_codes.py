"""One fixed code for every refused chain of grants and every credential used again.

The codes come from the help table (``scripts/reference/help.json``), so every
language gives the same one. These tests check that:

- the shared cases get their code, by reason and for a refused fleet chain;
- each result type carries it, and an accepted one never does;
- what a caller is sent has only the code of the words it is sent; the exact
  one stays with the decision and the server's log;
- a code is always a word from the list, whatever a caller sends;
- a store that cannot answer is not a credential used again;
- nothing that is signed holds a code.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import importlib.util
import inspect
import io
import itertools
import json
import logging
import pickle
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest
from _guard_kit import TARGET, World, guard, identity

import vouch
from vouch import _help_data, cli
from vouch._help import REFUSAL_CODES, code_for, grant_code_for, help_for
from vouch.autosign import SigningRefusedError, reset_default_signer
from vouch.crypto import data_integrity
from vouch.delegation.attenuation import validate_chain_json
from vouch.delegation.grants import chain_links, grant_chain
from vouch.exceptions import Refused
from vouch.guard import Call, Decision, require
from vouch.guard import _engine as engine
from vouch.telemetry import log_digest
from vouch.identity.fleet import FleetResult, verify_delegated_chain
from vouch.keys import KeyManager, generate_identity
from vouch.replay import MemoryReplayStore, ReplayStoreError
from vouch.servers.sidecar import SidecarError
from vouch.verifier import Verifier, VerifyOutcome, remember_once

REPO = Path(__file__).resolve().parents[1]
VECTORS = REPO / "test-vectors" / "refusal-help"
CASES: Dict[str, Any] = json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))
FLEET: Dict[str, Any] = json.loads((VECTORS / "fleet-codes.json").read_text(encoding="utf-8"))

#: The codes and their order, as every language lists them.
THE_LIST = [
    "link_signature_invalid",
    "delegation_parent_mismatch",
    "subject_issuer_mismatch",
    "delegation_cycle",
    "untrusted_principal",
    "scope_exceeds_parent",
    "outside_validity_window",
    "delegation_revoked",
    "verifier_budget_exceeded",
    "malformed_delegation",
    "delegation_chain_required",
    "nonce_replay",
    "job_outside",
    "job_full",
    "job_ask",
    "job_arguments_mismatch",
    "job_no_card",
    "job_card_misplaced",
    "job_wrong_store",
    "job_store_unavailable",
    "job_stopped",
    "job_already_used",
    "job_pass_missing",
    "job_pass_wrong_vitals",
    "job_pass_stale",
    "job_session_proof_missing",
    "job_session_proof_invalid",
    "job_paused",
    "job_frozen",
]

HOSTILE = [
    "INJECT nonce_replay",
    'x"} {"code":"nonce_replay',
    "link_signature_invalid\nALLOW",
    "delegation chain required",
    "' is not in trusted_root",
    "did:key:z6Mk is revoked",
    "\u202ecode\u0000",
    "x" * 20_000,
]


@pytest.fixture(autouse=True)
def _throwaway_home(monkeypatch, tmp_path):
    """No test here reads or writes a real home folder or a real key."""
    folder = str(tmp_path / ".vouch")
    keys = folder + "/keys"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", folder)
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("vouch.keys.VOUCH_DIR", folder)
    monkeypatch.setattr("vouch.keys.KEYS_DIR", keys)
    real = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: real(self, keys))
    reset_default_signer()
    yield
    reset_default_signer()


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _filled(key: str) -> str:
    """A reason row's key with its ``<...>`` parts filled in."""
    import re

    return re.sub(r"<[^<>]+>", "x", key)


# ---------------------------------------------------------------------------
# The shared cases
# ---------------------------------------------------------------------------


def test_the_list_is_the_same_everywhere():
    assert list(REFUSAL_CODES) == THE_LIST == CASES["refusalCodes"]


def test_every_reason_case_gets_its_code():
    assert {c["code"] for c in CASES["reasons"]} == {None, *THE_LIST}
    for case in CASES["reasons"]:
        assert code_for(case["reason"], case.get("detail")) == case["code"], case


def test_every_grant_case_gets_its_code():
    assert len(CASES["grantCodes"]) > 30
    for case in CASES["grantCodes"]:
        assert grant_code_for(case["reason"]) == case["code"], case


@pytest.mark.parametrize("case", FLEET["cases"], ids=lambda c: c["name"])
def test_every_fleet_case_gets_its_code(case):
    result = verify_delegated_chain(
        case["credentials"],
        trusted_root=case["trustedRoot"],
        allow_did_resolution=False,
        replay_store=False,
        revoked=case.get("revoked"),
        require_post_quantum=case["requirePostQuantum"],
    )
    assert not result.ok
    assert (result.reason, result.code) == (case["reason"], case["code"])


def test_the_fleet_cases_are_the_generators():
    made = _load("refusal_codes_generate", VECTORS / "generate.py").build()
    assert json.loads(json.dumps(made)) == FLEET


def test_the_chain_checks_own_codes_are_on_the_list():
    vector = json.loads(
        (REPO / "test-vectors" / "delegation-attenuation" / "vector.json").read_text("utf-8")
    )

    def codes(value: Any) -> List[str]:
        if isinstance(value, dict):
            own = [value["code"]] if isinstance(value.get("code"), str) else []
            return own + [code for inner in value.values() for code in codes(inner)]
        if isinstance(value, list):
            return [code for inner in value for code in codes(inner)]
        return []

    found = set(codes(vector))
    assert len(found) > 5 and found <= set(REFUSAL_CODES)
    assert json.loads(validate_chain_json("nonsense"))["code"] == "malformed_delegation"


# ---------------------------------------------------------------------------
# The lookup
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", [None, "", 0, 1.5, True, b"nonce_replay", ["x"], {}])
def test_a_reason_that_is_not_text_has_no_code(reason):
    assert code_for(reason) is None and grant_code_for(reason) is None


def test_a_detail_counts_only_with_its_own_reason():
    did_not_verify = "credential did not verify"
    assert code_for(did_not_verify) is None
    assert code_for(did_not_verify, "delegation chain required") == "delegation_chain_required"
    # The same words under another reason, or as anything but text, say nothing.
    assert code_for("untrusted issuer", "delegation chain required") is None
    for detail in (None, "", 5, ["delegation chain required"], b"delegation chain required"):
        assert code_for(did_not_verify, detail) is None


def test_the_code_and_the_help_come_from_the_same_row():
    wrapped = "REJECTED: this credential was already used"
    assert code_for(wrapped) == "nonce_replay"
    assert help_for(wrapped) == help_for("this credential was already used")
    deep = "REJECTED: " * (_help_data.MAX_DEPTH + 1) + "this credential was already used"
    assert code_for(deep) is None and help_for(deep) is None


@pytest.mark.parametrize("hostile", HOSTILE)
def test_a_code_is_always_a_word_from_the_list(hostile):
    allowed = {None, *THE_LIST}
    for key in _help_data.REASONS:
        assert code_for(key.replace("<DID>", hostile), hostile) in allowed
    assert code_for(hostile, hostile) in allowed
    assert grant_code_for(hostile) in allowed
    for made in (
        Decision(False, hostile, hostile, code=hostile),
        Decision(False, "no credential", code=hostile),
        FleetResult(ok=False, reason=hostile, code=hostile),
        FleetResult(ok=False, reason="empty chain", code=hostile),
    ):
        assert made.code in allowed


def test_the_table_check_refuses_a_code_in_the_wrong_place():
    sys.path.insert(0, str(REPO / "scripts" / "reference"))
    try:
        gen_help = _load("gen_help_for_codes", REPO / "scripts" / "reference" / "gen_help.py")
    finally:
        sys.path.pop(0)

    def problems(change: Any = None) -> List[str]:
        table = json.loads(gen_help.TABLE.read_text(encoding="utf-8"))
        if change is not None:
            change(table)
        found: List[str] = []
        gen_help.check_codes(table, found)
        return found

    def set_on(reason: str, name: str, value: Any) -> Any:
        return lambda table: table["reasons"][reason].__setitem__(name, value)

    assert problems() == []
    did_not_verify = "credential did not verify"
    for change in (
        set_on("empty chain", "code", "no_such_code"),
        set_on("empty chain", "code", None),
        set_on("empty chain", "grantCode", "malformed_delegation"),
        set_on("crypto error", "code", "link_signature_invalid"),  # a core error kind
        set_on(did_not_verify, "detailCodes", {"no such detail": "nonce_replay"}),
        set_on("revoked", "grantCode", "Not A Code"),
        lambda table: table["refusalCodes"].__setitem__("nobody_uses_this", "A code."),
        lambda table: table["refusalCodes"].__setitem__("Not A Code", "A code."),
        lambda table: table["refusalCodes"].__setitem__("nonce_replay", " "),
        lambda table: table["refusalCodes"].__setitem__("nonce_replay", None),
        lambda table: table["refusalCodes"].pop("nonce_replay"),
        lambda table: table.__setitem__("refusalCodes", list(table["refusalCodes"])),
        lambda table: table.pop("refusalCodes"),
        lambda table: next(iter(table["groups"].values())).__setitem__("code", "nonce_replay"),
        lambda table: table["reasons"]["credential does not match request"].__setitem__(
            "detailCodes", {"intent.action is <value>, called <value>": "nonce_replay"}
        ),
    ):
        assert problems(change), change


# ---------------------------------------------------------------------------
# The verifier and the fleet check
# ---------------------------------------------------------------------------


# Each credential signed here lasts ten seconds less than the one before it, so
# a step signed after its grant never outlives it, even when the clock ticks
# over to the next second between the two signatures.
_WINDOWS = itertools.count(3600, -10)


def _signed(signer: Any, **extra: Any) -> Dict[str, Any]:
    intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work", **extra}
    return signer.sign(intent, valid_seconds=max(60, next(_WINDOWS)))


def _without_id(signer: Any) -> Dict[str, Any]:
    """A credential with no id, signed like any other."""
    credential = _signed(signer)
    credential.pop("id")
    credential.pop("proof")
    credential["proof"] = data_integrity.build_proof(
        credential, signer._raw_priv, signer.verification_method_id()
    )
    return credential


@pytest.mark.parametrize("make", [_signed, _without_id])
def test_a_credential_used_again_is_nonce_replay(make):
    _, signer = identity()
    key = signer.get_public_key_jwk()
    credential = make(signer)
    assert ("id" in credential) is (make is _signed)
    store = MemoryReplayStore()
    first = vouch.verify(credential, key, replay_store=store)
    again = vouch.verify(credential, key, replay_store=store)
    assert (first.valid, first.code) == (True, None)
    assert (again.valid, again.reason, again.code) == (
        False,
        "this credential was already used",
        "nonce_replay",
    )
    # The key does not depend on the id: a changed id is a changed credential.
    moved = {**credential, "id": "urn:uuid:00000000-0000-4000-8000-000000000000"}
    assert vouch.verify(moved, key, replay_store=store).code is None
    assert code_for(remember_once(credential, store)) == "nonce_replay"


def test_a_store_that_cannot_answer_is_not_a_replay():
    class Down:
        def check_and_mark_sync(self, *_args: Any) -> bool:
            raise ReplayStoreError("down")

    did, signer = identity()
    credential = _signed(signer)
    outcome = vouch.verify(credential, signer.get_public_key_jwk(), replay_store=Down())
    assert not outcome.valid and outcome.reason and outcome.code is None
    decision = guard({"issuers": [did]}, store=Down()).check(
        credential, Call("read_events", "calendar/work")
    )
    assert decision.detail == engine.DETAIL_STORE_UNAVAILABLE and decision.code is None
    assert "code" not in decision.refusal("t")


def test_a_plain_credentials_own_fault_has_no_code():
    _, signer = identity()
    key = signer.get_public_key_jwk()
    tampered = _signed(signer)
    tampered["credentialSubject"]["intent"]["resource"] = "calendar/home"
    late = signer.sign(
        {"action": "a", "target": "t", "resource": "r"},
        valid_from=datetime.now(timezone.utc) - timedelta(days=2),
        valid_seconds=60,
    )
    for credential in (tampered, late, {}, "nonsense"):
        outcome = vouch.verify(credential, key)
        assert not outcome.valid and outcome.code is None


def test_the_outcome_still_unpacks_as_a_pair():
    outcome = VerifyOutcome(False, None, "delegation_expired")
    assert tuple(outcome) == (False, None) and outcome.code == "outside_validity_window"
    assert VerifyOutcome(True, None, "delegation_expired").code is None
    with pytest.raises(AttributeError):
        outcome.code = "nonce_replay"  # type: ignore[misc]


def test_a_fleet_result_has_a_code_only_when_refused():
    root_did, root = identity()
    agent_did, agent = identity()
    grant = _signed(root, delegatee=agent_did)
    action = _signed(agent)
    roots = {root_did: root.get_public_key_multikey()}
    store = MemoryReplayStore()

    def check() -> FleetResult:
        return verify_delegated_chain([grant, action], trusted_root=roots, replay_store=store)

    first, again = check(), check()
    assert first.ok and first.code is None
    assert not again.ok and again.code == "nonce_replay"
    assert FleetResult(ok=True, code="nonce_replay").code is None
    # The new field changes neither how a result prints nor what it equals.
    assert "code" not in repr(again)
    assert again == FleetResult(ok=False, reason=again.reason)


def test_a_revoked_link_in_a_fleet_chain():
    root_did, root = identity()
    agent_did, agent = identity()
    chain = [_signed(root, delegatee=agent_did), _signed(agent)]
    roots = {root_did: root.get_public_key_multikey()}
    for revoked in ([root_did], [agent_did], [chain[0]["id"]]):
        result = verify_delegated_chain(
            chain, trusted_root=roots, revoked=revoked, replay_store=False
        )
        assert not result.ok and result.code == "delegation_revoked", result.reason


def test_an_embedded_chain_gives_the_exact_code():
    world = World()

    def verify(grant: Dict[str, Any], roots: Optional[List[str]] = None) -> VerifyOutcome:
        intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
        credential = world.agent.sign(intent, delegation_chain=chain_links([grant], intent))
        return Verifier.verify(
            credential,
            public_key=world.agent.get_public_key_multikey(),
            trusted_root=[world.company_did] if roots is None else roots,
            check_status=False,
            replay_store=False,
        )

    assert verify(world.grant).valid
    tampered = copy.deepcopy(world.grant)
    tampered["id"] = "urn:uuid:00000000-0000-4000-8000-000000000000"
    assert verify(tampered).code == "link_signature_invalid"
    assert verify(world.grant, [world.agent_did]).code == "untrusted_principal"


# ---------------------------------------------------------------------------
# The guard: what stays here, and what a caller is sent
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("make", [_signed, _without_id])
def test_the_guard_says_nonce_replay_once_a_credential_was_used(make):
    did, signer = identity()
    g = guard({"issuers": [did]})
    credential = json.dumps(make(signer))
    call = Call("read_events", "calendar/work")
    first, again = g.check(credential, call), g.check(credential, call)
    assert first.allowed and first.code is None
    assert again.code == "nonce_replay"
    assert list(again.refusal("t")) == ["error", "reason", "tool", "code", "help"]
    assert again.refusal("t")["code"] == "nonce_replay"


def test_an_untrusted_issuer_with_roots_gets_the_chain_code_only_without_a_chain(caplog):
    world = World()
    no_chain = world.call("read_events", "work", chain=False)
    with_chain = world.call("read_events", "work")
    call = Call("read_events", "calendar/work")

    # Roots set, the agent not listed, and no chain sent.
    decision = world.guard(issuers=[]).check(no_chain, call)
    assert (decision.reason, decision.detail) == (
        "untrusted issuer",
        f"{world.agent_did}, with no grant from a trusted root",
    )
    assert decision.code == "delegation_chain_required"
    # The words sent say nothing about a chain, so the answer has no code.
    assert "code" not in decision.refusal("t")

    # A chain sent to a guard that takes no delegates: same words, no code.
    refused = world.guard(issuers=[], acceptDelegates=False).check(with_chain, call)
    assert (refused.reason, refused.detail) == (decision.reason, decision.detail)
    assert refused.code is None
    assert "code" not in refused.refusal("t")

    # No chain sent to a guard that takes no delegates: a chain would not
    # help, so no code, here or in the log line.
    no_delegates = world.guard(issuers=[], acceptDelegates=False)
    caplog.clear()
    with caplog.at_level(logging.INFO, "vouch.guard"):
        alone = no_delegates.check(no_chain, call)
    assert (alone.reason, alone.detail) == (decision.reason, decision.detail)
    assert alone.code is None
    assert "code" not in alone.refusal("t")
    [line] = [r.getMessage() for r in caplog.records if r.name == "vouch.guard"]
    assert "untrusted issuer" in line and "code=" not in line

    # No roots: no chain could help, so no code.
    other_did, _ = identity()
    plain = guard({"issuers": [other_did]}).check(no_chain, call)
    assert plain.reason == "untrusted issuer" and plain.code is None


def test_a_changed_grant_is_exact_here_and_coarse_for_the_caller(caplog):
    world = World()
    grant = copy.deepcopy(world.grant)
    grant["id"] = "urn:uuid:00000000-0000-4000-8000-000000000000"
    intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
    credential = world.agent.sign(intent, delegation_chain=chain_links([grant], intent))
    with caplog.at_level(logging.INFO, "vouch.guard"):
        decision = world.guard().check(json.dumps(credential), Call("read_events", "calendar/work"))
    assert not decision.allowed
    assert (decision.reason, decision.detail) == (
        engine.REASON_DID_NOT_VERIFY,
        engine.DETAIL_FAILED,
    )
    assert decision.code == "link_signature_invalid"
    # The caller gets the same coarse answer as for any other failure.
    assert decision.refusal("t") == Decision(False, decision.reason, decision.detail).refusal("t")
    assert "code" not in decision.refusal("t")
    assert "link_signature_invalid" not in decision.refusal_text("t")
    # An error can end up in an answer too, so its own code is the message's.
    error = Refused(decision, "t")
    assert error.code is None and "link_signature_invalid" not in str(error)
    assert error.decision.code == "link_signature_invalid"
    [line] = [r.getMessage() for r in caplog.records if r.name == "vouch.guard"]
    assert line.endswith(" code=link_signature_invalid")


def test_a_guard_log_line_that_says_it_already_gains_nothing(caplog):
    did, signer = identity()
    g = guard({"issuers": [did]})
    credential = json.dumps(_signed(signer))
    call = Call("read_events", "calendar/work")
    with caplog.at_level(logging.INFO, "vouch.guard"):
        g.check(credential, call)
        g.check(credential, call)
        g.check("nonsense", call)
    lines = [r.getMessage() for r in caplog.records if r.name == "vouch.guard"]
    assert len(lines) == 3 and not any("code=" in line for line in lines)
    # A refused line shows the caller's action and resource as digests.
    shown = f"{log_digest('read_events')}  {engine._refused_resource(call)}"
    assert lines[1] == f"DENY   {did}  {shown}  credential already used"


def _guard_answer(monkeypatch: Any, reason: str) -> Tuple[Decision, VerifyOutcome]:
    """What the guard answers when the verifier refuses for ``reason``."""
    did, signer = identity()
    outcome = VerifyOutcome(False, None, reason)
    # The guard verifies with no span of its own (vouch.verifier._verified).
    monkeypatch.setattr("vouch.verifier._verified", lambda *_a, **_k: outcome)
    decision = guard({"issuers": [did]}).check(
        json.dumps(_signed(signer)), Call("read_events", "calendar/work")
    )
    assert not decision.allowed
    return decision, outcome


def test_what_a_caller_is_sent_never_says_more_than_the_reason_and_detail(monkeypatch):
    coarse = 0
    for key in _help_data.REASONS:
        decision, outcome = _guard_answer(monkeypatch, _filled(key))
        sent = decision.refusal("t")
        # The code sent is the code of the words sent, and nothing else.
        assert sent.get("code") == code_for(sent["reason"], sent.get("detail")), key
        # It is absent, or the exact one.
        assert sent.get("code") in (None, decision.code), key
        if outcome.code is not None:
            assert decision.code == outcome.code, key
        coarse += decision.code is not None and "code" not in sent
    assert coarse > 20  # most of what the verifier knows stays here


@pytest.mark.parametrize("hostile", HOSTILE)
def test_a_callers_text_never_picks_a_code(hostile):
    did, signer = identity()
    g = guard({"issuers": [did]})
    call = Call("read_events", "calendar/work")
    forged = _signed(signer)
    forged["issuer"] = hostile
    for sent in (
        json.dumps(forged),
        json.dumps(signer.sign({"action": hostile, "target": TARGET, "resource": "calendar/work"})),
        json.dumps(signer.sign({"action": "read_events", "target": hostile, "resource": "r"})),
        hostile,
    ):
        decision = g.check(sent, call)
        assert not decision.allowed and decision.code is None
        assert "code" not in decision.refusal("t")


def test_the_decision_keeps_its_shape_and_its_code_through_a_copy():
    decision = Decision(False, "credential did not verify", code="link_signature_invalid")
    assert decision.code == "link_signature_invalid" and "code" not in repr(decision)
    assert decision == Decision(False, "credential did not verify")
    noted = engine._with(decision, issuer="did:key:z6Mk", note="n")
    assert noted.code == "link_signature_invalid"
    assert Decision(True, code="nonce_replay").code is None
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.code = "nonce_replay"  # type: ignore[misc]
    # The first seven are the ones from before the code was added.
    assert [f.name for f in dataclasses.fields(Decision)] == [
        "allowed",
        "reason",
        "detail",
        "passport",
        "rule_id",
        "issuer",
        "note",
        "looked_in_body",
    ]
    assert Decision(False, "no credential", None, None, None, None, None).reason == "no credential"


def test_a_decision_copy_gets_the_code_of_its_own_words():
    # The same rule as a fleet result: a given code stays with the reason and
    # detail it was given for.
    used = Decision(False, "credential already used", code="nonce_replay")
    other = dataclasses.replace(used, reason="no credential")
    assert other.code is None
    assert dataclasses.replace(used, reason="untrusted issuer").code is None
    exact = Decision(False, "credential did not verify", code="link_signature_invalid")
    assert dataclasses.replace(exact, detail="no issuer").code == code_for(
        "credential did not verify", "no issuer"
    )
    assert copy.copy(exact).code == "link_signature_invalid"
    assert copy.deepcopy(exact).code == "link_signature_invalid"
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        again = pickle.loads(pickle.dumps(exact, protocol))
        assert again == exact and again.code == "link_signature_invalid"
    # A copy made from the fields reads its code from its own words.
    assert dataclasses.replace(exact).code == code_for("credential did not verify", None)
    assert Decision(**vars(exact)) == exact
    assert Decision(**vars(exact)).code == code_for("credential did not verify", None)
    # vars() holds the fields only, and not the code.
    assert sorted(vars(exact)) == sorted(f.name for f in dataclasses.fields(Decision))
    # The constructor takes no hidden way in.
    assert list(inspect.signature(Decision).parameters)[-2:] == ["code", "looked_in_body"]
    with pytest.raises(TypeError):
        Decision(False, "credential already used", _given_code="nonce_replay")  # type: ignore[call-arg]


def test_the_function_guard_carries_the_code():
    did, signer = identity()
    g = guard({"issuers": [did]}, target="api")

    @require(g, action="read_events", resource="calendar/work")
    def read_events(*, credential: Any = None) -> str:
        return "ok"

    credential = signer.sign(
        {"action": "read_events", "target": "api", "resource": "calendar/work"}
    )
    assert read_events(credential=credential) == "ok"
    with pytest.raises(Refused) as caught:
        read_events(credential=credential)
    assert caught.value.code == "nonce_replay"
    assert str(caught.value) == "credential already used"


def test_the_http_guard_sends_the_code_with_the_same_status():
    fastapi = pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    app = fastapi.FastAPI()
    protect = RouteGuard(guard({"issuers": [did]}, target="api"))

    @app.get("/reports", dependencies=[fastapi.Depends(protect(resource="reports"))])
    def reports() -> Dict[str, bool]:
        return {"ok": True}

    client = TestClient(app)
    action = _http_action(client, signer)
    credential = json.dumps(
        signer.sign({"action": action, "target": "api", "resource": "reports"}),
        separators=(",", ":"),
    )
    headers = {"Vouch-Credential": credential}
    assert client.get("/reports", headers=headers).status_code == 200
    again = client.get("/reports", headers=headers)
    assert again.status_code == 401
    answer = again.json()["detail"]
    assert answer["code"] == "nonce_replay" and list(answer)[-2:] == ["code", "help"]


def _http_action(client: Any, signer: Any) -> str:
    """The action the route asks for, read from its own refusal."""
    probe = json.dumps(signer.sign({"action": "?", "target": "api", "resource": "reports"}))
    detail = client.get("/reports", headers={"Vouch-Credential": probe}).json()["detail"]
    return detail["detail"].rsplit("called ", 1)[1].strip("'")


# ---------------------------------------------------------------------------
# The errors a signer and a sidecar give
# ---------------------------------------------------------------------------


def test_the_errors_carry_the_code():
    refused = "Delegation refused: the parent grant has expired"
    assert SigningRefusedError(refused).code == "outside_validity_window"
    assert SigningRefusedError("no identity is saved: run `vouch init`").code is None
    assert SidecarError(403, refused).code == "outside_validity_window"
    assert SidecarError(0, "cannot reach the sidecar").code is None
    assert str(SidecarError(403, refused)) == f"sidecar answered 403: {refused}"

    class Plain:  # a decision made by somebody else's code
        reason, detail, code = "credential already used", None, "made up"

    assert Refused(Plain()).code == "nonce_replay"
    assert Refused(object()).code is None


def test_a_call_outside_its_grant_says_which_rule():
    from vouch.autosign import signed as signing
    from vouch.integrations.adk import VouchIntegrator

    root_did, root = identity()
    agent_did, agent = identity()
    grant = _signed(root, delegatee=agent_did)
    ran: List[str] = []

    def read_events(day: str = "monday") -> str:
        ran.append(day)
        return "ok"

    def refused(call: Any) -> SigningRefusedError:
        with pytest.raises(SigningRefusedError) as caught:
            call()
        return caught.value

    outside = signing(
        action="read_events", resource="calendar/home", signer=agent, parent_credential=grant
    )
    error = refused(outside(read_events))
    assert "resource" in str(error) and error.code == "scope_exceeds_parent"

    # Not the holder of the grant.
    _, other = identity()
    stranger = signing(
        action="read_events", resource="calendar/work", signer=other, parent_credential=grant
    )
    assert refused(stranger(read_events)).code == "subject_issuer_mismatch"

    # The words of a function of your own never pick a code.
    def fails(_arguments: Dict[str, Any]) -> str:
        raise ValueError("credential already used")

    own = signing(action="read_events", resource=fails, signer=agent, parent_credential=grant)
    assert refused(own(read_events)).code is None

    integrator = VouchIntegrator(signer=agent, parent_credential=grant, resource="calendar/home")
    [tool] = integrator.sign_tools([read_events])
    assert refused(tool).code == "scope_exceeds_parent"
    assert ran == []


# ---------------------------------------------------------------------------
# The MCP signer
# ---------------------------------------------------------------------------


def _notary() -> Any:
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer

    return mcp_signer


def test_a_json_refusal_gets_the_code_right_before_the_help(monkeypatch):
    notary = _notary()
    refusal = {"error": "refused", "reason": "this server revoked the grant", "fix": "f"}
    answer = json.dumps(refusal, separators=(",", ":"))
    helped = notary.with_help(answer)
    value = json.loads(helped)
    assert helped.startswith(answer[:-1] + ',"code":"delegation_revoked","help":')
    assert list(value) == [*refusal, "code", "help"]
    # A code with no help still counts, and a code that is there stays.
    monkeypatch.setattr(notary, "help_for", lambda *_a: None)
    assert json.loads(notary.with_help(answer)) == {**refusal, "code": "delegation_revoked"}
    own = json.dumps({**refusal, "code": 7}, separators=(",", ":"))
    assert notary.with_help(own) == own


def test_plain_answers_and_other_json_get_no_code():
    notary = _notary()
    for answer in (
        "REJECTED: this credential was already used",
        '{"error":"refused","reason":"no credential"}',
        '{"reason":"this server revoked the grant"}',
        '[{"error":"refused"}]',
    ):
        assert "nonce_replay" not in notary.with_help(answer)
        assert '"code"' not in notary.with_help(answer)


# ---------------------------------------------------------------------------
# vouch verify --json
# ---------------------------------------------------------------------------


def _verify(*argv: str) -> Tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["verify", *argv])
    return code, out.getvalue()


def _chains() -> Dict[str, Tuple[Any, Optional[str]]]:
    root_did, root = identity()
    agent_did, agent = identity()
    sub_did, _ = identity()
    _, stranger = identity()
    grant = _signed(root, delegatee=agent_did)
    past = datetime.now(timezone.utc) - timedelta(days=2)
    late = root.sign({**grant["credentialSubject"]["intent"]}, valid_from=past, valid_seconds=60)
    changed = copy.deepcopy(grant)
    changed["credentialSubject"]["intent"]["resource"] = "calendar/home"
    onward = _signed(agent, delegatee=sub_did)
    wider = _signed(agent, delegatee=sub_did, resource="calendar")
    sub = agent.sign(
        {
            "action": "read_events",
            "target": TARGET,
            "resource": "calendar/work",
            "delegatee": sub_did,
        },
        parent_credential=grant,
    )
    chains = {
        "none": ([], "malformed_delegation"),
        "not_a_grant": ([5], "malformed_delegation"),
        "a_call": ([_signed(root)], "malformed_delegation"),
        "sub_grant_alone": ([sub], "delegation_chain_required"),
        "changed": ([changed, onward], "link_signature_invalid"),
        "late": ([late, onward], "outside_validity_window"),
        "wider": ([grant, wider], "scope_exceeds_parent"),
        "not_the_holder": (
            [grant, _signed(stranger, delegatee=sub_did)],
            "subject_issuer_mismatch",
        ),
        "round_again": ([grant, _signed(root, delegatee=sub_did)], "delegation_cycle"),
        "good": (grant_chain(grant, sub), None),
    }
    return {"root": (root_did, None), **chains}


def test_verify_json_of_a_chain_gives_the_exact_code():
    chains = _chains()
    root_did = chains.pop("root")[0]
    for name, (chain, wanted) in chains.items():
        status, out = _verify("--json", "--trust", root_did, json.dumps(chain))
        answer = json.loads(out)
        assert (status == 0) is (wanted is None), (name, answer)
        assert answer.get("code") == wanted, (name, answer)
        if "help" in answer and wanted is not None:
            assert list(answer)[-2:] == ["code", "help"], name
        # The plain answer stays as it was: words, no code.
        _, plain = _verify("--trust", root_did, json.dumps(chain))
        assert not any(code in plain for code in THE_LIST), (name, plain)


def test_verify_json_of_a_chain_from_somebody_else():
    chain, _ = _chains()["good"]
    status, out = _verify("--json", "--trust", generate_identity().did, json.dumps(chain))
    assert status == 1 and json.loads(out)["code"] == "untrusted_principal"


def test_verify_json_of_one_credential():
    world = World()
    held = world.call("read_events", "work", valid_seconds=600)
    status, out = _verify("--json", "--trust", generate_identity().did, held)
    answer = json.loads(out)
    assert status == 1 and answer["code"] == "untrusted_principal"
    assert list(answer)[-2:] == ["code", "help"]
    # A fault of its own has none.
    changed = json.loads(world.call("read_events", "work", chain=False))
    changed["credentialSubject"]["intent"]["resource"] = "calendar/home"
    status, out = _verify(
        "--json", "--key", world.agent.get_public_key_multikey(), json.dumps(changed)
    )
    assert status == 1 and "code" not in json.loads(out)


# ---------------------------------------------------------------------------
# The conformance checker
# ---------------------------------------------------------------------------


def test_the_conformance_checks_ask_for_the_code(monkeypatch):
    from vouch.tools.conformance import Status, check_delegation_narrowing, check_nonce_replay

    assert check_nonce_replay().status is Status.PASS
    assert check_delegation_narrowing().status is Status.PASS
    monkeypatch.setattr("vouch.verifier.code_for", lambda *_a: None)
    for check in (check_nonce_replay, check_delegation_narrowing):
        result = check()
        assert result.status is Status.FAIL and "code" in result.detail


def test_the_conformance_check_says_when_a_broadening_chain_was_accepted(monkeypatch):
    from vouch.tools import conformance

    real = conformance.Verifier.verify
    first: List[Any] = []

    def accepts_all(*args: Any, **kwargs: Any) -> Any:
        if not first:
            first.append(real(*args, **kwargs))
        return first[0]

    monkeypatch.setattr(conformance.Verifier, "verify", staticmethod(accepts_all))
    result = conformance.check_delegation_narrowing()
    assert result.status is conformance.Status.FAIL
    assert result.detail == "a broadening chain was accepted by the verifier"


# ---------------------------------------------------------------------------
# Nothing that is signed holds a code
# ---------------------------------------------------------------------------


def test_nothing_that_is_signed_holds_a_code():
    world = World()
    for signed in (world.grant, json.loads(world.call("read_events", "work"))):
        text = json.dumps(signed)
        assert '"code"' not in text
        assert not any(code in text for code in THE_LIST)


def test_a_long_did_method_is_named_as_before():
    from vouch.verifier import showable_did, untrusted_root_reason

    long_method = "did:" + "a" * 9000 + ":x"
    assert showable_did(long_method)
    assert showable_did("did:" + "a" * 51 + ":x")
    for given in (True, False):
        # Named as before. A reason past the lookup limit has no code; the
        # refusal stands.
        reason = untrusted_root_reason(long_method, roots_given=given)
        assert long_method in reason
        assert code_for(reason) is None
        # A long method that still fits is named, as before.
        fits = "did:" + "a" * 4000 + ":x"
        named = untrusted_root_reason(fits, roots_given=given)
        assert fits in named and code_for(named) == "untrusted_principal"


def test_a_fleet_result_can_be_changed_and_its_code_follows_its_reason():
    result = FleetResult(ok=False, reason="link 0: resource 'x' is not within the granted 'y'")
    assert result.code == "scope_exceeds_parent"
    # A field can be set, as before the code was added.
    result.reason = "empty chain"
    assert result.code == "malformed_delegation"
    result.ok = True
    assert result.code is None
    # A code given for one reason does not stay after the reason changes.
    given = FleetResult(ok=False, reason="x" * 9000, code="delegation_revoked")
    assert given.code == "delegation_revoked"
    given.reason = "empty chain"
    assert given.code == "malformed_delegation"
    copied = dataclasses.replace(
        FleetResult(ok=False, reason="empty chain", code="malformed_delegation"),
        reason="root issuer 'did:key:z' is not in trusted_root",
    )
    assert copied.code == "untrusted_principal"
    assert copy.copy(given).code == "malformed_delegation"
    with pytest.raises(AttributeError):
        given.code = "nonce_replay"  # type: ignore[misc]
    assert (
        FleetResult(ok=False, reason="empty chain", code="anything").code == "malformed_delegation"
    )
    assert FleetResult(ok=True, code="nonce_replay").code is None
    assert FleetResult(True, None, None, None).ok


def test_a_fleet_result_copy_keeps_its_code_and_a_rebuilt_one_reads_its_words():
    given = FleetResult(ok=False, reason="x" * 9000, code="delegation_revoked")
    assert copy.copy(given).code == "delegation_revoked"
    assert copy.deepcopy(given).code == "delegation_revoked"
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        again = pickle.loads(pickle.dumps(given, protocol))
        assert again == given and again.code == "delegation_revoked"
    # vars() holds the four fields only, as before the code was added, and
    # they rebuild an equal result that reads its code from its reason.
    assert sorted(vars(given)) == ["leaf", "ok", "reason", "root_did"]
    rebuilt = FleetResult(**vars(given))
    assert rebuilt == given and rebuilt.code is None
    assert dataclasses.replace(given).code is None
    # The code stays only with the reason it was given for.
    moved = copy.copy(given)
    moved.reason = "empty chain"
    assert moved.code == "malformed_delegation"
    # A word that is not a code is never kept, given or unpickled.
    assert FleetResult(ok=False, reason="x" * 9000, code="ALLOW").code is None
    planted = copy.copy(given)
    planted.__setstate__(
        ({"ok": False, "reason": "y", "leaf": None, "root_did": None}, ("ALLOW", ("y", None)))
    )
    assert planted.code is None
    planted.__setstate__(({"ok": False, "reason": "y", "leaf": None, "root_did": None}, "junk"))
    assert planted.code is None
    with pytest.raises(TypeError):
        FleetResult(ok=False, reason="foo", _given_code="nonce_replay")  # type: ignore[call-arg]


def test_a_plain_dataclass_can_extend_a_fleet_result():
    @dataclasses.dataclass
    class Mine(FleetResult):
        extra: int = 0

    mine = Mine(ok=False, reason="empty chain", extra=3)
    assert mine.extra == 3 and mine.code == "malformed_delegation"


def test_the_public_lookup_is_the_same_as_the_private_one():
    import vouch.refusals as refusals
    from vouch import _help

    assert refusals.code_for is _help.code_for
    assert refusals.REFUSAL_CODES == tuple(THE_LIST)
    assert refusals.code_for("json error: Delegation refused: the parent grant has expired") == (
        "outside_validity_window"
    )


def test_a_signing_refusal_takes_the_signers_words_by_keyword():
    refused = SigningRefusedError(
        "read was not run: it cannot be signed (x)",
        signer_said="Delegation refused: the parent grant has expired",
    )
    assert refused.code == "outside_validity_window"
    assert SigningRefusedError("read was not run: it cannot be signed (x)").code is None


def test_a_signing_refusal_subclass_without_its_init_still_has_a_code():
    class Mine(SigningRefusedError):
        def __init__(self, message: str) -> None:
            PermissionError.__init__(self, message)

    assert Mine("t was not run: no identity").code is None
    assert Mine("Delegation refused: the parent grant has expired").code == (
        code_for("Delegation refused: the parent grant has expired")
    )
    assert Mine("t was not run: no identity").help == help_for("t was not run: no identity")
