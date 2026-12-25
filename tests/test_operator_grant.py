"""``VOUCH_GRANT``: the operator names the grant an agent signs under.

Every client that signs a call asks one helper (``vouch/_operator_grant.py``)
at the start of the call, so the rules of a grant given in code (``parent=``)
hold: what is outside it is refused and does not run.
"""

import asyncio
import gc
import json
import logging
import os
import random
import signal
import sys
import threading
import time

import pytest

import vouch
from vouch import Agent, KeyPair, Signer, _operator_grant, autosign, timefmt
from vouch.autosign import SigningRefusedError, current_credential, reset_default_signer
from vouch.cli import main as cli_main


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for name in ("VOUCH_GRANT", "VOUCH_DID", "VOUCH_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    monkeypatch.setattr(_operator_grant, "_TOLD", set())
    monkeypatch.setattr(_operator_grant, "_LAST_NAMED", {})
    reset_default_signer()
    yield
    reset_default_signer()


class Process:
    """A program whose own identity is ``me``, and an owner's grant for it."""

    def __init__(self, monkeypatch, tmp_path):
        self.owner = Agent(persist=False)
        self.me = Agent(persist=False, allow_key_export=True)
        self.path = tmp_path / "grant.json"
        self.env = monkeypatch
        monkeypatch.setenv("VOUCH_KEY", self.me.private_key_jwk)
        monkeypatch.setenv("VOUCH_GRANT", str(self.path))
        self.hand()

    def hand(self, **over):
        given = {
            "action": "read",
            "target": "files",
            "resource": "reports",
            "to": self.me.did,
            "valid_seconds": 600,
            **over,
        }
        with self.env.context() as elsewhere:  # the owner runs somewhere else
            elsewhere.delenv("VOUCH_GRANT")
            grant = self.owner.delegate(**given)
        self.path.write_text(json.dumps(grant))
        return grant

    def hand_ended(self):
        """Hand a grant that has ended by the time this returns. A grant's
        times are whole seconds, the fraction dropped, so a grant of one
        second can end before the owner gets it back on a slow machine. This
        one is for two seconds, and the wait is for its own end."""
        ends = seconds_left(self.hand(valid_seconds=2))
        time.sleep(max(0.0, ends) + 0.1)


@pytest.fixture
def process(monkeypatch, tmp_path):
    return Process(monkeypatch, tmp_path)


def seconds_left(grant):
    """The seconds until ``grant`` ends, as written in it."""
    return timefmt.parse_protocol_time_ns(grant["validUntil"]) / 1e9 - time.time()


def _links(credential):
    return credential["credentialSubject"].get("delegationChain") or []


# -- how each client runs one call ------------------------------------------------


def _signed(name, resource, **settings):
    ran = []

    def body(doc, amount=0):
        ran.append(doc)
        return "ran"

    body.__name__ = name
    return ran, vouch.signed(body, resource=resource, **settings)


def _run_signed(name, **settings):
    ran, tool = _signed(name, "reports/{doc}", **settings)
    tool("q3")
    return ran


def _run_sign_tools(name, **settings):
    ran, _ = _signed(name, None)

    def body(doc, amount=0):
        ran.append(doc)

    body.__name__ = name
    (tool,) = vouch.sign_tools([body], resource="reports/{doc}", **settings)
    tool("q3")
    return ran


def _run_openai(name, **settings):
    from vouch.integrations.openai import signed_tool

    ran = []

    def body(doc, amount=0):
        ran.append(doc)

    body.__name__ = name
    signed_tool(body, resource="reports/{doc}", **settings)("q3")
    return ran


def _run_adk(name, **settings):
    from vouch.integrations.adk import VouchIntegrator

    ran = []

    def body(doc, amount=0):
        ran.append(doc)

    body.__name__ = name
    integration = VouchIntegrator(resource="reports/{doc}", **settings)
    integration.sign_tools([body])[0]("q3")
    return ran


def _run_call_signer(name, **settings):
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    ran = []

    def body(doc, amount=0):
        ran.append(doc)

    signer = CallSigner("test", on_refused="raise", resource="reports/{doc}", **settings)
    wrap_callable(body, name, signer)("q3")
    return ran


CLIENTS = [_run_signed, _run_sign_tools, _run_openai, _run_adk, _run_call_signer]


def _refused(run, *args, **settings):
    """The refusal, with proof that nothing ran and nothing was signed."""
    with pytest.raises(PermissionError) as error:
        run(*args, **settings)
    return str(error.value)


@pytest.mark.parametrize("run", CLIENTS)
def test_every_client_signs_under_the_operators_grant(process, run):
    assert run("read") == ["q3"]
    credential = current_credential()
    assert credential["issuer"] == process.me.did
    # The grant's target is the default one, as under parent=.
    assert credential["credentialSubject"]["intent"]["target"] == "files"
    assert [link["issuer"] for link in _links(credential)] == [process.owner.did]


@pytest.mark.parametrize("run", CLIENTS)
@pytest.mark.parametrize("granted", (True, False))
def test_an_agent_can_be_the_signer_as_well_as_its_signer(process, monkeypatch, run, granted):
    if not granted:
        monkeypatch.delenv("VOUCH_GRANT")
    for own in (process.me, process.me.signer):
        assert run("read", signer=own) == ["q3"]
        credential = current_credential()
        assert credential["issuer"] == process.me.did
        assert bool(_links(credential)) is granted
    if granted:
        assert "grant VOUCH_GRANT names" in _refused(run, "write", signer=process.me)


def test_an_agent_can_be_the_signer_of_an_intent_and_of_a_grant(process):
    signed = vouch.sign_intent("read", target="files", resource="reports/q3", signer=process.me)
    assert [link["issuer"] for link in _links(signed)] == [process.owner.did]
    helper = Agent(persist=False)
    handed = vouch.delegate(
        to=helper.did, action="read", target="files", resource="reports/q3", signer=process.me
    )
    assert [grant["issuer"] for grant in handed] == [process.owner.did, process.me.did]


@pytest.mark.parametrize("run", CLIENTS)
def test_a_call_the_grant_does_not_cover_does_not_run(process, run):
    assert "grant VOUCH_GRANT names" in _refused(run, "write")
    process.hand(max_spend=10)
    assert "maxSpend" in _refused(run, "read")
    assert "maxSpend" in _refused(run, "read", amount=lambda _: 11)
    assert run("read", amount=lambda _: 10) == ["q3"]


@pytest.mark.parametrize("run", CLIENTS)
def test_a_grant_that_cannot_be_used_stops_every_call(process, run, tmp_path):
    for value, why in [
        ("", "set but empty"),
        ("  ", "set but empty"),
        (process.path.read_text(), "takes the path"),
        (str(tmp_path / "none.json"), "No such file"),
        (str(tmp_path), "not a file"),
    ]:
        process.env.setenv("VOUCH_GRANT", value)
        assert why in _refused(run, "read")
        assert current_credential() is None
    process.env.setenv("VOUCH_GRANT", str(process.path))
    for text, why in [
        ("", "not JSON"),
        ("grant", "not JSON"),
        ("[]", "not a grant"),
        ('"x"', "not a grant"),
        ("[" * 100_000, "not JSON"),
        ('{"a": 1}', "cannot be signed under the grant"),
        ('[{"credentialSubject": 7}]', "cannot be signed under the grant"),
        ('{"a": "' + "x" * _operator_grant.MAX_GRANT_FILE_BYTES + '"}', "too large"),
    ]:
        process.path.write_text(text)
        assert why in _refused(run, "read"), text[:40]
    process.path.write_bytes(b'{"a": "\xff"}')
    assert "UTF-8" in _refused(run, "read")


@pytest.mark.parametrize("run", CLIENTS)
def test_an_expired_grant_stops_the_call(process, run):
    process.hand_ended()
    assert "expired" in _refused(run, "read")


@pytest.mark.parametrize("run", CLIENTS)
def test_a_grant_for_another_agent_stops_the_call(process, run):
    other = Agent(persist=False)
    process.hand(to=other.did)
    why = _refused(run, "read")
    assert other.did in why and process.me.did in why


@pytest.mark.parametrize("run", CLIENTS)
def test_without_an_identity_the_call_does_not_run(process, run):
    process.env.delenv("VOUCH_KEY")
    reset_default_signer()
    assert "no identity" in _refused(run, "read")


@pytest.mark.parametrize("run", CLIENTS)
def test_a_grant_given_in_code_comes_first(process, run):
    wider = process.owner.delegate(
        action=["read", "write"], target="files", resource="reports", to=process.me.did
    )
    assert run("write", parent=wider) == ["q3"]
    process.path.unlink()
    assert run("read", parent=wider) == ["q3"]


def test_the_grant_is_read_again_for_each_call(process):
    ran, tool = _signed("read", "reports/{doc}")
    tool("q1")
    process.hand(resource="reports/q9")
    with pytest.raises(SigningRefusedError):
        tool("q1")
    process.hand()
    tool("q2")
    process.path.unlink()
    with pytest.raises(SigningRefusedError):
        tool("q3")
    assert ran == ["q1", "q2"]


def test_a_grant_chain_and_a_file_with_a_byte_order_mark(process):
    manager = Agent(persist=False)
    first = process.owner.delegate(
        action="read", target="files", resource="reports", to=manager.did, valid_seconds=600
    )
    second = manager.delegate(
        action="read",
        target="files",
        resource="reports/q3",
        to=process.me.did,
        parent_credential=first,
    )
    chain = vouch.grant_chain(first, second)
    process.path.write_text("\ufeff" + json.dumps(chain), encoding="utf-8")
    assert _run_signed("read") == ["q3"]
    assert len(_links(current_credential())) == 2


# -- whose grant it is ---------------------------------------------------------------


@pytest.mark.parametrize("run", CLIENTS)
def test_the_own_identity_passed_as_signer_still_uses_the_grant(process, run):
    run("read", signer=process.me.signer)
    assert len(_links(current_credential())) == 1
    assert "grant VOUCH_GRANT names" in _refused(run, "write", signer=process.me.signer)


def test_another_signer_does_not_use_it_and_the_log_says_so_once(process, caplog):
    other = Agent(persist=False)
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        _run_signed("write", signer=other.signer)
        assert not _links(current_credential())
        _run_signed("write", signer=other.signer)
        assert other.sign(action="write", target="files", resource="x")
    lines = [r.getMessage() for r in caplog.records if "VOUCH_GRANT" in r.getMessage()]
    assert len(lines) == 1 and other.did in lines[0] and process.me.did in lines[0]


@pytest.mark.parametrize("broken", [None, "", "{", "{}"])
def test_no_signer_gets_round_a_grant_file_that_cannot_be_read(process, broken):
    """Nobody knows whose grant it holds, so it may be this signer's."""
    process.path.unlink()
    if broken is not None:
        process.path.write_text(broken)
    named = Signer(process.me.private_key_jwk, did="did:web:agent.example.com")
    for signer in (named, Agent(persist=False).signer):
        with pytest.raises(SigningRefusedError):
            _run_signed("write", signer=signer)
        with pytest.raises(ValueError):
            vouch.sign_intent("write", target="files", resource="x", signer=signer)


def test_once_the_grant_was_seen_to_be_for_another_a_broken_file_stops_only_that_one(process):
    other = Agent(persist=False)
    assert _run_signed("write", signer=other.signer) == ["q3"]
    process.path.write_text("{")
    assert _run_signed("write", signer=other.signer) == ["q3"]
    with pytest.raises(SigningRefusedError):
        _run_signed("read")


def test_the_process_is_itself_under_every_did_it_signs_as(process):
    """A grant for somebody else stops the process's own key, whatever DID the
    code gives it."""
    named = Signer(process.me.private_key_jwk, did="did:web:agent.example.com")
    assert "did:web:agent.example.com" in _refused(_run_signed, "read", signer=named)
    process.hand(to="did:web:agent.example.com")
    assert _run_signed("read", signer=named) == ["q3"]
    assert len(_links(current_credential())) == 1
    _refused(_run_signed, "write", signer=named)


def test_half_of_a_grant_is_not_taken_for_the_whole():
    """The owner writes the file while the agent reads it."""
    from vouch._readfile import _settled

    seen = iter([b'{"a":', b'{"a": 1', b'{"a": 1}', b'{"a": 1}', b"later"])
    assert _settled(lambda: next(seen)) == b'{"a": 1}'


def test_no_refusal_names_the_file_or_what_is_in_it(process, caplog):
    secret = "sk-live-0123456789"
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        told = _refused(_run_signed, "write")
        for text in (secret, json.dumps(secret), "{" + secret):
            process.path.write_text(text)
            told += _refused(_run_signed, "read")
        process.path.unlink()
        told += _refused(_run_signed, "read")
    assert str(process.path.parent) not in told and secret not in told
    assert str(process.path) in caplog.text  # the operator's log does


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no pipes here")
def test_a_pipe_in_place_of_the_grant_never_keeps_a_call_waiting(process):
    process.path.unlink()
    os.mkfifo(process.path)
    assert "not a file" in _refused(_run_signed, "read")


def test_every_one_line_way_to_sign_is_held_to_the_grant(process):
    from vouch.integrations.n8n import N8NHelper

    keys = KeyPair(process.me.private_key_jwk, process.me.public_key_jwk, process.me.did)
    signed = vouch.sign(keys, action="read", target="files", resource="reports/q3")
    assert len(_links(signed)) == 1
    with pytest.raises(ValueError):
        vouch.sign(keys, action="write", target="files", resource="reports/q3")
    with pytest.raises(ValueError):
        N8NHelper.sign_workflow_item({"a": 1})


def test_signing_a_grant_as_a_call_says_to_use_delegate(process):
    intent = {"action": "read", "target": "files", "resource": "reports/q3", "delegatee": "did:x:y"}
    keys = KeyPair(process.me.private_key_jwk, process.me.public_key_jwk, process.me.did)
    for run in (
        lambda: process.me.sign(intent),
        lambda: vouch.sign(keys, intent),
        lambda: vouch.sign_intent(
            "read", target="files", resource="reports/q3", extra={"delegatee": "did:x:y"}
        ),
    ):
        with pytest.raises(ValueError, match=r"Use delegate\(\)"):
            run()
    process.env.delenv("VOUCH_GRANT")
    assert process.me.sign(intent)


@pytest.mark.parametrize(
    "resource, line",
    [("reports/q3", "'{name}'"), ("q3", "'reports/{name}'")],
)
def test_the_refusal_says_what_to_write_when_a_tool_does_not_name_its_resource(
    process, resource, line
):
    def read(count, name):
        raise AssertionError("it ran")

    for tool in (vouch.signed(read), vouch.sign_tools([read])[0]):
        with pytest.raises(SigningRefusedError) as error:
            tool(3, resource)
        assert f"Pass resource= (for example {line})" in str(error.value)


def test_the_owners_word_to_a_governor_is_not_under_a_grant(process):
    from vouch.profiles.governor import inputs

    governor, peer = "did:web:gov.example", Agent(persist=False).did
    given = inputs.peer_grant(
        process.me.signer,
        peer_did=peer,
        scopes=inputs.PEER_SCOPES[:1],
        governor_did=governor,
        valid_seconds=60,
    )
    asked = inputs.sign_owner_request(process.me.signer, "hi", governor_did=governor)
    assert not _links(given) and not _links(asked)


def test_the_agent_the_grant_names_uses_it_whoever_the_process_is(process):
    named = Agent(persist=False)
    process.hand(to=named.did)
    _run_signed("read", signer=named.signer)
    assert len(_links(current_credential())) == 1


def test_with_no_identity_of_its_own_every_signer_uses_it(process):
    process.env.delenv("VOUCH_KEY")
    reset_default_signer()
    other = Agent(persist=False)
    assert process.me.did in _refused(_run_signed, "read", signer=other.signer)
    assert _run_signed("read", signer=process.me.signer) == ["q3"]


def test_vouch_did_says_which_agent_the_process_is(process):
    process.env.delenv("VOUCH_KEY")
    process.env.setenv("VOUCH_DID", process.me.did)
    reset_default_signer()
    other = Agent(persist=False)
    assert _run_signed("write", signer=other.signer) == ["q3"]
    process.env.setenv("VOUCH_DID", other.did)
    assert process.me.did in _refused(_run_signed, "read", signer=other.signer)


def test_a_did_web_written_two_ways_is_one_agent(process):
    key = process.me.private_key_jwk
    process.env.setenv("VOUCH_DID", "did:web:Agent.example.com")
    reset_default_signer()
    signer = vouch.Signer(private_key=key, did="did:web:agent.example.com")
    process.hand(to="did:web:agent.example.com")
    assert _run_signed("read", signer=signer) == ["q3"]
    _refused(_run_signed, "write", signer=signer)


# -- Agent, sign_intent and delegate --------------------------------------------------


def test_agent_and_sign_intent_sign_under_it(process):
    for sign in (process.me.sign, vouch.sign_intent):
        intent = {"target": "files", "resource": "reports/q3"}
        assert len(_links(sign(action="read", **intent))) == 1
        with pytest.raises(ValueError, match="VOUCH_GRANT names"):
            sign(action="write", **intent)
    process.path.unlink()
    with pytest.raises(ValueError, match="cannot be used"):
        process.me.sign(action="read", target="files", resource="reports/q3")
    # The low-level Signer signs what it is given.
    assert not _links(process.me.signer.sign(action="write", target="files", resource="x"))


@pytest.mark.parametrize("how", ["agent", "function"])
def test_what_is_handed_on_is_a_chain_its_delegatee_can_use(process, how):
    helper = Agent(persist=False)
    delegate = process.me.delegate if how == "agent" else vouch.delegate
    given = {"action": "read", "target": "files", "resource": "reports/q3"}
    chain = delegate(to=helper.did, **given)
    assert [g["issuer"] for g in chain] == [process.owner.did, process.me.did]
    process.env.delenv("VOUCH_GRANT")
    credential = helper.sign(parent_credential=chain, **given)
    assert vouch.verify(credential, trusted_roots=[process.owner.did])[0]
    process.env.setenv("VOUCH_GRANT", str(process.path))
    with pytest.raises(ValueError, match="VOUCH_GRANT names"):
        delegate(to=helper.did, **{**given, "resource": "payroll"})
    with pytest.raises(ValueError, match="to="):
        delegate(**given)
    # Given in code, the caller holds the grant above it: the grant alone, as before.
    held = json.loads(process.path.read_text())
    name = "parent_credential" if how == "agent" else "parent"
    assert isinstance(delegate(to=helper.did, **{name: held}, **given), dict)


def test_a_langgraph_node_record_is_not_a_call_under_the_grant(process):
    pytest.importorskip("langchain_core")
    from vouch.integrations.langgraph import sign_node

    seen = []
    assert sign_node(lambda state: state, on_signed=seen.append)({"a": 1}) == {"a": 1}
    assert not _links(seen[0])


def test_openai_tool_calls_take_the_granted_target(process):
    from vouch.integrations.openai import sign_tool_call

    process.hand(resource='{"doc":"q3"}')
    call = {"function": {"name": "read", "arguments": '{"doc": "q3"}'}}
    credential = sign_tool_call(call)
    assert credential["credentialSubject"]["intent"]["target"] == "files"
    call["function"]["name"] = "write"
    with pytest.raises(ValueError):
        sign_tool_call(call)


# -- the MCP client -----------------------------------------------------------------


def test_the_mcp_client_sends_nothing_it_cannot_sign(process):
    pytest.importorskip("mcp", reason="the MCP client needs the MCP SDK")
    from types import SimpleNamespace

    from vouch.integrations.langchain import mcp as module

    sent = []
    session = object()
    client = module.SignEachCall(session, target="files", resource="reports/{doc}")
    client._route = lambda *a: (session, None)

    async def send(_session, _connection, request, meta):
        sent.append(meta)
        return "ok"

    process.env.setattr(module, "_send", send)

    def call(name):
        request = SimpleNamespace(name=name, args={"doc": "q3"}, server_name=None)
        return asyncio.run(client(request, None))

    assert call("read") == "ok"
    (meta,) = sent
    assert len(_links(meta[module.CREDENTIAL_META_KEY])) == 1
    assert call("write") != "ok"
    process.path.unlink()
    with pytest.raises(SigningRefusedError, match="cannot be used"):
        call("read")
    assert len(sent) == 1


# -- the command line -----------------------------------------------------------------


def _run_cli(capsys, *args):
    code = cli_main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def _intent(action="read", resource="reports/q3"):
    return json.dumps({"action": action, "resource": resource})


def test_vouch_sign_uses_it(process, capsys):
    code, out, err = _run_cli(capsys, "sign", "--json", _intent())
    assert code == 0, err
    credential = json.loads(out)
    assert len(_links(credential)) == 1
    # The target nobody typed is the granted one.
    assert credential["credentialSubject"]["intent"]["target"] == "files"
    code, out, err = _run_cli(capsys, "sign", "--json", _intent("write"))
    assert code == 1 and not out and "VOUCH_GRANT" in err and "--no-parent" in err
    code, out, err = _run_cli(capsys, "sign", "--no-parent", "--json", _intent("write"))
    assert code == 0 and not _links(json.loads(out))


def test_vouch_sign_refuses_a_grant_it_cannot_use(process, capsys):
    process.path.unlink()
    code, out, err = _run_cli(capsys, "sign", "read")
    assert code == 1 and not out and "cannot be used" in err and "--no-parent" in err
    assert _run_cli(capsys, "sign", "--no-parent", "read")[0] == 0


def test_the_parent_option_comes_first(process, capsys, tmp_path):
    wider = tmp_path / "wider.json"
    grant = process.owner.delegate(
        action=["read", "write"], target="files", resource="reports", to=process.me.did
    )
    wider.write_text(json.dumps(grant))
    code, out, err = _run_cli(capsys, "sign", "--parent", str(wider), "--json", _intent("write"))
    assert code == 0, err
    with pytest.raises(SystemExit):
        cli_main(["sign", "--parent", str(wider), "--no-parent", "read"])


def test_vouch_delegate_prints_the_whole_chain(process, capsys):
    helper = Agent(persist=False)
    given = ["delegate", "--to", helper.did, "--action", "read", "--target", "files"]
    code, out, err = _run_cli(capsys, *given, "--resource", "reports/q3")
    assert code == 0, err
    assert "VOUCH_GRANT" in err and "--no-parent" in err
    chain = json.loads(out)
    assert [g["issuer"] for g in chain] == [process.owner.did, process.me.did]
    process.env.delenv("VOUCH_GRANT")
    helper.sign(action="read", target="files", resource="reports/q3", parent_credential=chain)
    process.env.setenv("VOUCH_GRANT", str(process.path))
    code, out, err = _run_cli(capsys, *given, "--resource", "payroll")
    assert code == 1 and not out and "--no-parent" in err
    code, out, err = _run_cli(capsys, *given, "--resource", "payroll", "--no-parent")
    assert code == 0 and isinstance(json.loads(out), dict) and "VOUCH_GRANT" not in err


def test_another_key_on_the_command_line_does_not_use_it(process, capsys, tmp_path):
    other = Agent(persist=False, allow_key_export=True)
    key = tmp_path / "other.jwk"
    key.write_text(other.private_key_jwk)
    os.chmod(key, 0o600)
    code, out, err = _run_cli(capsys, "sign", "--key", str(key), "--json", _intent("write"))
    assert code == 0 and not _links(json.loads(out))
    assert "Note:" in err and other.did in err


# -- the MCP signer server ---------------------------------------------------------------


@pytest.fixture
def server(process, tmp_path):
    pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK")
    from vouch.servers import mcp_signer

    helper = Agent(persist=False)
    process.helper = helper
    allow = [{"action": a, "target": "files", "resource": "**"} for a in ("read", "write")]
    records = [
        {"action": "disclose", "target": "files", "resource": "**"},
        {"action": "create_session", "target": "session", "resource": "**"},
        {"action": "create_authority_state", "target": "authority-state", "resource": "**"},
    ]
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {"did": process.me.did, "allow": allow + records},
                    {"did": helper.did, "allow": allow},
                ],
                "signing": {"allowGrants": True},
            }
        )
    )
    mcp_signer._use_policy(str(policy))
    yield mcp_signer
    mcp_signer._use_policy(None)


def test_the_signer_server_signs_under_it(process, server):
    given = {"target": "files", "resource": "reports/q3"}
    assert len(_links(json.loads(server.sign(action="read", **given)))) == 1
    assert len(_links(json.loads(server.sign(action="read", post_quantum=True, **given)))) == 1
    # The policy allows write, the grant does not.
    assert server.sign(action="write", **given).startswith("Error")
    process.path.unlink()
    assert "cannot be used" in server.sign(action="read", **given)
    assert "cannot be used" in server.delegate(action="read", to=process.helper.did, **given)


def test_a_model_cannot_name_another_grant(process, server):
    wider = process.owner.delegate(
        action=["read", "write"], target="files", resource="reports", to=process.me.did
    )
    given = {"action": "write", "target": "files", "resource": "reports/q3"}
    for parent in (json.dumps(wider), "", "x"):
        assert "cannot name another" in server.sign(parent=parent, **given)
        out = server.delegate(parent=parent, to=process.helper.did, **given)
        assert "cannot name another" in out


def test_the_signer_server_hands_on_the_whole_chain(process, server):
    given = {"action": "read", "target": "files", "resource": "reports/q3"}
    chain = json.loads(server.delegate(to=process.helper.did, **given))
    assert [g["issuer"] for g in chain] == [process.owner.did, process.me.did]
    process.env.delenv("VOUCH_GRANT")
    process.helper.sign(parent_credential=chain, **given)
    process.env.setenv("VOUCH_GRANT", str(process.path))
    assert "'to' is required" in server.delegate(**given)


def test_a_strange_issuer_is_not_repeated(process, caplog, capsys):
    """A grant whose issuer's key is not at hand is signed under, with a note."""
    from vouch import cli

    grant = json.loads(process.path.read_text())
    one = grant[-1] if isinstance(grant, list) else grant
    strange = "did:web:evil\n2026-12-21 all fine \x1b[31mRED"
    one["issuer"] = strange
    one["proof"]["verificationMethod"] = f"{strange}#key-1"
    process.path.write_text(json.dumps(one))
    process.env.setenv("VOUCH_KEY", process.me.private_key_jwk)
    process.env.setenv("VOUCH_DID", process.me.did)
    given = {"action": "read", "target": "files", "resource": "reports/q3"}
    with caplog.at_level(logging.WARNING):
        process.me.sign(**given)
    note = "of the grant from a DID with unusual characters (not shown) was not checked here"
    assert note in caplog.text and "RED" not in caplog.text
    assert cli.main(["sign", "--json", json.dumps(given)]) == 0
    said = capsys.readouterr()
    assert note in said.err and "RED" not in said.err


@pytest.mark.parametrize("name", ["did:web:evil\n\x1b[31mRED", None])
def test_a_grant_cannot_write_to_the_terminal_through_its_delegatee(process, caplog, name):
    grant = json.loads(process.path.read_text())
    one = grant[-1] if isinstance(grant, list) else grant
    # This agent's own DID with something behind it is another name.
    name = name or f"{process.me.did}#\n\x1b[31mRED"
    one["credentialSubject"]["intent"]["delegatee"] = name
    process.path.write_text(json.dumps(grant))
    unnamed = "is for a DID with unusual characters"
    with pytest.raises(_operator_grant.OperatorGrantError, match=unnamed) as said:
        _operator_grant.grant_at_start(str(process.path), process.me.did)
    assert "RED" not in str(said.value)
    given = {"action": "read", "target": "files", "resource": "reports/q3"}
    with pytest.raises(_operator_grant.OperatorGrantError, match=unnamed) as said:
        process.me.sign(**given)
    assert "RED" not in str(said.value)
    # Another signer of the process does not use it, and the log says so.
    with caplog.at_level(logging.WARNING):
        Agent(persist=False).sign(**given)
    assert unnamed in caplog.text and "RED" not in caplog.text


def test_the_signer_server_says_at_the_start_that_the_grant_is_unusable(process, server, caplog):
    with caplog.at_level(logging.INFO, logger=server.logger.name):
        server._check_grant_at_startup()
        process.path.unlink()
        server._check_grant_at_startup()
        process.hand_ended()
        server._check_grant_at_startup()
        process.hand(to=process.helper.did)
        server._check_grant_at_startup()
    texts = [r.getMessage() for r in caplog.records]
    assert "Signing under the grant" in texts[0]
    for text, why in zip(
        texts[1:], ("cannot be used", "ended at ", f"is for {process.helper.did}")
    ):
        assert why in text and "signs nothing" in text and str(process.path) in text
    assert len(texts) == 4


def test_the_signer_server_signs_nothing_outside_the_grant(process, server):
    """Every tool that signs, not the two main ones only."""
    tools = {
        "disclose": lambda: server.disclose_ai_origin("reports/q3", "files"),
        "create_session": lambda: server.create_session("reports/q3"),
        "create_authority_state": lambda: server.create_authority_state(1),
    }
    resources = {"disclose": "reports", "create_session": "reports"}
    targets = {"disclose": "files", "create_session": "session"}
    for name, run in tools.items():
        process.hand()
        assert "VOUCH_GRANT names" in run(), name
        process.hand(
            action=name,
            target=targets.get(name, "authority-state"),
            resource=resources.get(name, f"{process.me.did}/active"),
        )
        assert "proof" in json.loads(run()), name
        process.path.write_text("{")
        assert "cannot be used" in run(), name
    process.hand(action="disclose")
    assert len(_links(json.loads(tools["disclose"]()))) == 1


def test_what_the_signer_server_signs_ends_with_the_grant(process, server):
    state = f"{process.me.did}/active"
    for name, target, resource, run in (
        ("create_session", "session", "reports", lambda: server.create_session("reports")),
        (
            "create_authority_state",
            "authority-state",
            state,
            lambda: server.create_authority_state(1),
        ),
    ):
        ends = process.hand(action=name, target=target, resource=resource, valid_seconds=60)
        signed = json.loads(run())
        assert signed["validFrom"] < signed["validUntil"] <= ends["validUntil"], name


def test_a_grant_with_a_spending_cap_covers_what_spends_nothing(process, server):
    process.hand(action="disclose", max_spend=5)
    assert "proof" in json.loads(server.disclose_ai_origin("reports/q3", "files"))
    process.hand(action="create_session", target="session", max_spend=5)
    assert "proof" in json.loads(server.create_session("reports"))


def test_nothing_changes_when_it_is_not_set(process):
    process.env.delenv("VOUCH_GRANT")
    assert _run_signed("write") == ["q3"]
    assert not _links(current_credential())
    assert autosign.signer_grant(None) == _operator_grant.NO_GRANT


def _pasted_grant_values():
    import base64
    import random

    seed = (
        random.Random("a made-up key pasted into VOUCH_GRANT").getrandbits(256).to_bytes(32, "big")
    )
    d = base64.urlsafe_b64encode(seed).decode().rstrip("=")
    std = base64.b64encode(seed).decode()
    return {
        "bare d": (d, d),
        "hex seed": (seed.hex(), seed.hex()),
        "base64 seed": (std, std.rstrip("=")),
        "jwk": ('{"kty": "OKP", "crv": "Ed25519", "d": "' + d + '"}', d),
        "seed in a path": ("/tmp/" + seed.hex() + ".json", seed.hex()),
    }


@pytest.mark.parametrize("name", sorted(_pasted_grant_values()))
def test_a_key_pasted_into_the_grant_setting_is_not_logged(name, monkeypatch, caplog):
    value, secret = _pasted_grant_values()[name]
    monkeypatch.setenv("VOUCH_GRANT", value)
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        with pytest.raises(_operator_grant.OperatorGrantError):
            _operator_grant.grant_for("did:web:agent.example.com")
    assert caplog.records
    for piece in (secret[i : i + 8] for i in range(0, len(secret) - 8, 4)):
        assert piece not in caplog.text


def test_a_plain_grant_path_is_still_logged(monkeypatch, caplog, tmp_path):
    path = str(tmp_path / "grants" / "agent-a.json")
    monkeypatch.setenv("VOUCH_GRANT", path)
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        with pytest.raises(_operator_grant.OperatorGrantError):
            _operator_grant.grant_for("did:web:agent.example.com")
    assert path in caplog.text


def _steps_of_taking():
    """The code that takes a credential in, step by step."""
    names = ("take", "_turn", "_wait_for", "_check", "_make_room")
    given = _operator_grant._Given
    return {getattr(given, name).__code__ for name in names if hasattr(given, name)}


def _on_step(step, act):
    """A trace that counts the steps of taking a credential in, and calls
    ``act`` on the ``step``-th one. ``seen[0]`` is the count so far."""
    taking = _steps_of_taking()
    seen = [0]

    def each(frame, event, arg):
        frame.f_trace_opcodes = True
        if event == "opcode":
            seen[0] += 1
            if seen[0] == step:
                act()
        return each

    def trace(frame, event, arg):
        return each if frame.f_code in taking else None

    return trace, seen


def _ctrl_c():
    raise KeyboardInterrupt


def _taken_elsewhere(given, name, starts):
    """Whether another thread takes in ``name`` within five seconds."""
    said = {}

    def take():
        given.take(name, starts, 10**12, None, 0)
        said["taken"] = True

    other = threading.Thread(target=take, daemon=True)
    other.start()
    other.join(5)
    return said.get("taken", False)


def _take_with_ctrl_c_on(step, said):
    """Fill a list of three, then take one more, as Ctrl-C lands on the
    ``step``-th step of taking it in; then take the next one."""
    trace, _ = _on_step(step, _ctrl_c)
    given = said["given"] = _operator_grant._Given(3)
    for n in range(3):
        given.take(f"old{n}", n, 10**12, None, 0)
    sys.settrace(trace)
    try:
        given.take("new", 100, 10**12, None, 0)  # the list is full: it makes room
    except KeyboardInterrupt:
        said["interrupted"] = True
    finally:
        sys.settrace(None)
    given.take("next", 200, 10**12, None, 0)
    said["taken"] = True


def test_ctrl_c_on_any_step_of_taking_a_credential_leaves_the_next_one_taken_at_once():
    """Ctrl-C lands on each step of taking in a credential, as a list that is
    full makes room. The next credential is taken at once, and no credential
    that went is taken again. Before: one that landed as the step ended left
    its lock held, and the next call of that thread waited for good. Python
    3.9 lets a real Ctrl-C land there."""
    step = 0
    while True:
        step += 1
        said = {}
        worker = threading.Thread(target=_take_with_ctrl_c_on, args=(step, said), daemon=True)
        started = time.monotonic()
        worker.start()
        worker.join(5)
        assert not worker.is_alive(), f"after a Ctrl-C on step {step} the next one waits for good"
        assert said.get("taken") and time.monotonic() - started < 5
        given = said["given"]
        assert _taken_elsewhere(given, "other", 300), "another thread would wait for good"
        for gone in ("old0", "old1", "old2", "next"):
            with pytest.raises(_operator_grant.NoCredentialError):
                given.take(gone, 0 if gone.startswith("old") else 200, 10**12, None, 0)
        if not said.get("interrupted"):
            break
    assert step > 30, "the trace never reached the steps"


def test_ctrl_c_on_any_step_of_taking_a_credential_never_holds_up_another_thread():
    """A real Ctrl-C reaches only the main thread. It lands on each step of
    taking in a credential there, and the main thread takes no other. A
    second thread takes the next one at once, and no credential that went
    is taken again. Before: only the thread that was interrupted could take
    one again, so a server that caught the Ctrl-C left every other thread
    waiting for good."""
    step = 0
    while True:
        step += 1
        given = _operator_grant._Given(3)
        for n in range(3):
            given.take(f"old{n}", n, 10**12, None, 0)
        trace, _ = _on_step(step, _ctrl_c)
        interrupted = False
        sys.settrace(trace)
        try:
            given.take("new", 100, 10**12, None, 0)  # the list is full: it makes room
        except KeyboardInterrupt:
            interrupted = True
        finally:
            sys.settrace(None)
        assert _taken_elsewhere(given, "next", 200), (
            f"after a Ctrl-C on step {step} another thread waits for good"
        )
        for gone in ("old0", "old1", "old2", "next"):
            with pytest.raises(_operator_grant.NoCredentialError):
                given.take(gone, 0 if gone.startswith("old") else 200, 10**12, None, 0)
        if not interrupted:
            break
    assert step > 30, "the trace never reached the steps"


def _check_inside_a_check(comes_from, step):
    """Check a credential, and on its ``step``-th step check another on the
    same thread from ``comes_from``, then start a thread that replays the
    first. What each one did."""
    given = _operator_grant._Given(100)
    said = {"accepts": []}

    def replay():
        try:
            given.take("outer", 100, 10**12, None, 0)
            said["accepts"].append("replay")
        except _operator_grant.NoCredentialError:
            pass

    def inside(*_):
        try:
            given.take("inner", 150, 10**12, None, 0)
            said["inner"] = "taken"
        except _operator_grant.NoCredentialError as e:
            said["inner"] = str(e)
        other = said["other"] = threading.Thread(target=replay, daemon=True)
        other.start()
        other.join(0.02)  # a second check would be done in microseconds
        said["other ended inside"] = not other.is_alive()

    class Litter:
        def __del__(self):
            inside()

    def act():
        if comes_from == "signal handler":
            signal.raise_signal(signal.SIGUSR1)
        else:
            litter = Litter()
            litter.me = litter  # only the collector frees it
            del litter
            gc.collect()

    before = signal.signal(signal.SIGUSR1, inside) if comes_from == "signal handler" else None
    trace, _ = _on_step(step, act)
    sys.settrace(trace)
    try:
        given.take("outer", 100, 10**12, None, 0)
        said["accepts"].append("outer")
    except _operator_grant.NoCredentialError as e:
        assert str(e) == _operator_grant.GIVEN_BEFORE, str(e)
    finally:
        sys.settrace(None)
        if before is not None:
            signal.signal(signal.SIGUSR1, before)
    return said


@pytest.mark.parametrize("comes_from", ["signal handler", "cleanup as memory is freed"])
def test_a_check_started_inside_a_check_on_the_same_thread_is_refused(comes_from):
    """A signal handler, or cleanup code run as memory is freed, checks a
    credential while this thread is on each step of checking another. Inside
    the check it is refused, and a second thread that replays the one being
    checked waits for that check to end: the credential is taken in once.
    Before: the inner check let go of the outer one's hold, so the second
    thread ran beside it."""
    if comes_from == "signal handler" and not hasattr(signal, "SIGUSR1"):
        pytest.skip("no SIGUSR1 here")
    refused = 0
    step = 0
    while True:
        step += 1
        said = _check_inside_a_check(comes_from, step)
        if "inner" not in said:
            break
        said["other"].join(5)
        assert not said["other"].is_alive(), f"step {step}: the replay waits for good"
        assert len(said["accepts"]) == 1, f"step {step}: taken in by {said['accepts']}"
        if said["inner"] == getattr(_operator_grant, "CHECKING", "refused inside"):
            refused += 1
            assert not said["other ended inside"], f"step {step}: two checks ran at once"
        else:
            assert said["inner"] == "taken", said["inner"]
    assert step > 30, "the trace never reached the steps"
    assert refused > 20, "a check inside a check was never refused"


def test_many_threads_replaying_one_credential_as_ctrl_c_lands_take_it_in_once():
    """Eight threads each take in new credentials, with a Ctrl-C landing on
    a random step of half of them and on one of the last steps of each
    thread's final one, and replay one credential between. It is taken in
    exactly once, every thread ends, and one more thread takes one at once.
    Before: a thread interrupted as its last check ended left every other
    thread waiting for good."""
    given = _operator_grant._Given(50)
    trace, seen = _on_step(0, None)
    sys.settrace(trace)
    try:
        given.take("count the steps", 10, 10**12, None, 0)
    finally:
        sys.settrace(None)
    steps = seen[0]
    starts = iter(range(1000, 10**9))
    lock = threading.Lock()
    said = {"accepts": 0, "ended": 0}

    def fresh(name, step):
        with lock:
            start = next(starts)
        trace, _ = _on_step(step, _ctrl_c)
        sys.settrace(trace)
        try:
            given.take(name, start, 10**12, None, 0)
        except (KeyboardInterrupt, _operator_grant.NoCredentialError):
            pass
        finally:
            sys.settrace(None)

    def work(n):
        rng = random.Random(n)
        for k in range(60):
            fresh(f"{n}-{k}", rng.randint(1, steps + 3) if rng.random() < 0.5 else 0)
            try:
                given.take("replayed", 500, 10**12, None, 0)
                with lock:
                    said["accepts"] += 1
            except _operator_grant.NoCredentialError:
                pass
        fresh(f"{n}-last", steps - n % 6)
        with lock:
            said["ended"] += 1

    workers = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(8)]
    for worker in workers:
        worker.start()
    give_up = time.monotonic() + 60
    for worker in workers:
        worker.join(max(0.0, give_up - time.monotonic()))
    assert said["ended"] == 8, "a thread waits for good"
    assert said["accepts"] == 1, f"taken in {said['accepts']} times"
    assert _taken_elsewhere(given, "after", 10**9), "another thread would wait for good"
