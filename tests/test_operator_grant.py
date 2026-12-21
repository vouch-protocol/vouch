"""``VOUCH_GRANT``: the operator names the grant an agent signs under.

Every client that signs a call asks one helper (``vouch/_operator_grant.py``)
at the start of the call, so the rules of a grant given in code (``parent=``)
hold: what is outside it is refused and does not run.
"""

import asyncio
import json
import logging
import os
import time

import pytest

import vouch
from vouch import Agent, _operator_grant, autosign
from vouch.autosign import SigningRefusedError, current_credential, reset_default_signer
from vouch.cli import main as cli_main


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for name in ("VOUCH_GRANT", "VOUCH_DID", "VOUCH_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    monkeypatch.setattr(_operator_grant, "_TOLD", set())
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
        grant = self.owner.delegate(**given)
        self.path.write_text(json.dumps(grant))
        return grant


@pytest.fixture
def process(monkeypatch, tmp_path):
    return Process(monkeypatch, tmp_path)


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
    process.hand(valid_seconds=1)
    time.sleep(1.1)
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


def test_a_broken_grant_file_does_not_stop_another_signer(process):
    process.path.write_text("{")
    other = Agent(persist=False)
    assert _run_signed("write", signer=other.signer) == ["q3"]
    with pytest.raises(SigningRefusedError):
        _run_signed("read")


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
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {"did": process.me.did, "allow": allow},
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


def test_the_signer_server_says_at_the_start_that_the_grant_is_unusable(process, server, caplog):
    with caplog.at_level(logging.INFO, logger=server.logger.name):
        server._check_grant_at_startup()
        process.path.unlink()
        server._check_grant_at_startup()
    texts = [r.getMessage() for r in caplog.records]
    assert "Signing under the grant" in texts[0]
    assert "refuse every request" in texts[1]


def test_nothing_changes_when_it_is_not_set(process):
    process.env.delenv("VOUCH_GRANT")
    assert _run_signed("write") == ["q3"]
    assert not _links(current_credential())
    assert autosign.signer_grant(None) == _operator_grant.NO_GRANT
