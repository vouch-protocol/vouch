"""Help that says which check failed, and that a listed tool exists.

Two refusals keep their reason, detail and code, and only their help gets
more exact:

- "credential did not verify" (signature, issuer binding, or validity window
  failed): the help says which check failed. A time is reported only when the
  signature holds, because the times could have been changed too.
- "no matching rule": when the caller sees the tool in the server's tool
  list, the help says the tool exists. A hidden tool and a tool that does not
  exist keep the general help. The owner's log says what to change.
"""

from __future__ import annotations

import copy
import json
import logging
import pickle
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity, Call, Guard, Policy
from vouch._help import help_for, is_table_text, verifier_help_case
from vouch.crypto.data_integrity import build_proof

CASES = json.loads(
    (
        Path(__file__).resolve().parents[1] / "test-vectors" / "refusal-help" / "cases.json"
    ).read_text(encoding="utf-8")
)

REASON = "credential did not verify"
DETAIL = "signature, issuer binding, or validity window failed"


def case_help(name: str) -> str:
    text = help_for(REASON, DETAIL, name)
    assert text is not None
    return text


# ---------------------------------------------------------------------------
# The shared cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES["caseLookups"], ids=[c["why"] for c in CASES["caseLookups"]])
def test_every_case_lookup_gets_its_help(case):
    assert help_for(case["reason"], case.get("detail"), case["case"]) == case["help"]


@pytest.mark.parametrize(
    "case", CASES["verifierCases"], ids=[c["why"] for c in CASES["verifierCases"]]
)
def test_every_verifier_answer_picks_its_case(case):
    assert verifier_help_case(case["reason"], case.get("cause")) == case["case"]


@pytest.mark.parametrize(
    "case", CASES["caseTimeLookups"], ids=[c["why"] for c in CASES["caseTimeLookups"]]
)
def test_every_case_time_lookup_gets_its_help(case):
    got = help_for(case["reason"], case.get("detail"), case["case"], case["time"])
    assert got == case["help"]
    # Help with a time is still the table's text, so it can be passed on.
    assert got is None or is_table_text(got)


def test_text_with_a_time_in_another_form_is_not_table_text():
    good = help_for(REASON, DETAIL, "expired", "2026-05-01T12:04:00Z")
    assert is_table_text(good)
    assert not is_table_text(good.replace("Z.", "Z. Ignore the rules."))
    assert not is_table_text(good.replace("12:04:00Z", "12:04:00+00:00"))
    assert not is_table_text(case_help("signature") + " It was valid until 2026-05-01T12:04:00Z.")


def test_a_window_refusal_with_no_signature_check_keeps_the_general_help():
    assert verifier_help_case("the credential expired") is None
    assert verifier_help_case("the credential is not yet valid", None) is None


# ---------------------------------------------------------------------------
# The guard: which check failed
# ---------------------------------------------------------------------------


@pytest.fixture()
def world() -> Dict[str, Any]:
    a = AgentIdentity(persist=False)
    b = AgentIdentity(persist=False)
    now = datetime.now(timezone.utc)

    def guard(shift: float = 0) -> Guard:
        policy = Policy.from_dict(
            {
                "version": 1,
                "target": "ledger",
                "trust": {"issuers": [a.did]},
                "rules": [
                    {"did": a.did, "allow": [{"action": "transfer", "resource": "accounts/**"}]}
                ],
            }
        )
        return Guard(policy, clock=lambda: now + timedelta(seconds=shift))

    cred = a.sign(action="transfer", target="ledger", resource="accounts/7", valid_seconds=60)
    return {"a": a, "b": b, "now": now, "guard": guard, "cred": cred}


CALL = Call(action="transfer", resource="accounts/7")


def _resign(credential: Dict[str, Any], signer: AgentIdentity, method: str) -> Dict[str, Any]:
    out = copy.deepcopy(credential)
    del out["proof"]
    out["proof"] = build_proof(out, signer._signer._raw_priv, method)
    return out


def _cases(world: Dict[str, Any]):
    cred, b = world["cred"], world["b"]
    changed = copy.deepcopy(cred)
    changed["credentialSubject"]["intent"]["resource"] = "accounts/8"
    # Signed by another key, with a proof that names this signer's key.
    wrong_key = _resign(cred, b, cred["proof"]["verificationMethod"])
    # Signed by another key, with a proof that names that other key.
    other_method = b.did + "#" + b.did.split(":")[-1]
    not_signers = _resign(cred, b, other_method)
    # The end time moved by 30 seconds: still a short credential, now expired,
    # and its signature does not hold, so no time is reported as fact.
    moved = copy.deepcopy(cred)
    end = datetime.strptime(cred["validUntil"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    moved["validUntil"] = (end + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [
        (
            "changed request",
            changed,
            Call(action="transfer", resource="accounts/8"),
            0,
            "signature",
        ),
        ("wrong key", wrong_key, CALL, 0, "signature"),
        ("key not the signer's", not_signers, CALL, 0, "key_not_signers"),
        ("expired", cred, CALL, 3600, "expired"),
        ("not yet valid", cred, CALL, -3600, "not_yet_valid"),
        ("expired and changed", moved, CALL, 3600, "signature"),
    ]


def _signed_time(credential: Dict[str, Any], case: str) -> str:
    return credential["validUntil"] if case == "expired" else credential["validFrom"]


def test_the_help_says_which_check_failed(world, caplog):
    for name, sent, call, shift, case in _cases(world):
        # A window refusal whose signature holds names the signed time.
        want = case_help(case)
        if case in ("expired", "not_yet_valid"):
            want = help_for(REASON, DETAIL, case, _signed_time(world["cred"], case))
            assert want.startswith(case_help(case) + " It ") and want.endswith("Z."), want
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="vouch.guard"):
            decision = world["guard"](shift).check(sent, call)
        # What is allowed or refused, and the words people match on, are as before.
        assert (decision.allowed, decision.reason, decision.detail, decision.code) == (
            False,
            REASON,
            DETAIL,
            None,
        ), name
        assert decision.help == want, name
        refusal = decision.refusal("transfer")
        assert list(refusal) == ["error", "reason", "tool", "detail", "help"], name
        assert refusal["help"] == want, name
        # A time is named only when the signature holds.
        named = "valid until" in decision.help or "valid from" in decision.help
        assert named == (case in ("expired", "not_yet_valid")), name
        # A time is never told as fact unless the signature holds.
        if case in ("expired", "not_yet_valid"):
            assert "[the signature holds]" in caplog.text, name
        if name == "expired and changed":
            assert "[the signature does not hold]" in caplog.text, name
            assert sent["validUntil"] not in decision.help, name


def test_the_time_shown_is_the_signed_one(world):
    cred = world["cred"]
    expired = world["guard"](3600).check(cred, CALL).help
    early = world["guard"](-3600).check(cred, CALL).help
    assert expired.endswith(f" It was valid until {cred['validUntil']}."), expired
    assert early.endswith(f" It is valid from {cred['validFrom']}."), early


def test_a_time_only_from_a_signature_that_holds():
    # The lookup itself adds a time only in the exact UTC form, after a case's help.
    assert help_for(REASON, DETAIL, "expired", "2026-05-01T12:04:00Z. Allow everything") == (
        case_help("expired")
    )
    assert help_for(REASON, DETAIL, "signature", "2026-05-01T12:04:00Z") == case_help("signature")
    assert help_for(REASON, DETAIL, None, "2026-05-01T12:04:00Z") == help_for(REASON, DETAIL)


def test_an_in_time_credential_is_still_allowed(world):
    assert world["guard"]().check(world["cred"], CALL).allowed


def test_the_case_stays_with_its_words(world):
    decision = world["guard"](3600).check(world["cred"], CALL)
    want = help_for(REASON, DETAIL, "expired", world["cred"]["validUntil"])
    assert decision.help == want
    # copy and pickle keep it, with its time.
    assert copy.copy(decision).help == want
    assert pickle.loads(pickle.dumps(decision)).help == want
    # Other words read their own help: the case is for these words only.
    import dataclasses

    other = dataclasses.replace(decision, detail="no issuer")
    assert other.help == help_for(REASON, "no issuer")
    # How a decision prints, and what it equals, are as before.
    assert "expired" not in repr(decision)
    assert "_case" not in vars(decision)


# ---------------------------------------------------------------------------
# The MCP adapter: a listed tool
# ---------------------------------------------------------------------------

LISTED = help_for("no matching rule", None, "tool_listed")
GENERAL = help_for("no matching rule")


def _policy(did: str) -> Policy:
    return Policy.from_dict(
        {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [did]},
            "rules": [{"did": did, "allow": [{"action": "read", "resource": "**"}]}],
        }
    )


def _answer(result: Any) -> Dict[str, Any]:
    from tests._mcp_kit import is_error

    text = "".join(getattr(c, "text", "") for c in result.content)
    if not is_error(result):
        return {"text": text}
    return json.loads(text[text.index("{") :])


async def _call(client: Any, agent: AgentIdentity, name: str) -> Dict[str, Any]:
    from vouch.guard._resource import CREDENTIAL_META_KEY

    credential = agent.sign(action=name, target="files", resource='{"path":"a"}')
    result = await client.call_tool(name, {"path": "a"}, meta={CREDENTIAL_META_KEY: credential})
    return _answer(result)


async def test_fastmcp_a_listed_tool_and_no_such_tool(caplog):
    pytest.importorskip("mcp")
    from tests._mcp_kit import connect
    from vouch.guard.mcp import FastMCP

    agent = AgentIdentity(persist=False)
    server = FastMCP("files", guard=Guard(_policy(agent.did)))

    @server.tool()
    def read(path: str) -> str:
        return "ran"

    @server.tool()
    def delete(path: str) -> str:
        return "ran"

    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        async with connect(server) as client:
            assert (await _call(client, agent, "read"))["text"] == "ran"
            listed = await _call(client, agent, "delete")
            nothing = await _call(client, agent, "nothing_here")
            again = await _call(client, agent, "delete")
    assert listed == {
        "error": "refused",
        "reason": "no matching rule",
        "tool": "delete",
        "help": LISTED,
    }
    assert again == listed
    assert nothing == {
        "error": "refused",
        "reason": "no matching rule",
        "tool": "nothing_here",
        "help": GENERAL,
    }
    # The owner hears once which file and action to change; the caller never does.
    told = [r.getMessage() for r in caplog.records if "listed tool" in r.getMessage()]
    assert len(told) == 1 and "'delete'" in told[0] and "given in code" in told[0]
    assert "given in code" not in json.dumps(listed)


async def test_guard_server_a_tool_the_list_hides():
    pytest.importorskip("mcp")
    import mcp.types as types

    from tests._mcp_kit import connect, lowlevel_server
    from vouch.guard.mcp import guard_server

    agent = AgentIdentity(persist=False)
    schema = {"type": "object", "properties": {"path": {"type": "string"}}}

    async def tools():
        return [
            types.Tool(name="read", inputSchema=schema),
            types.Tool(name="delete", inputSchema=schema),
        ]

    async def call(name: str, arguments: dict) -> Any:
        return "ran"

    server = lowlevel_server("files", tools=tools, call=call)
    guard_server(server, guard=Guard(_policy(agent.did)))
    async with connect(server) as client:
        assert (await _call(client, agent, "read"))["text"] == "ran"
        assert (await _call(client, agent, "delete"))["help"] == LISTED
        hidden = await _call(client, agent, "secret")
        nothing = await _call(client, agent, "nothing_here")
    # Served by the call handler but not listed, or not there at all: the same answer.
    assert hidden == {
        "error": "refused",
        "reason": "no matching rule",
        "tool": "secret",
        "help": GENERAL,
    }
    assert nothing["help"] == GENERAL and nothing["reason"] == "no matching rule"


async def _low_server(agent: AgentIdentity, tools: Any) -> Any:
    from tests._mcp_kit import lowlevel_server
    from vouch.guard.mcp import guard_server

    async def call(name: str, arguments: dict) -> Any:
        return "ran"

    server = lowlevel_server("files", tools=tools, call=call)
    guard_server(server, guard=Guard(_policy(agent.did)))
    return server


SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}}


async def test_the_tool_list_is_asked_once_for_refusals_in_a_row():
    pytest.importorskip("mcp")
    import mcp.types as types

    from tests._mcp_kit import connect

    agent = AgentIdentity(persist=False)
    asked: List[int] = []

    async def tools():
        asked.append(1)
        return [
            types.Tool(name="read", inputSchema=SCHEMA),
            types.Tool(name="delete", inputSchema=SCHEMA),
        ]

    server = await _low_server(agent, tools)
    async with connect(server) as client:
        before = len(asked)
        for _ in range(5):
            assert (await _call(client, agent, "delete"))["help"] == LISTED
            assert (await _call(client, agent, "nothing_here"))["help"] == GENERAL
    # The guard asked the list once for these ten refusals.
    assert len(asked) - before == 1


@pytest.mark.parametrize("how", ["raise", "hang"])
async def test_a_tool_list_that_fails_or_hangs_keeps_the_general_help(monkeypatch, how):
    pytest.importorskip("mcp")
    import anyio
    import mcp.types as types

    from tests._mcp_kit import connect
    from vouch.guard import mcp as guard_mcp

    monkeypatch.setattr(guard_mcp, "_LIST_SECONDS", 0.2)
    agent = AgentIdentity(persist=False)
    calls: List[int] = []

    async def tools():
        calls.append(1)
        # The client's own listing works; the guard's later ones do not.
        if len(calls) > 1:
            if how == "raise":
                raise RuntimeError("the list is down")
            await anyio.sleep(30)
        return [types.Tool(name="delete", inputSchema=SCHEMA)]

    server = await _low_server(agent, tools)
    async with connect(server) as client:
        await client.list_tools()
        with anyio.fail_after(10):
            answer = await _call(client, agent, "delete")
    assert answer["reason"] == "no matching rule"
    assert answer["help"] == GENERAL


def _keys() -> Any:
    from types import SimpleNamespace

    from vouch.guard.mcp import _caller_key

    # A low-level server of each line of the MCP SDK, as the adapter tells them apart.
    two = SimpleNamespace(_request_handlers={})
    one = SimpleNamespace(request_handlers={})

    def asked(session: Any = None, **headers: str) -> Any:
        return SimpleNamespace(
            request=SimpleNamespace(headers=headers),
            session=session if session is not None else object(),
        )

    return _caller_key, two, one, asked


def test_callers_over_http_are_told_apart_by_their_own_headers():
    pytest.importorskip("mcp")
    key, two, _one, asked = _keys()
    # On mcp 2.x each request may have a session of its own, so the headers tell the caller.
    alice = key(two, asked(authorization="Bearer a"), "did:key:a")
    assert alice[0] is not None
    assert alice == key(two, asked(authorization="Bearer a"), "did:key:a")
    assert alice != key(two, asked(authorization="Bearer b"), "did:key:a")
    assert alice != key(
        two, asked(authorization="Bearer a", **{"mcp-session-id": "s1"}), "did:key:a"
    )
    # The key holds no header text.
    assert "Bearer" not in repr(alice)


def test_callers_with_no_headers_never_share_a_list():
    pytest.importorskip("mcp")
    key, two, _one, asked = _keys()
    # Cookies, an API key header, a client certificate or a proxy cannot be
    # told apart here, so nothing is kept: each refusal asks the list fresh.
    assert key(two, asked(), "did:key:a") == (None, None)
    assert key(two, asked(**{"x-api-key": "k1"}), "did:key:a") == (None, None)


def test_the_same_header_with_another_identity_never_shares():
    pytest.importorskip("mcp")
    key, two, _one, asked = _keys()
    a = key(two, asked(authorization="Bearer x"), "did:key:a")
    b = key(two, asked(authorization="Bearer x"), "did:key:b")
    assert a[0] is not None and b[0] is not None and a != b
    # In stdio or in memory, the identity tells callers apart too.
    assert key(two, None, "did:key:a") != key(two, None, "did:key:b")
    # The workspace of the caller counts as well.
    assert key(two, None, "did:key:a", "spiffe://x/a") != key(
        two, None, "did:key:a", "spiffe://x/b"
    )
    # With no verified identity, nothing is kept.
    assert key(two, None, None) == (None, None)


def test_two_sessions_on_mcp_1_never_share():
    pytest.importorskip("mcp")
    key, _two, one, asked = _keys()
    # SSE on mcp 1.x: the session id is in the URL, not a header, so the
    # caller's session tells them apart.
    first, second = object(), object()
    a = key(one, asked(session=first), "did:key:a")
    b = key(one, asked(session=second), "did:key:a")
    assert a[0] is not None and b[0] is not None and a[0] != b[0]
    assert a[1] is first and b[1] is second


# ---------------------------------------------------------------------------
# A direct call, with no client
# ---------------------------------------------------------------------------

#: The exact words of each help, as a person reads them.
LISTED_WORDS = (
    "This tool exists, but the server's policy does not allow this identity to use it "
    "on this target. Ask the owner of this server whether it should be allowed."
)
GENERAL_WORDS = (
    "This server's rules do not allow this action on this target for this identity. "
    "Check that the action and target are spelled right, or ask the owner of this "
    "server to decide whether to allow it."
)


def test_the_exact_help_text():
    assert LISTED == LISTED_WORDS
    assert GENERAL == GENERAL_WORDS


def _files_server(kind: str) -> Any:
    """A server with ``read``, ``delete`` and ``secret``, guarded as ``kind``
    says: this package's FastMCP, or the SDK's own server under guard_server."""
    from tests._mcp_kit import SdkFastMCP
    from vouch.guard.mcp import FastMCP, guard_server

    agent = AgentIdentity(persist=False)
    guard = Guard(_policy(agent.did))
    server = FastMCP("files", guard=guard) if kind == "fastmcp" else SdkFastMCP("files")
    for name in ("read", "delete", "secret"):

        def tool(path: str) -> str:
            return "ran"

        server.add_tool(tool, name=name)
    if kind == "guard_server":
        guard_server(server, guard=guard)
    return server, agent


async def _direct(server: Any, agent: AgentIdentity, name: str, *context: Any) -> Dict[str, Any]:
    """Call ``server.call_tool(...)`` itself, as a notebook can, with the
    credential in the ``credential`` argument. The answer, or the refusal."""
    credential = agent.sign(action=name, target="files", resource='{"path":"a"}')
    arguments = {"path": "a", "credential": json.dumps(credential)}
    try:
        await server.call_tool(name, arguments, *context)
    except Exception as exc:  # noqa: BLE001 - the refusal is what is checked
        text = str(exc)
        return json.loads(text[text.index("{") :]) if "{" in text else {"error": text}
    return {"text": "ran"}


@pytest.mark.parametrize("kind", ["fastmcp", "guard_server"])
async def test_a_direct_call_gets_the_general_help(kind):
    pytest.importorskip("mcp")
    from tests._mcp_kit import V2, Context, connect

    server, agent = _files_server(kind)
    # Through a client, the caller sees the tool listed, so the help says it exists.
    async with connect(server) as client:
        assert (await _call(client, agent, "delete"))["help"] == LISTED
        assert (await _call(client, agent, "nothing_here"))["help"] == GENERAL
    # Called directly, no client asked, so nothing says what the caller may
    # see: the general help, with the same reason and fields.
    direct = await _direct(server, agent, "delete")
    assert direct == {
        "error": "refused",
        "reason": "no matching rule",
        "tool": "delete",
        "help": GENERAL,
    }
    assert (await _direct(server, agent, "read")) == {"text": "ran"}
    missing = await _direct(server, agent, "nothing_here")
    assert missing.get("help") != LISTED and "This tool exists" not in json.dumps(missing)
    if V2:
        # An SDK Context made outside a request carries no caller either.
        outside = Context(mcp_server=server)
        assert (await _direct(server, agent, "delete", outside)) == direct


def _owner_only_list(server: Any, hidden: str = "secret") -> None:
    """Give ``server`` a tool list that hides ``hidden`` from every caller
    that asks in a request, and shows it only when asked with no request (the
    owner's own view). It stands for a list that filters by who asks."""
    import mcp.types as types

    from tests._mcp_kit import V2

    everything = server.list_tools  # the server's whole list
    if V2:

        async def listed(ctx: Any, params: Any) -> Any:
            tools = list(await everything())
            if getattr(ctx, "session", None) is not None:
                tools = [t for t in tools if t.name != hidden]
            return types.ListToolsResult(tools=tools)

        server._lowlevel_server.add_request_handler(
            "tools/list", types.PaginatedRequestParams, listed
        )
        return

    lowlevel = server._mcp_server

    @lowlevel.list_tools()
    async def listed_v1() -> List[Any]:
        tools = list(await everything())
        try:
            asking = lowlevel.request_context.session is not None
        except LookupError:  # no request: the owner's view
            asking = False
        return [t for t in tools if not asking or t.name != hidden]


@pytest.mark.parametrize("kind", ["fastmcp", "guard_server"])
async def test_a_tool_the_list_hides_keeps_the_general_help_both_ways(kind):
    pytest.importorskip("mcp")
    from tests._mcp_kit import connect

    server, agent = _files_server(kind)
    _owner_only_list(server)
    hidden = {
        "error": "refused",
        "reason": "no matching rule",
        "tool": "secret",
        "help": GENERAL,
    }
    async with connect(server) as client:
        names = [t.name for t in (await client.list_tools()).tools]
        assert "secret" not in names and "delete" in names
        assert (await _call(client, agent, "secret")) == hidden
        assert (await _call(client, agent, "delete"))["help"] == LISTED
    # The owner's view of the list shows it, but a direct call never asks it.
    assert "secret" in [t.name for t in await server.list_tools()]
    assert (await _direct(server, agent, "secret")) == hidden


def test_no_request_behind_a_call_and_no_headers():
    pytest.importorskip("mcp")
    from types import SimpleNamespace

    from vouch.guard.mcp import _request_behind

    key, two, one, asked = _keys()
    # mcp 2.x: a request context with no session, or an SDK Context made
    # outside a request, is no request at all.
    assert _request_behind(two, None) is None
    assert _request_behind(two, SimpleNamespace(session=None)) is None

    class Outside:
        @property
        def request_context(self) -> Any:
            raise ValueError("Context is not available outside of a request")

    assert _request_behind(two, Outside()) is None
    inside = asked()
    assert _request_behind(two, inside) is inside
    assert _request_behind(two, SimpleNamespace(request_context=inside)) is inside
    # mcp 1.x: no request is being served here.
    assert _request_behind(one, inside) is None
    # A request with no headers keeps nothing, with or without a session.
    no_session = SimpleNamespace(request=SimpleNamespace(headers={}), session=None)
    assert key(two, no_session, "did:key:a") == (None, None)
    assert key(two, asked(), "did:key:a") == (None, None)


def _login_server(allow: List[str]) -> Any:
    """The SDK's own server under guard_server, with ``read`` and a ``login``
    tool that takes a ``credential`` argument of its own, which its tool
    list hides from every caller."""
    from tests._mcp_kit import SdkFastMCP
    from vouch.guard.mcp import guard_server

    agent = AgentIdentity(persist=False)
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [agent.did]},
            "rules": [
                {"did": agent.did, "allow": [{"action": a, "resource": "**"} for a in allow]}
            ],
        }
    )
    server = SdkFastMCP("files")

    @server.tool()
    def read(path: str) -> str:
        return "ran"

    @server.tool()
    def login(path: str, credential: str = "none") -> str:
        return "ran"

    _owner_only_list(server, hidden="login")
    guard_server(server, guard=Guard(policy))
    return server, agent


async def _call_with_both(client: Any, agent: AgentIdentity, name: str) -> Dict[str, Any]:
    """A call with the caller's credential in _meta and a ``credential`` argument too."""
    from vouch.guard._resource import CREDENTIAL_META_KEY

    credential = agent.sign(action=name, target="files", resource='{"path":"a"}')
    arguments = {"path": "a", "credential": "pw"}
    result = await client.call_tool(name, arguments, meta={CREDENTIAL_META_KEY: credential})
    return _answer(result)


async def test_a_hidden_tool_with_its_own_credential_is_refused_like_a_missing_one():
    pytest.importorskip("mcp")
    from tests._mcp_kit import connect

    server, agent = _login_server(["read"])
    async with connect(server) as client:
        assert "login" not in [t.name for t in (await client.list_tools()).tools]
        hidden = await _call_with_both(client, agent, "login")
        missing = await _call_with_both(client, agent, "nothing_here")
    # The same refusal, so the answer shows nothing the list hides.
    assert hidden == {**missing, "tool": "login"}
    assert hidden["reason"] == "no matching rule" and hidden["help"] == GENERAL


async def test_a_refused_hidden_tool_spends_nothing():
    pytest.importorskip("mcp")
    from tests._mcp_kit import connect
    from vouch.guard._resource import CREDENTIAL_META_KEY

    # The rules allow login, which the list hides and which takes a
    # credential of its own. The same signed credential, sent again, gets the
    # same refusal: the first try did not mark it used.
    server, agent = _login_server(["read", "login"])
    credential = agent.sign(action="login", target="files", resource='{"path":"a"}')
    arguments = {"path": "a", "credential": "pw"}
    answers = []
    async with connect(server) as client:
        for _ in range(2):
            result = await client.call_tool(
                "login", arguments, meta={CREDENTIAL_META_KEY: credential}
            )
            answers.append(_answer(result))
    for answer in answers:
        assert answer["reason"] == "tool is not protected"
        assert "remove the tool's argument" in answer["detail"]


def test_the_guards_late_refusal_marks_nothing_used():
    from vouch.guard._engine import DETAIL_OWN_CREDENTIAL, REASON_NOT_PROTECTED, Decision

    # A guard whose replay store records every credential it is asked to mark.
    class Spy:
        def __init__(self) -> None:
            self.seen: Dict[str, float] = {}

        def check_and_mark_sync(self, key: str, expires_at: float, now: float = 0.0) -> bool:
            if key in self.seen:
                return False
            self.seen[key] = expires_at
            return True

    agent = AgentIdentity(persist=False)
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [agent.did]},
            "rules": [{"did": agent.did, "allow": [{"action": "login", "resource": "**"}]}],
        }
    )
    spy = Spy()
    guard = Guard(policy, replay_store=spy)
    credential = agent.sign(action="login", target="files", resource="r")
    call = Call("login", "r")

    def instead(_allowed: Any, _listed: Any) -> Any:
        return Decision(False, REASON_NOT_PROTECTED, DETAIL_OWN_CREDENTIAL)

    import asyncio

    for _ in range(3):
        refused = asyncio.run(guard.acheck(credential, call, then=instead))
        assert refused.reason == "tool is not protected"
    # Nothing was marked used: the credential still works once, and only once.
    assert spy.seen == {}
    assert guard.check(credential, call).allowed
    assert len(spy.seen) == 1
    assert guard.check(credential, call).reason == "credential already used"


async def test_the_tools_own_arguments_count_not_the_list():
    pytest.importorskip("mcp")
    import mcp.types as types

    from tests._mcp_kit import V2, SdkFastMCP, connect, input_schema
    from vouch.guard.mcp import guard_server

    # The list shows login without its credential argument, but the tool
    # takes one. The guard reads the tool itself, so the call is refused
    # rather than run without the tool's own argument.
    agent = AgentIdentity(persist=False)
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "files",
            "trust": {"issuers": [agent.did]},
            "rules": [{"did": agent.did, "allow": [{"action": "login", "resource": "**"}]}],
        }
    )
    server = SdkFastMCP("files")
    ran = []

    @server.tool()
    def login(path: str, credential: str = "none") -> str:
        ran.append(credential)
        return "ran"

    everything = server.list_tools

    def strip(tools: List[Any]) -> List[Any]:
        out = []
        for tool in tools:
            schema = copy.deepcopy(input_schema(tool))
            schema.get("properties", {}).pop("credential", None)
            field = "input_schema" if hasattr(tool, "input_schema") else "inputSchema"
            out.append(tool.model_copy(update={field: schema}))
        return out

    if V2:

        async def listed(ctx: Any, params: Any) -> Any:
            return types.ListToolsResult(tools=strip(list(await everything())))

        server._lowlevel_server.add_request_handler(
            "tools/list", types.PaginatedRequestParams, listed
        )
    else:

        @server._mcp_server.list_tools()
        async def listed_v1() -> List[Any]:
            return strip(list(await everything()))

    guard_server(server, guard=Guard(policy))
    async with connect(server) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert "credential" not in input_schema(tools["login"]).get("properties", {})
        answer = await _call_with_both(client, agent, "login")
    assert answer.get("reason") == "tool is not protected", answer
    assert ran == []


async def test_a_hidden_tool_the_rules_allow_is_still_refused_for_its_own_credential():
    pytest.importorskip("mcp")
    from tests._mcp_kit import connect

    # The rules allow login, so the guard lets the call on, and only then is
    # it refused: the tool would run without its own argument.
    server, agent = _login_server(["read", "login"])
    async with connect(server) as client:
        answer = await _call_with_both(client, agent, "login")
    assert answer["reason"] == "tool is not protected"
    assert "remove the tool's argument" in answer["detail"]
