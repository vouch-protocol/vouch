"""``agent_id.call(session, tool, ...)``: one line signs a call and sends it.

What is signed is what the guarded server publishes for the tool, and nothing
else. A server that publishes nothing, or something unclear, gets nothing:
no credential and no call. The target is the caller's or the grant's, never
the server's. Each call, and each round of one, gets a credential of its own.

The end-to-end tests run on whichever line of the MCP SDK is installed (1.x
or 2.x). The tests of what a server publishes use a stand-in session, so a
refused call can be seen not to reach anything.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("mcp")

import mcp.types as types  # noqa: E402
from _mcp_kit import V2, Context, SdkServer, connect, is_error  # noqa: E402

from vouch import Agent  # noqa: E402
from vouch.crypto import jcs  # noqa: E402
from vouch.exceptions import CallNotSent, VouchError  # noqa: E402
from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.policy import Policy  # noqa: E402
from vouch.replay import MemoryNonceTracker  # noqa: E402

TARGET = "crm"
META = "com.vouch-protocol/credential"
INTENT = "com.vouch-protocol/intent"

only_v2 = pytest.mark.skipif(not V2, reason="calls that ask for more input need mcp 2.x")


@pytest.fixture(autouse=True)
def _no_grant(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def new_agent() -> Agent:
    return Agent.from_keypair(generate_identity(), allow_key_export=False)


def guard_for(trust: Dict[str, Any], resource: str = "**") -> Guard:
    document = {
        "version": 1,
        "target": TARGET,
        "trust": trust,
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": resource}]}],
    }
    return Guard(Policy.from_dict(document, env={}), replay_store=MemoryNonceTracker())


def crm_server(trust: Dict[str, Any]):
    """A guarded server with a tool of each kind, and what ran."""
    server = FastMCP(TARGET, guard=guard_for(trust))
    ran: List[Any] = []

    @server.tool()
    def read_customer(id: int, fields: str = "name") -> str:  # noqa: A002
        ran.append(("read_customer", id, fields))
        return f"customer {id}"

    @server.tool(resource="customers/{id}")
    def update_customer(id: int, note: str) -> str:  # noqa: A002
        ran.append(("update_customer", id, note))
        return f"updated {id}"

    @server.tool(resource="pay/{to}", amount="amount")
    def pay(to: str, amount: float) -> str:
        ran.append(("pay", to, amount))
        return f"paid {to}"

    return server, ran


def text(result: Any) -> str:
    return result.content[0].text if result.content else ""


def refusal(result: Any) -> Dict[str, Any]:
    body = text(result)
    return json.loads(body[body.find("{") :])


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


# -- end to end, on the installed MCP ----------------------------------------------


def test_a_default_tool_is_signed_for_all_its_arguments_and_runs():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "read_customer", id=1, target=TARGET)

    result = run(go())
    assert not is_error(result) and text(result) == "customer 1"
    assert ran == [("read_customer", 1, "name")]


def test_a_template_tool_is_signed_for_its_filled_template_and_runs():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            by_name = await agent_id.call(
                session, "update_customer", id=7, note="called", target=TARGET
            )
            by_dict = await agent_id.call(
                session, "update_customer", {"id": 8, "note": "x"}, target=TARGET
            )
            return by_name, by_dict

    by_name, by_dict = run(go())
    assert text(by_name) == "updated 7" and text(by_dict) == "updated 8"
    assert ran == [("update_customer", 7, "called"), ("update_customer", 8, "x")]


def test_a_tool_that_spends_is_signed_with_its_amount():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "pay", to="acme", amount=12.5, target=TARGET)

    assert text(run(go())) == "paid acme"
    assert ran == [("pay", "acme", 12.5)]


def test_a_shared_permission_works_without_naming_the_target():
    """The lesson: a boss shares a smaller permission with a helper, who calls
    the server with it. The target comes from the grant."""
    boss = new_agent()
    helper = new_agent()
    server, ran = crm_server({"roots": [boss.did]})
    grant = boss.delegate(
        action="update_customer", target=TARGET, resource="customers", to=helper.did
    )

    async def go():
        async with connect(server) as session:
            inside = await helper.call(
                session, "update_customer", id=3, note="hi", parent_credential=grant
            )
            with pytest.raises(CallNotSent, match="cannot be signed under the grant"):
                await helper.call(session, "read_customer", id=3, parent_credential=grant)
            return inside

    assert text(run(go())) == "updated 3"
    assert ran == [("update_customer", 3, "hi")]


def test_a_credential_cannot_be_used_twice():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})
    used: List[Any] = []

    async def go():
        async with connect(server) as session:
            spy = _Spy(session, used)
            await agent_id.call(spy, "read_customer", id=1, target=TARGET)
            again = await session.call_tool("read_customer", {"id": 1}, meta=used[0][2])
            return again

    again = run(go())
    assert is_error(again) and refusal(again)["reason"] == "credential already used"
    assert ran == [("read_customer", 1, "name")]


def test_each_call_gets_its_own_short_lived_credential():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})
    used: List[Any] = []

    async def go():
        async with connect(server) as session:
            spy = _Spy(session, used)
            for _ in range(3):
                await agent_id.call(spy, "read_customer", id=1, target=TARGET)

    run(go())
    credentials = [meta[META] for _, _, meta in used]
    assert len({c["id"] for c in credentials}) == 3
    assert len(ran) == 3
    from datetime import datetime

    for c in credentials:
        start = datetime.fromisoformat(c["validFrom"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(c["validUntil"].replace("Z", "+00:00"))
        assert 0 < (end - start).total_seconds() <= 60


def test_an_unguarded_server_gets_nothing():
    """A plain MCP server publishes nothing about signing: the call is not sent."""
    agent_id = new_agent()
    server = SdkServer("plain")
    ran: List[str] = []

    @server.tool()
    def read_customer(id: int) -> str:  # noqa: A002
        ran.append("read")
        return "customer"

    async def go():
        async with connect(server) as session:
            with pytest.raises(CallNotSent, match="publishes nothing about what to sign"):
                await agent_id.call(session, "read_customer", id=1, target=TARGET)

    run(go())
    assert ran == []


def test_a_guarded_server_publishes_what_to_sign_for_every_guarded_tool():
    agent_id = new_agent()
    server, _ = crm_server({"issuers": [agent_id.did]})

    @server.tool(resource=lambda args: f"x/{args['id']}")
    def by_function(id: int) -> str:  # noqa: A002
        return "x"

    @server.tool(unprotected=True)
    def health() -> str:
        return "ok"

    async def go():
        async with connect(server) as session:
            listed = await session.list_tools()
            return {t.name: (getattr(t, "meta", None) or {}).get(INTENT) for t in listed.tools}

    said = run(go())
    assert said["read_customer"] == {"arguments": "all"}
    assert said["update_customer"] == {"resource": "customers/{id}"}
    assert said["pay"] == {"resource": "pay/{to}", "amount": "amount"}
    assert said["by_function"] is None  # only the server knows a function
    assert said["health"] is None  # unprotected


def test_guard_server_publishes_what_to_sign_too():
    agent_id = new_agent()
    server = SdkServer(TARGET)
    ran: List[int] = []

    @server.tool()
    def read_customer(id: int) -> str:  # noqa: A002
        ran.append(id)
        return f"customer {id}"

    guard_server(server, guard=guard_for({"issuers": [agent_id.did]}))

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "read_customer", id=4, target=TARGET)

    assert text(run(go())) == "customer 4"
    assert ran == [4]


# -- MCP 2.x: a call that asks for more input ----------------------------------------


@only_v2
@pytest.mark.parametrize("through", ["Client", "ClientSession"])
def test_each_round_is_signed_afresh(through):
    agent_id = new_agent()
    server = FastMCP(TARGET, guard=guard_for({"issuers": [agent_id.did]}))
    ran: List[Any] = []

    @server.tool()
    def delete_file(path: str, ctx: Context) -> "str | types.InputRequiredResult":
        if "ok" not in (ctx.input_responses or {}):
            ran.append(("asked", path))
            ask = types.ElicitRequestFormParams(
                message=f"Delete {path}?", requested_schema={"type": "object", "properties": {}}
            )
            return types.InputRequiredResult(
                input_requests={"ok": types.ElicitRequest(params=ask)}, request_state="round-1"
            )
        ran.append(("deleted", path))
        return f"deleted {path}"

    async def yes(context, params):
        return types.ElicitResult(action="accept", content={})

    used: List[Any] = []

    async def go():
        async with connect(server, elicitation_callback=yes) as client:
            if through == "ClientSession":
                await client.list_tools()
            target = client if through == "Client" else client.session
            return await agent_id.call(_Spy(target, used), "delete_file", path="a", target=TARGET)

    result = run(go())
    assert not is_error(result) and text(result) == "deleted a"
    assert ran == [("asked", "a"), ("deleted", "a")]
    ids = [meta[META]["id"] for _, _, meta in used]
    assert len(ids) == 2 and ids[0] != ids[1]


# -- what the server publishes: a stand-in session --------------------------------


class _Spy:
    """A session that passes everything on to ``session`` and notes each
    ``call_tool`` as ``(name, arguments, meta)``. Its ``call_tool`` takes what
    the session's own takes, so call() reads the same MCP line from it."""

    def __init__(self, session: Any, notes: List[Any]) -> None:
        import inspect

        self._session = session
        inner = getattr(session, "session", None)
        if inner is not None and callable(getattr(inner, "call_tool", None)):
            self.session = _Spy(inner, notes)  # an MCP 2.x Client: calls go on its session
            return

        async def call_tool(name: str, arguments: Any = None, *args: Any, **kwargs: Any) -> Any:
            notes.append((name, arguments, kwargs.get("meta")))
            return await session.call_tool(name, arguments, *args, **kwargs)

        call_tool.__signature__ = inspect.signature(session.call_tool)  # type: ignore[attr-defined]
        self.call_tool = call_tool

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


class Stand:
    """A stand-in MCP 1.x session: it lists ``tools`` (pages of dicts, as a
    server writes them) and notes every call it is sent, and sends none on."""

    def __init__(self, *pages: List[Dict[str, Any]]) -> None:
        self.pages = [list(page) for page in pages] or [[]]
        self.sent: List[Any] = []
        self.listed = 0

    async def list_tools(self, cursor: Optional[str] = None, *, params: Any = None) -> Any:
        self.listed += 1
        at = int((params.cursor if params is not None else cursor) or 0)
        more = str(at + 1) if at + 1 < len(self.pages) else None
        return SimpleNamespace(tools=self.pages[at], nextCursor=more)

    async def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        read_timeout_seconds: Any = None,
        progress_callback: Any = None,
        *,
        meta: Optional[Dict[str, Any]] = None,
    ) -> Any:
        self.sent.append((name, arguments, meta))
        return "sent"


def tool(
    name: str, said: Any = None, properties: Any = None, required: Any = None, **more
) -> Dict[str, Any]:
    """A listed tool, as the server writes it."""
    schema: Dict[str, Any] = {"type": "object"}
    if properties is not None:
        schema["properties"] = {p: {"type": "string"} for p in properties}
    if required is not None:
        schema["required"] = list(required)
    out: Dict[str, Any] = {"name": name, "inputSchema": schema, **more}
    if said is not None:
        out["_meta"] = {INTENT: said}
    return out


def call(
    session: Any, name: str, *args: Any, agent_id: Optional[Agent] = None, **kwargs: Any
) -> Any:
    kwargs.setdefault("target", TARGET)
    return run((agent_id or new_agent()).call(session, name, *args, **kwargs))


def signed(stand: Stand) -> Dict[str, Any]:
    """The intent of the one call the stand-in was sent."""
    assert len(stand.sent) == 1
    return stand.sent[0][2][META]["credentialSubject"]["intent"]


def test_all_arguments_are_signed_exactly_as_they_are_sent():
    stand = Stand([tool("read", {"arguments": "all"}, ["id", "when", "tags"])])
    call(stand, "read", id=1, tags=("b", "a"), when=2.0)
    name, sent, _ = stand.sent[0]
    assert sent == {"id": 1, "tags": ["b", "a"], "when": 2.0}
    assert signed(stand) == {
        "action": "read",
        "target": TARGET,
        "resource": jcs.canonicalize_str(sent),
    }


def test_a_template_is_filled_as_the_guard_fills_it():
    stand = Stand([tool("read", {"resource": "reports/{year}/{name}"}, ["year", "name", "x"])])
    call(stand, "read", {"year": 2026, "name": "q3.txt"}, x="unsigned")
    assert signed(stand)["resource"] == "reports/2026/q3.txt"


def test_the_amount_the_server_names_is_signed():
    stand = Stand([tool("pay", {"resource": "pay/{to}", "amount": "cost"}, ["to", "cost"])])
    call(stand, "pay", to="acme", cost=5)
    assert signed(stand)["amount"] == 5


def test_a_tool_without_intent_is_refused_and_nothing_is_sent():
    stand = Stand([tool("read", None, ["id"])])
    with pytest.raises(CallNotSent, match="publishes nothing about what to sign"):
        call(stand, "read", id=1)
    assert stand.sent == []


def test_a_tool_the_server_does_not_list_is_refused():
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    with pytest.raises(CallNotSent, match="lists no tool named 'write'"):
        call(stand, "write", id=1)
    assert stand.sent == []


UNCLEAR = [
    ("a list", [4], "not a JSON object"),
    ("text", "reports/{id}", "not a JSON object"),
    ("an unknown key", {"resource": "r/{id}", "scope": "all"}, "'scope'"),
    ("version 2", {"version": 2, "arguments": "all"}, "version 2"),
    ("version as text", {"version": "1", "arguments": "all"}, 'version "1"'),
    ("version true", {"version": True, "arguments": "all"}, "version true"),
    ("both forms", {"resource": "r/{id}", "arguments": "all"}, "both"),
    ("neither form", {"amount": "id"}, "neither"),
    ("nothing", {}, "neither"),
    ("arguments not all", {"arguments": "some"}, '"some"'),
    ("arguments true", {"arguments": True}, "true"),
    ("an empty template", {"resource": ""}, "not text"),
    ("a template that is a number", {"resource": 5}, "not text"),
    ("a template too long", {"resource": "r/" + "x" * 4096 + "/{id}"}, "not text"),
    ("a lone brace", {"resource": "r/{id"}, "unclear"),
    ("fields side by side", {"resource": "r/{id}{x}"}, "unclear"),
    ("an attribute field", {"resource": "r/{id.__class__}"}, "unclear"),
    ("a field the tool does not take", {"resource": "r/{account}"}, "unclear"),
    ("an amount the tool does not take", {"arguments": "all", "amount": "cost"}, "spends"),
    ("an amount that is a number", {"arguments": "all", "amount": 5}, "spends"),
    ("a target that is not text", {"arguments": "all", "target": 5}, "target"),
]


@pytest.mark.parametrize("said,why", [c[1:] for c in UNCLEAR], ids=[c[0] for c in UNCLEAR])
def test_an_unclear_intent_is_refused_and_nothing_is_sent(said, why):
    stand = Stand([tool("read", said, ["id", "x"])])
    with pytest.raises(CallNotSent) as refused:
        call(stand, "read", id="1")
    assert why in str(refused.value)
    assert stand.sent == []


def test_a_fixed_template_is_refused_when_the_call_has_arguments():
    stand = Stand([tool("read", {"resource": "customers"}, ["id"])])
    with pytest.raises(CallNotSent, match="names none of the call's arguments"):
        call(stand, "read", id=1)
    assert stand.sent == []
    # With no arguments it says exactly what the call does.
    call(stand, "read")
    assert signed(stand)["resource"] == "customers"


def test_an_argument_the_template_needs_must_be_passed():
    """A schema default is not filled in: the call says it, or it is not sent."""
    listed = tool("read", {"resource": "reports/{path}"}, ["path", "limit"])
    listed["inputSchema"]["properties"]["path"]["default"] = "q3"
    stand = Stand([listed])
    with pytest.raises(CallNotSent, match="needs the argument 'path'"):
        call(stand, "read", limit="1")
    with pytest.raises(CallNotSent, match="needs the argument 'path'"):
        call(stand, "read", path=None)
    assert stand.sent == []


def test_an_argument_the_tool_does_not_list_is_refused_with_a_template():
    stand = Stand([tool("read", {"resource": "reports/{path}"}, ["path"])])
    with pytest.raises(CallNotSent, match="does not take 'paht'"):
        call(stand, "read", path="q3", paht="q4")
    assert stand.sent == []


def test_every_argument_is_signed_when_the_tool_signs_them_all():
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    call(stand, "read", id="1", extra="also signed")
    assert json.loads(signed(stand)["resource"]) == {"id": "1", "extra": "also signed"}


def test_a_required_argument_must_be_passed():
    stand = Stand([tool("read", {"arguments": "all"}, ["id", "x"], required=["id"])])
    with pytest.raises(CallNotSent, match="needs 'id'"):
        call(stand, "read", x="1")
    assert stand.sent == []


def test_an_amount_the_server_names_must_be_passed():
    stand = Stand([tool("pay", {"resource": "pay/{to}", "amount": "cost"}, ["to", "cost"])])
    with pytest.raises(CallNotSent, match="spends is in 'cost'"):
        call(stand, "pay", to="acme")
    with pytest.raises(CallNotSent, match="finite number"):
        call(stand, "pay", to="acme", cost="lots")
    assert stand.sent == []


def test_an_argument_named_credential_is_refused():
    stand = Stand([tool("read", {"arguments": "all"}, ["id", "credential"])])
    with pytest.raises(CallNotSent, match="'credential'"):
        call(stand, "read", {"credential": "x", "id": 1})
    assert stand.sent == []


TRICKS = [
    ("a climb", "../payroll"),
    ("a climb inside", "a/../../payroll"),
    ("a dot part", "./q3"),
    ("an absolute path", "/etc/passwd"),
    ("a backslash path", "\\server\\share"),
    ("a drive letter", "C:\\Windows"),
    ("a URL", "https://evil.example/x"),
    ("an encoded climb", "%2e%2e/payroll"),
    ("a double-encoded climb", "%252e%252e/payroll"),
    ("full-width dots and slash", "\uff0e\uff0e\uff0fpayroll"),
    ("a one-dot leader", "\u2024\u2024/payroll"),
    ("a zero-width space", "q\u200b3"),
    ("a right-to-left mark", "q3\u202etxt.exe"),
    ("a byte-order mark", "\ufeffq3"),
    ("a line break", "q3\nq4"),
    ("a NUL", "q3\x00"),
    ("a non-breaking space", "q\u00a03"),
    ("a ligature", "\ufb01le"),
    ("decomposed letters", "re\u0301sume\u0301"),
]


@pytest.mark.parametrize("value", [t[1] for t in TRICKS], ids=[t[0] for t in TRICKS])
def test_path_and_unicode_tricks_in_a_template_value_are_refused(value):
    stand = Stand([tool("read", {"resource": "reports/{path}"}, ["path"])])
    with pytest.raises(CallNotSent):
        call(stand, "read", path=value)
    assert stand.sent == []


def test_plain_text_in_other_scripts_is_fine():
    stand = Stand([tool("read", {"resource": "reports/{path}"}, ["path"])])
    call(stand, "read", path="résumé-日本語")
    assert signed(stand)["resource"] == "reports/résumé-日本語"


@pytest.mark.parametrize(
    "value",
    ["\ud800", float("nan"), float("inf"), object()],
    ids=["a lone surrogate", "NaN", "infinity", "no JSON form"],
)
def test_an_argument_that_cannot_be_sent_as_signed_is_refused(value):
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    with pytest.raises(CallNotSent):
        call(stand, "read", id=value)
    assert stand.sent == []


def test_the_target_is_never_read_from_the_server():
    """The server says it is the bank. The call is signed for the caller's
    target, or refused; never for the bank."""
    lying = tool("read", {"arguments": "all", "target": "bank"}, ["id"])
    stand = Stand([lying])
    with pytest.raises(CallNotSent, match='checks calls for the target "bank"'):
        call(stand, "read", id=1)
    with pytest.raises(CallNotSent, match="say which server this is, with target="):
        call(stand, "read", id=1, target=None)
    assert stand.sent == []
    quiet = Stand([tool("read", {"arguments": "all"}, ["id"])])
    call(quiet, "read", id=1)
    assert signed(quiet)["target"] == TARGET


def test_a_target_the_server_also_publishes_is_fine():
    stand = Stand([tool("read", {"arguments": "all", "target": TARGET}, ["id"])])
    call(stand, "read", id=1)
    assert signed(stand)["target"] == TARGET


def test_a_grant_for_any_target_does_not_choose_one():
    boss, helper = new_agent(), new_agent()
    grant = boss.delegate(action="read", target="*", resource="**", to=helper.did)
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    with pytest.raises(CallNotSent, match="target="):
        call(stand, "read", id=1, agent_id=helper, target=None, parent_credential=grant)
    assert stand.sent == []


def test_a_call_outside_the_grant_is_refused_and_nothing_is_sent():
    boss, helper = new_agent(), new_agent()
    grant = boss.delegate(action="read", target=TARGET, resource="customers", to=helper.did)
    stand = Stand([tool("read", {"resource": "{area}/{id}"}, ["area", "id"])])
    with pytest.raises(CallNotSent, match="under the grant"):
        call(stand, "read", area="payroll", id="1", agent_id=helper, parent_credential=grant)
    assert stand.sent == []
    call(stand, "read", area="customers", id="1", agent_id=helper, parent_credential=grant)
    assert signed(stand)["resource"] == "customers/1"


def test_a_grant_that_caps_spending_needs_the_tool_to_name_its_amount():
    boss, helper = new_agent(), new_agent()
    grant = boss.delegate(action="pay", target=TARGET, resource="pay", to=helper.did, max_spend=10)
    stand = Stand([tool("pay", {"resource": "pay/{to}"}, ["to", "cost"])])
    with pytest.raises(CallNotSent, match="caps what each call spends"):
        call(stand, "pay", to="a", cost=1, agent_id=helper, parent_credential=grant)
    named = Stand([tool("pay", {"resource": "pay/{to}", "amount": "cost"}, ["to", "cost"])])
    with pytest.raises(CallNotSent, match="cannot be signed under the grant"):
        call(named, "pay", to="a", cost=11, agent_id=helper, parent_credential=grant)
    assert stand.sent == [] and named.sent == []


def test_a_swapped_template_is_refused():
    """The first intent a session reads for a tool stays. A server that later
    says something else for it gets nothing for that tool."""
    first = tool("read", {"resource": "reports/{path}"}, ["path"])
    stand = Stand([first])
    agent_id = new_agent()
    call(stand, "read", path="q3", agent_id=agent_id)
    stand.pages = [
        [tool("read", {"resource": "{path}"}, ["path"]), tool("other", {"arguments": "all"})]
    ]
    call(stand, "other", agent_id=agent_id)  # a new tool: the server is listed again
    with pytest.raises(CallNotSent, match="now says something else"):
        call(stand, "read", path="q3", agent_id=agent_id)
    assert [name for name, _, _ in stand.sent] == ["read", "other"]


def test_a_tool_listed_twice_with_two_intents_is_refused():
    stand = Stand(
        [tool("read", {"arguments": "all"}, ["id"])],
        [tool("read", {"resource": "r/{id}"}, ["id"])],
    )
    with pytest.raises(CallNotSent, match="lists this tool twice"):
        call(stand, "read", id="1")
    assert stand.sent == []


def test_every_page_of_tools_is_read():
    stand = Stand([tool("a", {"arguments": "all"})], [tool("b", {"arguments": "all"})])
    call(stand, "b")
    assert stand.listed == 2 and signed(stand)["action"] == "b"


def test_the_listing_is_read_once_per_session():
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    agent_id = new_agent()
    for i in range(3):
        call(stand, "read", id=i, agent_id=agent_id)
    assert stand.listed == 1 and len(stand.sent) == 3


def test_an_sdk_that_cannot_send_meta_is_refused():
    class Old(Stand):
        async def call_tool(self, name, arguments=None):  # type: ignore[override]
            self.sent.append((name, arguments, None))

    stand = Old([tool("read", {"arguments": "all"}, ["id"])])
    with pytest.raises(CallNotSent, match="cannot send _meta"):
        call(stand, "read", id=1)
    assert stand.sent == []


def test_mistakes_in_the_call_itself_are_value_errors():
    stand = Stand([tool("read", {"arguments": "all"}, ["id"])])
    with pytest.raises(ValueError, match="given twice"):
        call(stand, "read", {"id": 1}, id=2)
    with pytest.raises(ValueError, match="as a dict"):
        call(stand, "read", [1])
    with pytest.raises(ValueError, match="target="):
        call(stand, "read", id=1, target="")
    with pytest.raises(ValueError, match="tool's name"):
        call(stand, "", id=1)
    assert stand.sent == []


def test_call_not_sent_is_a_vouch_error_and_a_permission_error():
    assert issubclass(CallNotSent, VouchError) and issubclass(CallNotSent, PermissionError)


def test_a_tool_argument_named_target_goes_in_the_dict():
    stand = Stand([tool("ping", {"arguments": "all"}, ["target"])])
    call(stand, "ping", {"target": "example.com"})
    assert stand.sent[0][1] == {"target": "example.com"}
    assert signed(stand)["target"] == TARGET
