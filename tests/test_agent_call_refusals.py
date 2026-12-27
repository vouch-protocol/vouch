"""``agent_id.call(session, tool, ...)`` against a stand-in session.

What is signed is what the guarded server publishes for the tool, and nothing
else. A server that publishes nothing, or something unclear, gets nothing: no
credential and no call. The target is the caller's or the grant's, never the
server's. The stand-in lists tools as a server writes them and notes every
call it is sent, so a refused call can be seen not to reach anything. It needs
no MCP SDK, so these tests run on every Python the package supports.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from vouch import AgentIdentity
from vouch.crypto import jcs
from vouch.exceptions import CallNotSent, VouchError
from vouch.keys import generate_identity

TARGET = "crm"
META = "com.vouch-protocol/credential"
INTENT = "com.vouch-protocol/intent"


@pytest.fixture(autouse=True)
def _no_grant(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def new_agent() -> AgentIdentity:
    return AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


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
    session: Any, name: str, *args: Any, agent_id: Optional[AgentIdentity] = None, **kwargs: Any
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
    with pytest.raises(CallNotSent, match="publishes nothing about what to sign") as refused:
        call(stand, "read", id=1)
    assert stand.sent == []
    # It never suggests sending the call some other way, which would send it unsigned.
    said = str(refused.value)
    assert "call_tool" not in said and "yourself" not in said
    assert "its owner" in said and "update" in said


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
    ("version 1.5", {"version": 1.5, "arguments": "all"}, "version 1.5"),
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


def test_version_1_written_as_1_0_is_version_1():
    """JSON has one kind of number: 1.0 is 1, as every language reads it."""
    stand = Stand([tool("read", {"version": 1.0, "arguments": "all"}, ["id"])])
    call(stand, "read", id="1")
    assert len(stand.sent) == 1


def test_an_unclear_template_is_said_plainly():
    stand = Stand([tool("read", {"resource": "r/{account}"}, ["id"])])
    with pytest.raises(CallNotSent) as refused:
        call(stand, "read", id="1")
    said = str(refused.value)
    assert "'the tool'" not in said and ": '" not in said
    assert said.endswith(
        "the server's resource template is unclear: the template 'r/{account}' names {account}, "
        "which is not one of its arguments"
    )


def test_a_fixed_template_is_refused_when_the_call_has_arguments():
    stand = Stand([tool("read", {"resource": "customers"}, ["id"])])
    with pytest.raises(CallNotSent, match="names none of the call's arguments"):
        call(stand, "read", id=1)
    assert stand.sent == []
    # With no arguments it says exactly what the call does.
    call(stand, "read")
    assert signed(stand)["resource"] == "customers"


def test_an_argument_the_template_needs_is_passed_or_has_a_default():
    """As the guard fills a template: the call's value, else the tool's default.
    With neither, or with null, the call is not sent."""
    stand = Stand([tool("read", {"resource": "reports/{path}"}, ["path", "limit"])])
    with pytest.raises(CallNotSent, match="needs the argument 'path'"):
        call(stand, "read", limit="1")
    with pytest.raises(CallNotSent, match="needs the argument 'path'"):
        call(stand, "read", path=None)
    assert stand.sent == []

    listed = tool("read", {"resource": "reports/{path}"}, ["path", "limit"])
    listed["inputSchema"]["properties"]["path"]["default"] = "q3"
    with_default = Stand([listed])
    call(with_default, "read", limit="1")
    assert signed(with_default)["resource"] == "reports/q3"
    assert with_default.sent[0][1] == {"limit": "1"}  # sent as the call gave it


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


@pytest.mark.parametrize(
    "value, why",
    [
        ("re\u0301sume\u0301", "a letter and its accent written as two characters"),
        ("\uff0e\uff0e\uff0fpayroll", "full-width"),
        ("\ufb01le", "ligature"),
    ],
    ids=["decomposed letters", "full-width", "a ligature"],
)
def test_each_unicode_refusal_says_what_it_found(value, why):
    stand = Stand([tool("read", {"resource": "reports/{path}"}, ["path"])])
    with pytest.raises(CallNotSent) as refused:
        call(stand, "read", path=value)
    assert why in str(refused.value)
    if value.startswith("re"):
        assert "full-width" not in str(refused.value)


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
    # delegate refuses a * in a resource, so this grant is signed by hand.
    intent = {"action": "read", "target": "*", "resource": "**", "delegatee": helper.did}
    grant = boss.signer.sign(intent=intent)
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
    pytest.importorskip("mcp")  # a second page is asked for with the SDK's own type
    stand = Stand(
        [tool("read", {"arguments": "all"}, ["id"])],
        [tool("read", {"resource": "r/{id}"}, ["id"])],
    )
    with pytest.raises(CallNotSent, match="lists this tool twice"):
        call(stand, "read", id="1")
    assert stand.sent == []


def test_every_page_of_tools_is_read():
    pytest.importorskip("mcp")  # a second page is asked for with the SDK's own type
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


def test_no_credential_from_before_stands_for_a_call_that_was_not_sent():
    """Like SignEachCall, call() clears the credential of the call now
    running before it starts, so a refused call never shows an older one."""
    from vouch.autosign import _current_credential

    stand = Stand([tool("read", None, ["id"])])

    async def go() -> Any:
        _current_credential.set({"id": "urn:uuid:an-older-call"})
        with pytest.raises(CallNotSent):
            await new_agent().call(stand, "read", id=1, target=TARGET)
        return _current_credential.get()

    assert run(go()) is None
    assert stand.sent == []
