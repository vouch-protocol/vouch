"""
Generate the vectors for the tool calls an OpenAI model asks for, and for the
question Hasura asks its webhook.

    PYTHONPATH=. python test-vectors/other-calls/generate.py [--check]

Every answer comes from ``vouch/guard/openai.py`` and ``vouch/guard/hasura.py``.
An answer written here by hand is one Python does not give yet: the case then
says ``notYet``, and that goes away by itself when Python gives it and this
script runs again.
"""

import json
import sys
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import decide, guard as kit, refused_soon, write  # noqa: E402

AGENT, COMPANY = kit.Party(2), kit.Party(1)
OPEN = [{"did": "*", "allow": [{"id": "anything", "action": "*", "target": "*", "resource": "**"}]}]
ONLY_AGENT = kit.policy({"issuers": [AGENT.did]}, rules=OPEN)


# ---------------------------------------------------------------------------
# What Python answers
# ---------------------------------------------------------------------------


def openai_call(case: Dict[str, Any]) -> Dict[str, Any]:
    """The call that Python reads in a model's tool call, the arguments the
    function gets, and the guard's whole decision. The first two are None when
    the arguments cannot be used."""
    from vouch.guard._tool_calls import _extract
    from vouch.guard.openai import check_tool_call

    seen: List[Any] = []

    def ask(made: Any, _host: Any) -> Any:
        check = made.check
        made.check = lambda credential, call: seen.append(call) or check(credential, call)
        return check_tool_call(
            made,
            case["toolCall"],
            case["credential"],
            resource=case["resource"],
            amount=case["amount"],
        )

    decided = decide(case, ask)
    (call,) = seen
    if call.resource_error is not None:
        # The note is the name of Python's own error.
        words = {} if call.resource_error.startswith("TemplateError") else {"freeNote": True}
        return {"call": None, "arguments": None, **decided, **words}
    read: Dict[str, Any] = {"action": call.action, "resource": call.resource}
    if call.amount is not None:
        # A number, or null for something the guard cannot compare.
        read["amount"] = call.amount if call.amount == call.amount else None
    given = _extract(case["toolCall"])[1]
    arguments = {name: value for name, value in given.items() if name != "credential"}
    return {"call": read, "arguments": arguments, **decided}


def headers_of(lines: List[List[str]]) -> Any:
    """Header lines, as Python's own HTTP server hands them over."""
    out = Message()
    for name, value in lines:
        out[name] = value
    return out


def roles_of(given: Any) -> Any:
    from vouch.guard.hasura import RoleMapping

    names = {"didRoles": "did_roles", "orgRoles": "org_roles", "orgPrefixRoles": "org_prefix_roles"}
    words = {"defaultRole": "default_role", "delegatedRole": "delegated_role"}
    if given is None:
        return None
    options: Dict[str, Any] = {names[k]: dict(v) for k, v in given.items() if k in names}
    options.update({words[k]: v for k, v in given.items() if k in words})
    return RoleMapping(**options)


def hasura(case: Dict[str, Any]) -> Dict[str, Any]:
    """What the webhook answers, and the guard's whole decision."""
    from vouch.guard.hasura import HasuraWebhook

    answers: List[Any] = []

    def ask(made: Any, _host: Any) -> Any:
        said: List[Any] = []
        check = made.check
        made.check = lambda credential, call: said.append(check(credential, call)) or said[-1]
        webhook = HasuraWebhook(
            made, resource=case["resource"], roles=roles_of(case["roles"]), header=case["header"]
        )
        answers.append(webhook.authenticate(headers_of(case["headers"])))
        return said[0]

    decided = decide(case, ask)
    ((allowed, body),) = answers
    return {"status": 200 if allowed else 401, "body": body, **decided}


def session(case: Dict[str, Any]) -> Dict[str, str]:
    """The session variables for a verified credential."""
    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    given = json.loads(case["passport"])
    links = [SimpleNamespace(issuer=link["issuer"]) for link in given["delegationChain"]]
    passport = SimpleNamespace(
        issuer=given["issuer"],
        intent=given["intent"],
        delegation_chain=links,
        key_named_by=given.get("keyNamedBy"),
    )
    webhook = SimpleNamespace(roles=roles_of(case["roles"]) or RoleMapping())
    webhook._role = lambda p: HasuraWebhook._role(webhook, p)
    return HasuraWebhook._session_vars(webhook, passport)


# ---------------------------------------------------------------------------
# OpenAI tool calls
# ---------------------------------------------------------------------------


def tool_call(arguments: Any, name: Any = "book_table") -> Dict[str, Any]:
    """A tool call as Chat Completions gives it."""
    function = {"name": name, "arguments": arguments}
    return {"id": "call_1", "type": "function", "function": function}


def signed(action: str, resource: str, **more: Any) -> str:
    wants = {"action": action, "target": kit.TARGET, "resource": resource, **more}
    return kit.compact(kit.credential(AGENT, wants))


def openai() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(
        name: str,
        given: Any,
        signs: Any,
        *,
        resource: Any = None,
        amount: Any = None,
        states: Any = None,
        action: str = "book_table",
        refuse: bool = False,
        **more: Any,
    ) -> None:
        """``signs``: the resource the credential names. ``refuse``: the
        arguments have no one reading, so they are not used."""
        extra = {} if states is None else {"amount": states}
        case: Dict[str, Any] = {
            "name": name,
            "toolCall": given,
            "resource": resource,
            "amount": amount,
            "policy": ONLY_AGENT,
            "credential": None if signs is None else signed(action, signs, **extra),
            "now": kit.NOW,
            **more,
        }
        case.update(openai_call(case))
        if refuse:
            why = "arguments cannot be canonicalized"
            reason = "credential does not match request"
            case = refused_soon(case, reason, why, call=None, arguments=None)
        out.append(case)

    oslo = '{"city":"Oslo"}'
    add("it is signed for exactly its arguments", tool_call(oslo), oslo)
    add("spaces between the arguments do not count", tool_call('{ "city" : "Oslo" }\n'), oslo)
    add("the order of the arguments does not count", tool_call('{"b":2,"a":1}'), '{"a":1,"b":2}')
    add("another value", tool_call('{"city":"Rome"}'), oslo)
    add("one argument more", tool_call('{"city":"Oslo","seats":2}'), oslo)
    add("another function", tool_call(oslo, "cancel_table"), oslo)
    add("no credential", tool_call(oslo), None)
    add("used before", tool_call(oslo), oslo, store="used")
    add(
        "the Responses API has the name and the arguments at the top",
        {"type": "function_call", "call_id": "c1", "name": "book_table", "arguments": oslo},
        oslo,
    )
    add("arguments that are an object already", tool_call({"city": "Oslo"}), oslo)
    add("no arguments", tool_call(None), "{}")
    add("an empty object", tool_call("{}"), "{}")
    add(
        "letters that are not ASCII", tool_call('{"city":"Troms\\u00f8"}'), '{"city":"Troms\u00f8"}'
    )
    add("a number with a fraction of nothing", tool_call('{"seats":2.0}'), '{"seats":2}')
    add("a number written with an exponent", tool_call('{"seats":1e2}'), '{"seats":100}')
    add(
        "lists and objects",
        tool_call('{"a":[1,{"c":null,"b":true}]}'),
        '{"a":[1,{"b":true,"c":null}]}',
    )
    add(
        "the largest whole number",
        tool_call('{"n":18446744073709551615}'),
        '{"n":18446744073709551615}',
    )
    add(
        "the smallest whole number",
        tool_call('{"n":-9223372036854775808}'),
        '{"n":-9223372036854775808}',
    )
    deep = '{"a":%s}' % ("[" * 60 + "]" * 60)
    add("nested 61 deep", tool_call(deep), deep)
    add(
        "an argument called credential is taken out",
        tool_call('{"city":"Oslo","credential":"x"}'),
        oslo,
    )

    # -- text that is no JSON is the one argument _raw
    add("arguments that are no JSON", tool_call("Oslo"), '{"_raw":"Oslo"}')
    add("arguments that are an empty text", tool_call(""), '{"_raw":""}')
    add("arguments with a byte order mark", tool_call("\ufeff{}"), '{"_raw":"\ufeff{}"}')
    add("arguments that are a number, and no text", tool_call(7), '{"_raw":"7"}')
    add("arguments that end too early", tool_call('{"city":'), '{"_raw":"{\\"city\\":"}')

    # -- arguments that are used for nothing
    add("arguments that are a list", tool_call("[1]"), "[1]")
    add("arguments that are a text", tool_call('"Oslo"'), '"Oslo"')
    add("arguments that are null", tool_call("null"), "null")
    add("arguments that are a number", tool_call("7"), "7")
    big, raw = '{"n":18446744073709551616}', '{"_raw":%s}'
    add("a whole number past 64 bits", tool_call(big), big)
    for name, text in (
        ("a number that JSON does not have", '{"n":NaN}'),
        ("a number that has no end", '{"n":Infinity}'),
        ("a number that is too large", '{"n":1e999}'),
        ("half of a letter", '{"n":"\\ud800"}'),
    ):
        add(name, tool_call(text), raw % json.dumps(text))
    add("an argument that is there twice", tool_call('{"n":1,"n":1000}'), '{"n":1000}', refuse=True)
    add(
        "an argument that is there twice with one value",
        tool_call('{"city":"Oslo","city":"Oslo"}'),
        oslo,
        refuse=True,
    )
    add(
        "a name that is there twice further in",
        tool_call('{"to":{"id":1,"id":2}}'),
        '{"to":{"id":2}}',
        refuse=True,
    )
    add(
        "a name that is there twice, once with an escape",
        tool_call('{"city":"Oslo","c\\u0069ty":"Rome"}'),
        '{"city":"Rome"}',
        refuse=True,
    )
    add(
        "two arguments called credential",
        tool_call('{"city":"Oslo","credential":"x","credential":"y"}'),
        oslo,
        refuse=True,
    )

    # -- what it acts on, and what it spends
    table = "tables/{id}"
    add("a template", tool_call('{"id":7}'), "tables/7", resource=table)
    add("a template, and another value", tool_call('{"id":8}'), "tables/7", resource=table)
    add(
        "a template, and other arguments do not count",
        tool_call('{"id":7,"x":1}'),
        "tables/7",
        resource=table,
    )
    add("a template, and the argument is not there", tool_call("{}"), "tables/", resource=table)
    add(
        "a template, and the argument is null",
        tool_call('{"id":null}'),
        "tables/null",
        resource=table,
    )
    add(
        "a template, and the argument leads elsewhere",
        tool_call('{"id":"../x"}'),
        "tables/../x",
        resource=table,
    )
    pays = {"resource": "pay/{to}", "amount": "sum"}
    add(
        "the amount is the one that is signed",
        tool_call('{"to":"bo","sum":5}'),
        "pay/bo",
        states=5,
        **pays,
    )
    add("5.0 is 5", tool_call('{"to":"bo","sum":5.0}'), "pay/bo", states=5, **pays)
    add("another amount", tool_call('{"to":"bo","sum":500}'), "pay/bo", states=5, **pays)
    add("no amount is signed", tool_call('{"to":"bo","sum":5}'), "pay/bo", **pays)
    add("the amount is not there", tool_call('{"to":"bo"}'), "pay/bo", states=5, **pays)
    add("the amount is a text", tool_call('{"to":"bo","sum":"5"}'), "pay/bo", states=5, **pays)
    add("the amount is true", tool_call('{"to":"bo","sum":true}'), "pay/bo", states=1, **pays)
    add("the amount is null", tool_call('{"to":"bo","sum":null}'), "pay/bo", states=5, **pays)
    huge = 2**53
    add(
        "the amount is past 2**53",
        tool_call(f'{{"to":"bo","sum":{huge}}}'),
        "pay/bo",
        states=huge,
        **pays,
    )
    add(
        "the amount is there twice",
        tool_call('{"to":"bo","sum":1,"sum":5}'),
        "pay/bo",
        states=5,
        refuse=True,
        **pays,
    )
    return out


#: Tool calls that no credential may allow. Each has no name for its function,
#: or no function at all.
NO_FUNCTION: List[Dict[str, Any]] = [
    {"name": "no name", "toolCall": {"function": {"arguments": "{}"}}},
    {"name": "a name that is null", "toolCall": tool_call("{}", None)},
    {"name": "an empty name", "toolCall": tool_call("{}", "")},
    {"name": "an empty object", "toolCall": {}},
    {"name": "a function that is null", "toolCall": {"type": "function", "function": None}},
]


def without_function(case: Dict[str, Any]) -> Dict[str, Any]:
    """The same case, once Python has refused it for a credential that names no
    function either."""
    given = {
        "toolCall": case["toolCall"],
        "resource": None,
        "amount": None,
        "policy": ONLY_AGENT,
        "credential": signed("-", "{}"),
        "now": kit.NOW,
    }
    assert not openai_call(given)["expect"]["allowed"], case["name"]
    return dict(case, credential=given["credential"], policy=ONLY_AGENT, now=kit.NOW)


# ---------------------------------------------------------------------------
# Hasura
# ---------------------------------------------------------------------------

GRAPH = "graphql/orders"
HEADER = "Vouch-Credential"


def webhooks() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: str, headers: Any, *, twice: bool = False, **more: Any) -> None:
        case: Dict[str, Any] = {
            "name": name,
            "resource": GRAPH,
            "header": HEADER,
            "headers": headers,
            "roles": None,
            "policy": ONLY_AGENT,
            "now": kit.NOW,
            **more,
        }
        case.update(hasura(case))
        if twice:
            reason = "credential not readable"
            case = refused_soon(case, reason, "not valid JSON", status=401, body={"error": reason})
        out.append(case)

    good = signed("hasura.request", GRAPH)
    add("a good credential", [["Accept", "*/*"], [HEADER, good]])
    add("the header in small letters", [[HEADER.lower(), good]])
    add("the header in capital letters", [[HEADER.upper(), good]])
    add("no header", [["Accept", "*/*"]])
    add("no headers at all", [])
    add("an empty header", [[HEADER, ""]])
    add("a header that is no JSON", [[HEADER, "Bearer abc"]])
    add("a header with a longer name", [[HEADER + "s", good]])
    add("a header with another name", [["Authorization", good]])
    add("the header has a name of its own", [["X-Agent", good]], header="X-Agent")
    add("the usual header, when it has a name of its own", [[HEADER, good]], header="X-Agent")
    add("used before", [[HEADER, good]], store="used")
    add("for another action", [[HEADER, signed("read", GRAPH)]])
    add("for another resource", [[HEADER, signed("hasura.request", "graphql/people")]])
    add(
        "from somebody who is not trusted",
        [[HEADER, good]],
        policy=kit.policy({"issuers": [COMPANY.did]}, rules=OPEN),
    )
    address = "https://api.company.example/v1/graphql"
    exact = [{"did": "*", "allow": [{"action": "hasura.request", "resource": address}]}]
    add(
        "the resource is a web address",
        [[HEADER, signed("hasura.request", address)]],
        resource=address,
        policy=kit.policy({"issuers": [AGENT.did]}, rules=exact),
    )

    # -- two headers
    other = signed("hasura.request", GRAPH)
    add("two credentials", [[HEADER, good], [HEADER, other]], twice=True)
    add("two credentials, in two spellings", [[HEADER, good], [HEADER.lower(), other]], twice=True)
    add("the same credential twice", [[HEADER, good], [HEADER, good]], twice=True)
    add("a credential, and an empty header", [[HEADER, good], [HEADER, ""]], twice=True)
    add("an empty header, and a credential", [[HEADER, ""], [HEADER, good]], twice=True)

    # -- under a grant
    wants = {"action": "hasura.request", "target": kit.TARGET, "resource": GRAPH}
    grant = kit.credential(
        COMPANY, dict(wants, resource="graphql", delegatee=AGENT.did), seconds=3600
    )
    acting = kit.compact(kit.credential(AGENT, wants, subject=kit.under([grant], wants)))
    roots = kit.policy({"roots": [COMPANY.did]}, rules=OPEN)
    add("under a grant", [[HEADER, acting]], policy=roots)
    mapped = {"didRoles": [[AGENT.did, "orders"]], "defaultRole": "nobody"}
    add(
        "under a grant, for an agent that has a role",
        [[HEADER, acting]],
        policy=roots,
        roles=mapped,
    )
    add("an agent that has a role", [[HEADER, good]], roles=mapped)
    return out


def sessions() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    agent = "did:web:agent.company.example"
    wants: Dict[str, Any] = {"action": "hasura.request", "target": "files", "resource": GRAPH}

    def add(
        name: str, iss: str = agent, chain: Any = (), intent: Any = wants, roles: Any = None
    ) -> None:
        """``intent`` may be given as the JSON text it has."""
        links = [{"issuer": who} for who in chain]
        text = intent if isinstance(intent, str) else json.dumps(intent)
        passport = (
            f'{{"issuer":{json.dumps(iss)},"delegationChain":{json.dumps(links)},"intent":{text}}}'
        )
        case: Dict[str, Any] = {"name": name, "passport": passport, "roles": roles}
        out.append({**case, "session": session(case)})

    add("nobody has a role of its own")
    add("one grant", chain=["did:web:company.example"])
    add(
        "three grants",
        chain=["did:web:company.example", "did:web:team.example", "did:web:x.example"],
    )

    # -- roles
    by_did = [[agent, "orders"]]
    by_org = [["did:web:company.example", "company"]]
    add("a role by DID", roles={"didRoles": by_did})
    add("a DID that only starts the same", f"{agent}:two", roles={"didRoles": by_did})
    add(
        "a DID in capital letters",
        "did:web:Agent.company.example",
        roles={"didRoles": by_did},
    )
    add("a role by organization", "did:web:company.example", roles={"orgRoles": by_org})
    add(
        "an organization given as a domain",
        "did:web:company.example",
        roles={"orgRoles": [["company.example", "company"]]},
    )
    add("a name under the organization's is another", roles={"orgRoles": by_org})
    add(
        "a path under the organization's is another",
        "did:web:company.example:agent",
        roles={"orgRoles": by_org},
    )
    add("an organization that is no name", roles={"orgRoles": [["not a name", "company"]]})
    prefix = [["did:web:company.example", "team"]]
    add(
        "a role by the start of a DID",
        "did:web:company.example:agent",
        roles={"orgPrefixRoles": prefix},
    )
    add(
        "the start stops at a whole part",
        "did:web:company.example.evil:agent",
        roles={"orgPrefixRoles": prefix},
    )
    add(
        "the start is not the DID itself",
        "did:web:company.example",
        roles={"orgPrefixRoles": prefix},
    )
    add(
        "a start with its colon",
        "did:web:company.example:agent",
        roles={"orgPrefixRoles": [["did:web:company.example:", "team"]]},
    )
    add(
        "a start that is no DID",
        roles={"orgPrefixRoles": [["", "everybody"], ["web", "everybody"]]},
    )
    two = [["did:web:company.example", "all"], ["did:web:company.example:agent", "one"]]
    add(
        "the first start that fits",
        "did:web:company.example:agent:7",
        roles={"orgPrefixRoles": two},
    )
    every = {
        "didRoles": by_did,
        "orgRoles": [[agent, "company"]],
        "orgPrefixRoles": [["did:web", "web"]],
    }
    add("the DID comes first", roles=every)
    add("then the organization", roles={k: v for k, v in every.items() if k != "didRoles"})
    add("under a grant, the DID comes first", chain=["did:web:company.example"], roles=every)
    add(
        "under a grant, the organization does not count",
        chain=["did:web:company.example"],
        roles={k: v for k, v in every.items() if k != "didRoles"},
    )
    names = {"defaultRole": "guest", "delegatedRole": "helper"}
    add("another name for everybody else", roles=names)
    add("another name for who acts under a grant", chain=["did:web:company.example"], roles=names)

    # -- the digest of what was signed, over the text Python writes for it
    for name, text in (
        ("an amount of 5", '"amount":5'),
        ("an amount of 5.0", '"amount":5.0'),
        ("an amount of 0.1", '"amount":0.1'),
        ("an amount of 1e2", '"amount":1e2'),
        ("an amount of 1e16", '"amount":1e16'),
        ("an amount of 123456789012345680.0", '"amount":123456789012345680.0'),
        ("an amount of 1e-7", '"amount":1e-7'),
        ("an amount of 0.0001", '"amount":0.0001'),
        ("an amount of -0.0", '"amount":-0.0'),
        ("the largest double", '"amount":1.7976931348623157e308'),
        ("the smallest double", '"amount":5e-324'),
        ("a whole number of 64 bits", '"n":18446744073709551615'),
        ("a whole number below nothing", '"n":-9223372036854775808'),
        ("letters that are not ASCII", '"city":"Troms\u00f8 \u6587 \U0001f4c4"'),
        ("letters that JSON escapes", '"text":"a\\"b\\\\c/d\\n\\t\\u0001\\u007f"'),
        ("null, true and false", '"list":[null,true,false,{}, [], ""]'),
        ("names in order, further in too", '"z":{"b":1,"a":{"d":2,"c":3}},"B":1,"a":2,"_":3'),
        ("names that are not ASCII, in order", '"\U0001f4c4":1,"\uff5e":2,"\u00e9":3,"z":4'),
    ):
        add(name, intent=f'{{"action":"hasura.request",{text}}}')
    add("nothing was signed for", intent={})
    return out


def build() -> Dict[str, Any]:
    kit.COUNT["ids"] = 0
    return {
        "description": (
            "The tool calls an OpenAI model asks for, and the question Hasura asks its webhook: "
            "the call each one is, and what the guard says. README.md says what each member is."
        ),
        "version": "1.0",
        "openai": openai(),
        "noFunction": [without_function(case) for case in NO_FUNCTION],
        "hasura": webhooks(),
        "sessions": sessions(),
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
