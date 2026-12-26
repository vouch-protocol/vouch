"""What Python's ``sign_tools`` signs for a call, with no template given or with one.

Run from the repository root: ``python test-vectors/sign-tools/generate.py``.
"""

import json
from pathlib import Path

from vouch import AgentIdentity, sign_tools

HERE = Path(__file__).parent


def case(name, arguments, tool="run_report", floats=False, **settings):
    agent = AgentIdentity(persist=False)
    signed = []

    def run(**kwargs):
        return None

    run.__name__ = tool
    wrapped = sign_tools([run], signer=agent.signer, on_signed=signed.append, **settings)[0]
    entry = {"name": name, "tool": tool, "arguments": arguments, **settings}
    if floats:
        # JavaScript cannot tell 1.0 from 1, so the TypeScript SDK skips these.
        entry["floatText"] = True
    try:
        wrapped(**arguments)
    except PermissionError:
        entry["expect"] = {"refused": True}
        return entry
    intent = signed[0]["credentialSubject"]["intent"]
    keys = ("action", "target", "resource", "amount")
    entry["expect"] = {key: intent[key] for key in keys if key in intent}
    return entry


CASES = [
    case("no argument names either", {"a": 1, "b": "x"}),
    case("no arguments", {}),
    *[
        case(f"the target from {k}", {k: "api.example"})
        for k in ("target", "url", "endpoint", "to", "host", "service")
    ],
    case("the first target wins", {"service": "s", "url": "u", "to": "t"}),
    case("a target that is not text is passed over", {"url": 5, "host": "h"}),
    case("an empty target text ends the search", {"target": "", "url": "u"}),
    *[
        case(f"the resource from {k}", {k: "r/1"})
        for k in ("resource", "path", "id", "invoice_id", "query", "table")
    ],
    case("the first resource wins", {"table": "t", "path": "p", "id": 3}),
    case("a null resource is passed over", {"resource": None, "id": 7}),
    case("a number", {"id": 42}),
    case("a negative number", {"id": -3}),
    case("zero", {"id": 0}),
    case("yes", {"id": True}),
    case("no", {"query": False}),
    case("a float", {"id": 1.5}),
    case("a small float", {"id": 1.5e-07}),
    case("a whole float", {"id": 2.0}, floats=True),
    case("minus zero", {"id": -0.0}, floats=True),
    case("a list", {"id": ["a", 1, None, True]}),
    case("an object keeps its order", {"query": {"z": "it's", "a": [1, {"b": None}]}}),
    case("text with quotes and a line break", {"id": ["a'b\"c\nd\\"]}),
    case("an empty list is text", {"id": []}),
    case("text that is not plain ASCII", {"path": "café/☃"}),
    case("an empty resource is refused", {"id": ""}),
    case("a resource template", {"invoice": "42", "id": "other"}, resource="invoices/{invoice}"),
    case("a target template", {"region": "eu", "url": "u", "id": 1}, target="api/{region}"),
    case("a fixed target", {"url": "u"}, target="billing-api"),
    case("an amount", {"id": "a", "cost": 5}, amount="cost"),
    case("an amount that is missing", {"id": "a"}, amount="cost"),
    case("a template that names a missing argument", {"id": "a"}, resource="x/{nope}"),
]


if __name__ == "__main__":
    out = {
        "description": "What Python's sign_tools signs for one call. See README.md.",
        "cases": CASES,
    }
    (HERE / "vector.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
