"""
Generate tool-call.json: an MCP ``tools/call``, and the call a guard checks.

    PYTHONPATH=. python test-vectors/resource-template/tool_call_generate.py [--check]

It needs the MCP SDK for Python (``mcp``), since the answers come from the
guarded server itself (vouch/guard/mcp.py).

Each case has

- ``params``: the params of the request, as JSON text;
- ``resource``: the tool's resource template, or null for all its arguments;
- ``amount``: the argument that holds what a call spends, or null;
- ``schemaDefaults``: the defaults in the tool's input schema, by argument;
- ``expect``: what the guard gets, or ``{"refused": true}`` when the call is
  refused whatever its credential says (a guard may refuse it as it reads it, or
  later, for a ``resourceError``).

``read_call`` is also what tests/test_guard_decision_vector.py runs.
"""

import asyncio
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

OUT = Path(__file__).resolve().parent / "tool-call.json"

CREDENTIAL = "com.vouch-protocol/credential"
VOUCHER = "com.vouch-protocol/session-voucher"

#: What stands for an amount that is no number. Any text does.
NO_NUMBER = "not a number"


def read_call(case: Dict[str, Any]) -> Dict[str, Any]:
    """What the guarded MCP server hands its guard for one case."""
    from vouch.guard import Decision
    from vouch.guard import mcp

    params = json.loads(case["params"])
    given: Dict[str, Any] = {}

    class TheGuard:
        async def acheck(self, credential: Any, call: Any) -> Any:
            given.update(credential=credential, call=call)
            return Decision(True)

    counted: List[Dict[str, Any]] = []
    call_resource = mcp.call_resource

    def noted(arguments: Dict[str, Any], resource: Any = None) -> str:
        counted.append(arguments)
        return call_resource(arguments, resource)

    def tool(**arguments: Any) -> None:
        """Any arguments."""

    # The names a template uses are checked when a tool is made, not here.
    with (
        mock.patch.object(mcp, "check_resource"),
        mock.patch.object(mcp, "check_amount_setting"),
    ):
        served, _held = mcp._wrap(
            TheGuard(), tool, params["name"], "files", case["resource"], case["amount"]
        )
    schema = {"properties": {n: {"default": v} for n, v in case["schemaDefaults"].items()}}
    arguments = params.get("arguments")
    with mock.patch.object(mcp, "call_resource", noted):
        asyncio.run(
            mcp._RAW_CHECKS[served](
                arguments if isinstance(arguments, dict) else {},
                params.get("_meta"),
                None,
                mcp._schema_defaults(schema),
            )
        )
    from vouch._template import WIDE_FIELD

    call = given["call"]
    if call.resource_error is not None and not call.resource_error.startswith("TemplateError"):
        return {"refused": True}
    # A whole number outside the 64-bit range: the strict readers of the
    # other languages refuse the whole call before any template is filled.
    if call.resource_error is not None and WIDE_FIELD in call.resource_error:
        return {"refused": True}
    out: Dict[str, Any] = {"action": call.action}
    out["resource"] = call.resource if call.resource_error is None else None
    if call.resource_error is not None:
        out["resourceError"] = call.resource_error
    if call.resource_as_sent is not None and call.resource_as_sent != call.resource:
        out["resourceAsSent"] = call.resource_as_sent
    if call.amount is not None:
        nothing = isinstance(call.amount, float) and math.isnan(call.amount)
        out["amount"] = NO_NUMBER if nothing else call.amount
    if call.session_voucher is not None:
        out["sessionVoucher"] = call.session_voucher
    out["logResource"] = call.log_resource
    out["logArgs"] = call.log_args
    credential = given["credential"]
    if credential is not None and not isinstance(credential, str):
        credential = json.dumps(credential, ensure_ascii=False, separators=(",", ":"))
    return {
        "credential": credential,
        "call": out,
        "arguments": {name: v for name, v in counted[0].items() if name != "credential"},
    }


ALL = ["python", "typescript", "go", "rust", "cpp", "dotnet", "java", "swift"]
NOT_TYPESCRIPT = [name for name in ALL if name != "typescript"]
#: Why TypeScript cannot check a case: JavaScript rounds the number it is sent
#: to the nearest double before the SDK sees it.
TOO_LARGE_TO_JS = (
    "JavaScript reads 2**64 - 1 as 2**64, which is outside the range, so it refuses it."
)
IN_RANGE_TO_JS = (
    "JavaScript reads -2**63 - 1 as -2**63, which is inside the range, so it cannot refuse it."
)
EXPONENT_TO_JS = (
    "JavaScript reads 1e21 as the whole number 10**21, which is outside the 64-bit range, so it "
    "refuses it. The other languages read a decimal."
)


def questions() -> List[Any]:
    """(name, params, what the tool says of itself, more members of the case)."""
    shown = {CREDENTIAL: "{the credential}"}
    path = {"resource": "reports/{path}"}
    pay = {"amount": "cost"}

    def params(arguments: Any = ..., meta: Any = shown, name: str = "read") -> Dict[str, Any]:
        out: Dict[str, Any] = {"name": name}
        if arguments is not ...:
            out["arguments"] = arguments
        if meta is not ...:
            out["_meta"] = meta
        return out

    out: List[Any] = [
        # -- where the credential is
        ("the credential in _meta", params({"path": "q3"}), {}),
        ("the credential in an argument", params({"path": "q3", "credential": "{c}"}, ...), {}),
        ("one in each: _meta counts, and neither is signed", params({"credential": "{c}"}), {}),
        (
            "an empty one in _meta, and one in the argument",
            params({"credential": "{c}"}, {CREDENTIAL: ""}),
            {},
        ),
        (
            "a null one in _meta, and one in the argument",
            params({"credential": "{c}"}, {CREDENTIAL: None}),
            {},
        ),
        (
            "a credential that is an object",
            params({}, {CREDENTIAL: {"b": 1, "a": ["é", None]}}),
            {},
        ),
        ("a credential argument that is an object", params({"credential": {"id": "x"}}, ...), {}),
        ("a zero in _meta is what was sent", params({"credential": "{c}"}, {CREDENTIAL: 0}), {}),
        ("a false in _meta is what was sent", params({}, {CREDENTIAL: False}), {}),
        ("an empty list in _meta is what was sent", params({}, {CREDENTIAL: []}), {}),
        ("no credential", params({"path": "q3"}, {}), {}),
        ("no _meta", params({"path": "q3"}, ...), {}),
        ("an empty credential argument is none", params({"credential": ""}, ...), {}),
        ("a null credential argument is none", params({"credential": None}, ...), {}),
        # -- all the arguments, as one text
        ("no arguments", params(), {}),
        ("arguments that are null", params(None), {}),
        ("arguments in another order", params({"b": 1, "a": 2, "B": 3}), {}),
        (
            "numbers in one form",
            params({"a": 1.0, "b": 1e21, "c": 0.000001, "d": -0.0, "e": 100, "f": 1.5e-9}),
            {"languages": NOT_TYPESCRIPT, "why": EXPONENT_TO_JS},
        ),
        ("text with letters of many scripts", params({"é": "ü €", "😀": '\n\t"\\/'}), {}),
        ("lists and objects inside", params({"a": [1, {"z": [], "b": {}}], "c": None}), {}),
        ("true and false", params({"t": True, "f": False}), {}),
        # -- the tool's defaults
        (
            "a default the call leaves out",
            params({"path": "q3"}),
            {"schemaDefaults": {"format": "pdf"}},
        ),
        (
            "a default the call writes itself",
            params({"path": "q3", "format": "txt"}),
            {"schemaDefaults": {"format": "pdf"}},
        ),
        (
            "defaults that are false, zero and empty count",
            params({}),
            {"schemaDefaults": {"a": False, "b": 0, "c": "", "d": []}},
        ),
        ("a default that is null is none", params({"a": 1}), {"schemaDefaults": {"b": None}}),
        (
            "a null in the call is not a default",
            params({"format": None}),
            {"schemaDefaults": {"format": "pdf"}},
        ),
        # -- a template
        ("a template", params({"path": "2026/q3", "size": 3}), path),
        ("a template and a number", params({"path": 7}), path),
        ("a template and a boolean", params({"path": True}), path),
        (
            "a template with two fields",
            params({"team": "ops", "path": "q3"}),
            {"resource": "{team}/reports/{path}"},
        ),
        (
            "a template takes a default",
            params({"path": "q3"}),
            {"resource": "{team}/{path}", "schemaDefaults": {"team": "ops"}},
        ),
        ("a template names something the call does not pass", params({"size": 3}), path),
        ("a template and a null", params({"path": None}), path),
        ("a template and a list", params({"path": ["q3"]}), path),
        ("a template and an object", params({"path": {"a": 1}}), path),
        ("a template and a way out", params({"path": "../plans"}), path),
        ("a template and a place of its own", params({"path": "/etc/passwd"}), path),
        (
            "a template and a field that holds what ends it",
            params({"team": "ops/plans", "path": "q3"}),
            {"resource": "{team}/{path}"},
        ),
        (
            "a template never reads the credential",
            params({"credential": "{c}"}, ...),
            {"resource": "x/{credential}"},
        ),
        ("a long resource is not in the log line", params({"path": "x" * 130}), path),
        ("a resource with a new line is not in the log line", params({"path": "a\nb"}), path),
        # -- what a call spends
        ("an amount", params({"cost": 12, "to": "x"}, name="pay"), pay),
        ("an amount with a point", params({"cost": 12.5}, name="pay"), pay),
        ("an amount that is text", params({"cost": "12"}, name="pay"), pay),
        ("an amount that is true", params({"cost": True}, name="pay"), pay),
        ("an amount that is null", params({"cost": None}, name="pay"), pay),
        ("no amount in the call", params({"to": "x"}, name="pay"), pay),
        (
            "an amount from the tool's default",
            params({"to": "x"}, name="pay"),
            {**pay, "schemaDefaults": {"cost": 5}},
        ),
        (
            "an amount and a template",
            params({"cost": 12, "to": "x"}, name="pay"),
            {**pay, "resource": "accounts/{to}"},
        ),
        # -- a session voucher
        (
            "a session voucher",
            params({}, {**shown, VOUCHER: {"type": ["SessionVoucher"], "n": 1}}),
            {},
        ),
        ("a list of session vouchers", params({}, {**shown, VOUCHER: [{"n": 1}, {"n": 2}]}), {}),
        ("a session voucher that is null is none", params({}, {**shown, VOUCHER: None}), {}),
        (
            "a session voucher that is text goes on, to be refused",
            params({}, {**shown, VOUCHER: "live"}),
            {},
        ),
        # -- numbers that are not the same in every language
        (
            "the largest whole number",
            params({"n": 2**64 - 1}),
            {"languages": NOT_TYPESCRIPT, "why": TOO_LARGE_TO_JS},
        ),
        ("a whole number that is too large", params({"n": 2**64}), {}),
        (
            "a whole number that is too small",
            params({"n": -(2**63) - 1}),
            {"languages": NOT_TYPESCRIPT, "why": IN_RANGE_TO_JS},
        ),
        (
            "a whole number that is too large, inside a list",
            params({"n": [{"m": 10**30}]}),
            {},
        ),
        (
            "a whole number that is too large, inside a list, below 1e21",
            params({"n": [{"m": 2**65}]}),
            {},
        ),
        ("a whole number that is too large, in a template", params({"path": 2**64}), path),
    ]
    return out


def build() -> Dict[str, Any]:
    cases = []
    for name, params, more in questions():
        case: Dict[str, Any] = {"name": name}
        if "languages" in more:
            case["languages"], case["why"] = more["languages"], more["why"]
        case.update(
            {
                "params": json.dumps(params, ensure_ascii=False, separators=(",", ":")),
                "resource": more.get("resource"),
                "amount": more.get("amount"),
                "schemaDefaults": more.get("schemaDefaults", {}),
            }
        )
        cases.append(dict(case, expect=read_call(case)))
    return {
        "description": (
            "An MCP tools/call, and the call a guard checks for it, from the guarded MCP server "
            "of the Python SDK. params is the request's params as JSON text; resource is the "
            "tool's template, or null for all its arguments; amount names the argument that holds "
            "what a call spends, or is null; schemaDefaults are the defaults of the tool's input "
            "schema. expect.credential is the credential as text, or null when none came: the one "
            "in _meta, or when nothing is there, the argument. expect.call is what the guard "
            "checks. Its resource is null when it could not be made, and resourceError says why; "
            "resourceAsSent is there when the defaults change the text; an amount that is text "
            "stands for one that is no number (any text does), and the guard refuses it. "
            "expect.arguments is what the tool may run with: the arguments that were checked, "
            "with the defaults and without the credential. refused: the call is refused whatever "
            "its credential says."
        ),
        "version": "1.0",
        "cases": cases,
    }


def main(check: Optional[bool] = None) -> None:
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if check if check is not None else "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} is out of date: run this script without --check")
        print(f"{OUT}: up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
