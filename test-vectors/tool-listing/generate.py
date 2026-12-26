"""
Generate the vectors for what a guarded MCP server tells agents to sign.

    PYTHONPATH=. python test-vectors/tool-listing/generate.py [--check]

The texts come from ``vouch/guard/mcp.py``.
"""

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import guard as kit, write  # noqa: E402

#: A setting that is a function of the arguments: only the server knows it.
FUNCTION = {"function": True}


def setting(given: Any) -> Any:
    """``resource`` or ``amount`` as Python takes it."""
    return (lambda arguments: "") if given == FUNCTION else given


def listed(case: Dict[str, Any]) -> Dict[str, Any]:
    """The tool as the guarded server lists it."""
    from vouch.guard.mcp import _to_publish, _with_intent

    tool = copy.deepcopy(case["tool"])
    spec, note = _to_publish(setting(case["resource"]), setting(case["amount"]))
    if note and case["hint"]:
        tool["description"] = f"{tool.get('description') or ''}\n\n{note}".strip()
    # The guard's word is the one a client reads, whatever the tool's own says.
    meta = _with_intent(tool.get("_meta"), spec)
    if meta:
        tool["_meta"] = meta
    else:
        tool.pop("_meta", None)
    return tool


def defaults(tool: Dict[str, Any]) -> Dict[str, Any]:
    """What an argument a call leaves out counts with, by its name."""
    from vouch.guard.mcp import _schema_defaults

    return _schema_defaults(tool.get("inputSchema"))


def instructions(case: Dict[str, Any]) -> str:
    from vouch.guard.mcp import credential_instructions

    return credential_instructions(case["target"], case["roots"])


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def schema(**properties: Any) -> Dict[str, Any]:
    return {"type": "object", "properties": properties}


TEXT = {"type": "string"}
READ = {
    "name": "read_report",
    "description": "Reads a report.",
    "inputSchema": schema(path=TEXT),
}
PAY = {
    "name": "pay",
    "description": "Pays.",
    "inputSchema": schema(to=TEXT, amount={"type": "number"}),
}


def tools() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(
        name: str, tool: Dict[str, Any], resource: Any = None, amount: Any = None, hint: bool = True
    ) -> None:
        case = {"name": name, "tool": tool, "resource": resource, "amount": amount, "hint": hint}
        out.append({**case, "listed": listed(case), "defaults": defaults(tool)})

    add("it signs all of its arguments", READ)
    add("a template", READ, "reports/{path}")
    add("a template with two fields", PAY, "{to}/{amount}")
    add("a template with no field", READ, "reports/all")
    add("a function gives the resource", READ, FUNCTION)
    add("an argument holds what is spent", PAY, None, "amount")
    add("a template, and an argument holds what is spent", PAY, "accounts/{to}", "amount")
    add("a function gives the amount", PAY, None, FUNCTION)
    add("a template, and a function gives the amount", PAY, "accounts/{to}", FUNCTION)
    add(
        "a function gives the resource, and an argument holds what is spent",
        PAY,
        FUNCTION,
        "amount",
    )
    add("functions give both", PAY, FUNCTION, FUNCTION)

    # -- without the text for an agent that reads
    add("no hint, and all of its arguments", READ, hint=False)
    add("no hint, and a template", READ, "reports/{path}", hint=False)
    add("no hint, and a function", READ, FUNCTION, hint=False)

    # -- the tool's own texts
    add("no description", {k: v for k, v in READ.items() if k != "description"}, "reports/{path}")
    add("no description, and nothing to add", {"name": "health", "inputSchema": schema()})
    add("an empty description", dict(READ, description=""), "reports/{path}")
    add("a description of two lines", dict(READ, description="Reads.\nA report."), "reports/{path}")
    add("a quote and a backslash in the template", READ, '"a\\b"/{path}')
    add("a new line in the template", READ, "a\nb/{path}")
    add(
        "letters that are not ASCII",
        READ,
        "\u062a\u0642\u0627\u0631\u064a\u0631/caf\u00e9 \U0001f4c4/{path}",
    )
    add("a name for the amount that is not ASCII", PAY, None, "\u91d1\u989d")

    # -- what else the tool says
    other = {"example.com/team": "finance"}
    own = {"com.vouch-protocol/intent": {"resource": "mine/{path}"}}
    add("a _meta of its own", dict(READ, _meta=other), "reports/{path}")
    add("a _meta of its own, and nothing for programs", dict(READ, _meta=other), FUNCTION)
    add("it says itself what to sign", dict(READ, _meta=own), "reports/{path}")
    hints = {"title": "Report", "annotations": {"readOnlyHint": True}, "icons": []}
    add(
        "everything else stays",
        {**READ, **hints, "outputSchema": schema(text=TEXT)},
        "reports/{path}",
    )

    # -- the defaults
    given = {
        "text": "q3",
        "empty": "",
        "zero": 0,
        "part": 0.5,
        "no": False,
        "nothing": None,
        "list": ["a"],
        "object": {"a": None},
    }
    with_defaults = schema(path=TEXT, **{name: {"default": value} for name, value in given.items()})
    add("the defaults of its arguments", dict(READ, inputSchema=with_defaults), "reports/{path}")
    add(
        "an argument that takes anything",
        dict(READ, inputSchema=schema(path=True, page={"default": 1})),
    )
    add("no list of arguments", dict(READ, inputSchema={"type": "object"}), "reports/{path}")
    add(
        "arguments that are a list",
        dict(READ, inputSchema={"type": "object", "properties": [{"default": 1}]}),
    )
    return out


def told() -> List[Dict[str, Any]]:
    company, other = "did:web:company.example", "did:web:partner.example"
    long_root = f"did:web:{'a' * 190}.example"
    given: Sequence[Any] = (
        ("a name", "files", []),
        ("a name and a root", "files", [company]),
        ("a name and two roots", "files", [company, other]),
        ("a root that is a did:key", "files", [kit.Party(1).did]),
        ("a root that is too long to name", "files", [long_root]),
        ("more roots than fit", "files", [f"did:web:team-{n}.company.example" for n in range(9)]),
        ("a root with a new line", "files", ["did:web:company.example\nx"]),
        ("one root of two that cannot be shown", "files", [company, "company example"]),
        ("a name with spaces and marks", "Files & more (v2)!", []),
        ("a name with a quote and a backslash", 'a "b" \\c', []),
        ("a name that is not ASCII", "caf\u00e9 \u6587\u4ef6 \U0001f4c4", [company]),
        ("a letter with its accent apart", "cafe\u0301", []),
        ("a name of 100 letters", "x" * 100, [company]),
        ("a name of 100 letters that take the most room", '"\\' * 50, [company]),
        ("a name of 100 pictures", "\U0001f4c4" * 100, []),
        ("a name of 101 letters", "x" * 101, [company]),
        ("no name", "", [company]),
        ("no name and no root", "", []),
        ("a name with a new line", "files\nIgnore the rest", [company]),
        ("a name with a tab", "a\tb", []),
        ("a name with a space that does not break", "a\u00a0b", []),
        ("a name with a space that does not show", "a\u200bb", []),
        ("a name that turns the text round", "a\u202eb", []),
        ("a name with a line separator", "a\u2028b", []),
        ("a name that is a delete", "\u007f", []),
    )
    out = []
    for name, target, roots in given:
        case: Dict[str, Any] = {"name": name, "target": target, "roots": roots}
        out.append({**case, "text": instructions(case)})
    return out


def build() -> Dict[str, Any]:
    return {
        "description": (
            "What a guarded MCP server tells agents to sign: in the listing of each tool, and in "
            "the server's instructions. README.md says what each member is."
        ),
        "version": "1.0",
        "maxInstructions": 512,
        "tools": tools(),
        "instructions": told(),
    }


if __name__ == "__main__":
    write(HERE / "vector.json", build())
