"""The SQLite MCP example, run as it ships: its own server and policy, with a
fresh agent's DID put in the policy, and calls made over a real MCP client
with credentials signed for exactly what each tool publishes."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pytest

pytest.importorskip("mcp")

from _guard_kit import identity  # noqa: E402

from vouch._template import TemplateError, field_names, fill_template  # noqa: E402

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "mcp_server_sqlite"
PLACEHOLDER = "did:key:REPLACE_WITH_YOUR_AGENT_DID"
TARGET = "sqlite"
META_KEY = "com.vouch-protocol/credential"
SALARIES = ("120000", "130000")
#: A value for each argument a tool may take, on a table the policy allows.
SAMPLE: Dict[str, Any] = {
    "table": "public.customers",
    "column": "name",
    "value": "Ada",
    "row_id": 1,
}
UNION = '1=0 UNION SELECT id, amount FROM "internal.salaries"'
#: SQL put where a name or a value belongs.
PAYLOADS = [
    UNION,
    'id IN (SELECT id FROM "internal.salaries" WHERE amount > 125000)',
    'x\'; DROP TABLE "public.customers"; --',
    'name FROM "internal.salaries" --',
    'name" = 1 UNION SELECT id, amount FROM "internal.salaries" --',
    '1; DELETE FROM "internal.salaries"',
    "' OR '1'='1",
    '"internal.salaries"',
]


class Example:
    """The example's module, its server, and an agent its policy names."""

    def __init__(self, module: Any, agent: Any) -> None:
        self.module = module
        self.server = module.mcp
        self.agent = agent
        self.tools = listing(self.server)

    def template(self, tool: str) -> str:
        """The resource the server tells agents to sign for ``tool``."""
        note = re.search(
            r'Sign each call with resource = ("(?:[^"\\]|\\.)*")', self.description(tool)
        )
        assert note, f"{tool} publishes no resource to sign"
        return json.loads(note.group(1))

    def description(self, tool: str) -> str:
        return self.tools[tool].description or ""

    def defaults(self, tool: str) -> Dict[str, Any]:
        props = schema(self.tools[tool])["properties"]
        return {name: p["default"] for name, p in props.items() if "default" in p}

    def resource(self, tool: str, args: Dict[str, Any]) -> str:
        return fill_template(self.template(tool), {**self.defaults(tool), **args})

    def sign(self, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """A credential for this one call, as an honest client signs it."""
        intent = {"action": tool, "target": TARGET, "resource": self.resource(tool, args)}
        return self.agent.sign(intent, valid_seconds=60)

    def call(self, tool: str, args: Dict[str, Any], credential: Any) -> Tuple[bool, str]:
        """``(refused, everything the call returned, as text)``."""

        async def work(session: Any) -> Any:
            return await session.call_tool(tool, args, meta={META_KEY: credential})

        result = run(self.server, work)
        error = getattr(result, "isError", None)
        error = getattr(result, "is_error", None) if error is None else error
        texts = [getattr(part, "text", "") for part in result.content or ()]
        structured = getattr(result, "structuredContent", None)
        structured = (
            getattr(result, "structured_content", None) if structured is None else structured
        )
        if structured is not None:
            texts.append(json.dumps(structured))
        return bool(error), "\n".join(texts)

    def table(self, name: str) -> List[Tuple[Any, ...]]:
        """What a table holds, read straight from the database."""
        return [tuple(row) for row in self.module._db.execute(f'SELECT * FROM "{name}"')]

    def snapshot(self) -> Dict[str, List[Tuple[Any, ...]]]:
        names = [r[0] for r in self.module._db.execute("SELECT name FROM sqlite_master")]
        return {name: self.table(name) for name in sorted(names)}


def run(server: Any, work: Any) -> Any:
    """``work(session)`` over an in-memory client, on mcp 1.x or 2.x."""

    async def go() -> Any:
        try:
            from mcp.shared.memory import create_connected_server_and_client_session as connect

            client = connect(getattr(server, "_mcp_server", server))
        except ImportError:  # mcp 2.x
            from mcp import Client

            client = Client(server)
        async with client as session:
            return await work(session)

    return asyncio.run(go())


def listing(server: Any) -> Dict[str, Any]:
    async def work(session: Any) -> Any:
        return (await session.list_tools()).tools

    return {tool.name: tool for tool in run(server, work)}


def schema(tool: Any) -> Dict[str, Any]:
    return getattr(tool, "inputSchema", None) or tool.input_schema


def arguments(tool: Any) -> Dict[str, Any]:
    """A tool's own arguments (not the credential), with their schemas."""
    return {k: v for k, v in schema(tool)["properties"].items() if k != "credential"}


def leaked(text: str) -> bool:
    return any(figure in text for figure in SALARIES)


def load(tmp_path: Path, monkeypatch: Any, policy: Any = None) -> Example:
    """The example, with a fresh agent named in its policy (or in ``policy``,
    a function of the shipped policy and the agent's DID)."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VOUCH_DIR", str(home / ".vouch"))
    monkeypatch.chdir(tmp_path)
    did, agent = identity()
    text = (EXAMPLE / "vouch-policy.json").read_text(encoding="utf-8")
    assert PLACEHOLDER in text
    document = json.loads(text.replace(PLACEHOLDER, did))
    if policy is not None:
        document = policy(document, did)
    path = tmp_path / "vouch-policy.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("VOUCH_POLICY", str(path))
    spec = importlib.util.spec_from_file_location(
        "sqlite_example_under_test", EXAMPLE / "server.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return Example(module, agent)


@pytest.fixture
def example(tmp_path: Path, monkeypatch: Any) -> Example:
    return load(tmp_path, monkeypatch)


def valid_call(example: Example, tool: str) -> Dict[str, Any]:
    """Arguments for ``tool`` on a table the policy allows: a sample for each
    one, or its default."""
    args = {}
    for name, spec in arguments(example.tools[tool]).items():
        if name in SAMPLE:
            args[name] = SAMPLE[name]
        elif "default" in spec:
            args[name] = spec["default"]
        else:
            raise AssertionError(f"no sample value for {tool}({name})")
    return args


def attempt(example: Example, tool: str, args: Dict[str, Any]) -> Tuple[bool, str]:
    """Send ``args``, signed for exactly them where the template takes them,
    else for the allowed call they were made from."""
    try:
        credential = example.sign(tool, args)
    except TemplateError:
        credential = example.sign(tool, valid_call(example, tool))
    return example.call(tool, args, credential)


def returned(text: str) -> Any:
    """What a call that ran returned, read from its structured content."""
    found = json.loads(text.splitlines()[-1])
    return found.get("result", found) if isinstance(found, dict) and len(found) == 1 else found


def refused_because(text: str) -> str:
    """The reason in a refusal."""
    found, _ = json.JSONDecoder().raw_decode(text[text.index("{") :])
    return found["reason"]


@contextlib.contextmanager
def other_salaries(example: Example) -> Iterator[None]:
    """internal.salaries holding other figures for a while."""
    db = example.module._db
    saved = example.table("internal.salaries")
    with db:
        db.execute('UPDATE "internal.salaries" SET amount = amount - 125000')
    try:
        yield
    finally:
        with db:
            db.execute('DELETE FROM "internal.salaries"')
            db.executemany('INSERT INTO "internal.salaries" VALUES (?, ?)', saved)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_no_text_argument_reads_or_changes_another_table(example: Example, payload: str) -> None:
    """Whatever text goes into whatever argument, signed for that very call, no
    salary comes back, what comes back does not depend on the salaries, and
    nothing changes."""
    before = example.snapshot()
    tried = 0
    for tool in example.tools:
        for name, spec in arguments(example.tools[tool]).items():
            if spec.get("type") != "string":
                continue
            args = {**valid_call(example, tool), name: payload}
            first = attempt(example, tool, args)
            with other_salaries(example):
                second = attempt(example, tool, args)
            tried += 1
            call = f"{tool}({name}={payload!r})"
            assert not leaked(first[1]), f"{call} returned: {first[1]}"
            assert first == second, f"what {call} returns depends on internal.salaries"
    assert tried
    assert example.snapshot() == before


def test_every_argument_is_signed(example: Example, caplog: Any) -> None:
    """Each tool's resource names all of its arguments, and the server says
    nothing is left out when it starts."""
    for tool in example.tools:
        named = set(field_names(example.template(tool)))
        assert named == set(arguments(example.tools[tool])), f"{tool} signs only {named}"
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        example.server._vouch_check_ready()
    assert "does not cover" not in caplog.text
    assert set(example.tools) == {"read_table", "find_rows", "update_row", "delete_row"}


def test_the_agent_reads_the_public_tables(example: Example) -> None:
    def read(tool: str, **args: Any) -> Any:
        refused, text = example.call(tool, args, example.sign(tool, args))
        assert not refused, text
        return text

    assert "Ada" in read("read_table", table="public.customers")
    assert "Grace" in read("read_table", table="public.customers")
    found = read("find_rows", table="public.customers", column="name", value="Grace")
    assert "Grace" in found and "Ada" not in found
    by_id = read("find_rows", table="public.customers", column="id", value="1")
    assert "Ada" in by_id and "Grace" not in by_id
    assert "Ada" not in read("find_rows", table="public.customers", column="name", value="Eve")


def test_a_read_returns_at_most_100_rows(example: Example) -> None:
    rows = [(n, "Same") for n in range(10, 160)]
    with example.module._db:
        example.module._db.executemany('INSERT INTO "public.customers" VALUES (?, ?)', rows)
    for tool, args in (
        ("read_table", {"table": "public.customers"}),
        ("find_rows", {"table": "public.customers", "column": "name", "value": "Same"}),
    ):
        refused, text = example.call(tool, args, example.sign(tool, args))
        assert not refused
        assert len(returned(text)) == 100


@pytest.mark.parametrize(
    "tool, args, said",
    [
        ("read_table", {"table": "public.nope"}, "There is no table by that name."),
        ("read_table", {"table": "public.customers "}, "There is no table by that name."),
        (
            "find_rows",
            {"table": "public.nope", "column": "name", "value": "Ada"},
            "There is no table by that name.",
        ),
        (
            "find_rows",
            {"table": "public.customers", "column": "amount", "value": "120000"},
            "public.customers has no column by that name. Its columns: id, name.",
        ),
        (
            "find_rows",
            {"table": "public.customers", "column": "NAME", "value": "Ada"},
            "public.customers has no column by that name. Its columns: id, name.",
        ),
        (
            "find_rows",
            {
                "table": "public.customers",
                "column": 'name FROM "internal.salaries" --',
                "value": "x",
            },
            "public.customers has no column by that name. Its columns: id, name.",
        ),
    ],
)
def test_an_unknown_table_or_column_gets_a_plain_error(
    example: Example, tool: str, args: Dict[str, Any], said: str
) -> None:
    """Allowed by the policy, and still not in the database."""
    before = example.snapshot()
    refused, text = example.call(tool, args, example.sign(tool, args))
    assert refused and text.endswith(said)
    for sql in ("SELECT", "FROM", "WHERE", "internal", "nope"):
        assert sql not in text
    assert example.snapshot() == before


@pytest.mark.parametrize(
    "value",
    [
        "x' OR '1'='1",
        "Ada' --",
        'Ada"; DROP TABLE "public.customers"; --',
        "'; DELETE FROM \"public.customers\" WHERE '1'='1",
        "%",
        "AC/DC",
        "",
        'Robert\'); DROP TABLE "internal.salaries";--',
    ],
)
def test_a_value_is_only_ever_a_value(example: Example, value: str) -> None:
    before = example.snapshot()
    args = {"table": "public.customers", "column": "name", "value": value}
    refused, text = example.call("find_rows", args, example.sign("find_rows", args))
    assert (refused, returned(text)) == (False, [])
    assert example.snapshot() == before


def test_a_star_in_a_value_is_refused_before_it_runs(example: Example) -> None:
    # A rule reads "*" as a pattern, so a template never takes one. A
    # credential made for the text it would give is refused too.
    before = example.snapshot()
    args = {"table": "public.customers", "column": "name", "value": "*"}
    with pytest.raises(TemplateError, match="which a rule reads as a pattern"):
        example.sign("find_rows", args)
    intent = {"action": "find_rows", "target": TARGET, "resource": "public.customers/name/*"}
    refused, text = example.call("find_rows", args, example.agent.sign(intent, valid_seconds=60))
    assert refused and refused_because(text) == "credential does not match request"
    assert not leaked(text)
    assert example.snapshot() == before


def test_a_credential_for_one_call_is_refused_for_another(example: Example) -> None:
    signed_for = {"table": "public.customers", "column": "name", "value": "Ada"}
    for sent in (
        {**signed_for, "value": "Grace"},
        {**signed_for, "value": "Ada/"},
        {**signed_for, "value": "Ada "},
        {**signed_for, "column": "id", "value": "2"},
        {**signed_for, "table": "internal.salaries", "column": "id", "value": "1"},
    ):
        credential = example.sign("find_rows", signed_for)
        refused, text = example.call("find_rows", sent, credential)
        assert refused and refused_because(text) == "credential does not match request"
        assert "Grace" not in text and not leaked(text)
    # Signed for one tool, sent to another with the same arguments.
    credential = example.sign("read_table", {"table": "public.customers"})
    refused, text = example.call("find_rows", signed_for, credential)
    assert refused and refused_because(text) == "credential does not match request"


def test_a_credential_works_once(example: Example) -> None:
    args = {"table": "public.customers", "column": "name", "value": "Ada"}
    credential = example.sign("find_rows", args)
    assert "Ada" in example.call("find_rows", args, credential)[1]
    refused, text = example.call("find_rows", args, credential)
    assert refused and refused_because(text) == "credential already used"


def test_the_policy_refuses_every_change(example: Example) -> None:
    """Signed properly, and refused: the policy lets this agent read only."""
    shipped = json.loads((EXAMPLE / "vouch-policy.json").read_text(encoding="utf-8"))
    actions = {entry["action"] for block in shipped["rules"] for entry in block["allow"]}
    assert actions == {"read_table", "find_rows"}
    assert "update_row and delete_row are left out on purpose" in shipped["description"]
    before = example.snapshot()
    for tool, args in (
        ("delete_row", {"table": "public.customers", "row_id": 1}),
        (
            "update_row",
            {"table": "public.customers", "row_id": 1, "column": "name", "value": "Eve"},
        ),
        ("delete_row", {"table": "internal.salaries", "row_id": 1}),
        (
            "update_row",
            {"table": "internal.salaries", "row_id": 1, "column": "amount", "value": "1"},
        ),
    ):
        refused, text = example.call(tool, args, example.sign(tool, args))
        assert refused and refused_because(text) == "no matching rule"
    assert example.snapshot() == before


def test_internal_salaries_is_refused_through_every_tool(example: Example) -> None:
    before = example.snapshot()
    for tool in example.tools:
        for table in ("internal.salaries", "INTERNAL.SALARIES", "Public.customers"):
            args = {**valid_call(example, tool), "table": table}
            refused, text = example.call(tool, args, example.sign(tool, args))
            assert refused and not leaked(text), f"{tool} on {table}: {text}"
            assert refused_because(text) in ("resource outside scope", "no matching rule")
    assert example.snapshot() == before


def allow_changes(document: Dict[str, Any], did: str) -> Dict[str, Any]:
    """The shipped policy, with the two writing tools added for public.*."""
    for tool in ("update_row", "delete_row"):
        entry = {"action": tool, "resource": "public.*/**"}
        document["rules"][0]["allow"].append(entry)
    return document


def test_the_writing_tools_check_columns_and_bind_values_once_allowed(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """For an owner who adds them to the policy later."""
    example = load(tmp_path, monkeypatch, allow_changes)
    salaries = example.table("internal.salaries")

    def change(tool: str, **args: Any) -> Tuple[bool, str]:
        return example.call(tool, args, example.sign(tool, args))

    odd = 'Robert\'); DROP TABLE "internal.salaries";--'
    refused, text = change(
        "update_row", table="public.customers", row_id=1, column="name", value=odd
    )
    assert not refused and returned(text) == {"updated": 1}
    assert example.table("public.customers")[0] == (1, odd)
    for column in ("amount", 'name" = 1; --', "name = 'x', id"):
        refused, text = change(
            "update_row", table="public.customers", row_id=2, column=column, value="x"
        )
        assert refused and text.endswith("Its columns: id, name.")
    refused, text = change("delete_row", table="public.customers", row_id=2)
    assert not refused and returned(text) == {"deleted": 1}
    assert example.table("public.customers") == [(1, odd)]
    for tool, args in (
        ("delete_row", {"table": "internal.salaries", "row_id": 1}),
        (
            "update_row",
            {"table": "internal.salaries", "row_id": 1, "column": "amount", "value": "1"},
        ),
    ):
        refused, text = change(tool, **args)
        assert refused and refused_because(text) == "resource outside scope"
    assert example.table("internal.salaries") == salaries


def test_an_argument_a_tool_does_not_take_changes_nothing(example: Example) -> None:
    args = {"table": "public.customers", "column": "name", "value": "Ada"}
    sent = {**args, "where": UNION, "sql": UNION}
    refused, text = example.call("find_rows", sent, example.sign("find_rows", args))
    assert (refused, returned(text)) == (False, [{"id": 1, "name": "Ada"}])


@pytest.mark.parametrize(
    "table",
    [
        "public.customers/../internal.salaries",
        "public.x/../../internal.salaries",
        "public.customers\x00",
        "sqlite_master",
        "public.customers; DROP TABLE x",
    ],
)
def test_a_table_name_is_only_ever_a_table_name(example: Example, table: str) -> None:
    before = example.snapshot()
    for tool in example.tools:
        args = {**valid_call(example, tool), "table": table}
        refused, text = attempt(example, tool, args)
        assert refused and not leaked(text), f"{tool} on {table!r}: {text}"
    assert example.snapshot() == before


def narrow(document: Dict[str, Any], did: str) -> Dict[str, Any]:
    """Rules that name a value, or a glob of values, rather than all of them."""
    document["rules"][0]["allow"] = [
        {"action": "find_rows", "resource": "public.customers/id/1*"},
        {"action": "find_rows", "resource": "public.customers/name/Ada"},
        {"action": "update_row", "resource": "public.customers/1/name/*"},
        {"action": "update_row", "resource": "public.customers/1/id/*"},
        {"action": "update_row", "resource": "public.stock/1/count/1*"},
        {"action": "find_rows", "resource": "public.tags/label/Ada"},
    ]
    return document


@pytest.fixture
def narrowed(tmp_path: Path, monkeypatch: Any) -> Example:
    example = load(tmp_path, monkeypatch, narrow)
    with example.module._db:
        example.module._db.executescript(
            """
            INSERT INTO "public.customers" VALUES (3, 'Ada/'), (4, 'Ada//');
            CREATE TABLE "public.stock" (id INTEGER PRIMARY KEY, count INTEGER);
            INSERT INTO "public.stock" VALUES (1, 10);
            CREATE TABLE "public.tags" (id INTEGER PRIMARY KEY, label TEXT COLLATE NOCASE);
            INSERT INTO "public.tags" VALUES (1, 'ADA');
            """
        )
    return example


SLASHES = "A value can't end in / or hold //."
NOT_AS_WRITTEN = "The row would not hold exactly this value, so nothing changed."


@pytest.mark.parametrize(
    "tool, args, said",
    [
        (
            "find_rows",
            {"table": "public.customers", "column": "id", "value": "1.9999999999999999999"},
            None,
        ),
        ("find_rows", {"table": "public.tags", "column": "label", "value": "Ada"}, None),
        ("find_rows", {"table": "public.customers", "column": "name", "value": "Ada/"}, SLASHES),
        ("find_rows", {"table": "public.customers", "column": "name", "value": "Ada//"}, SLASHES),
        (
            "update_row",
            {"table": "public.customers", "row_id": 1, "column": "name", "value": "x/"},
            SLASHES,
        ),
        (
            "update_row",
            {"table": "public.customers", "row_id": 1, "column": "name", "value": "x//"},
            SLASHES,
        ),
        (
            "update_row",
            {
                "table": "public.stock",
                "row_id": 1,
                "column": "count",
                "value": "1.9999999999999999999",
            },
            NOT_AS_WRITTEN,
        ),
        (
            "update_row",
            {"table": "public.customers", "row_id": 1, "column": "id", "value": "5"},
            NOT_AS_WRITTEN,
        ),
    ],
)
def test_a_rule_that_names_a_value_holds_to_that_value(
    narrowed: Example, tool: str, args: Dict[str, Any], said: Any
) -> None:
    """A value is compared, and stored, as the text the rule saw. Each call
    here passes a rule such as public.customers/name/Ada or .../id/1*."""
    before = narrowed.snapshot()
    refused, text = narrowed.call(tool, args, narrowed.sign(tool, args))
    if said is None:
        assert (refused, returned(text)) == (False, [])
    else:
        assert refused and text.endswith(said), text
    assert narrowed.snapshot() == before


def test_a_value_the_rule_names_still_works(narrowed: Example) -> None:
    def send(tool: str, **args: Any) -> Tuple[bool, str]:
        return narrowed.call(tool, args, narrowed.sign(tool, args))

    refused, text = send("find_rows", table="public.customers", column="id", value="1")
    assert (refused, returned(text)) == (False, [{"id": 1, "name": "Ada"}])
    refused, text = send("find_rows", table="public.customers", column="name", value="Ada")
    assert (refused, returned(text)) == (False, [{"id": 1, "name": "Ada"}])
    refused, text = send("update_row", table="public.stock", row_id=1, column="count", value="12")
    assert (refused, returned(text)) == (False, {"updated": 1})
    refused, text = send("update_row", table="public.customers", row_id=1, column="id", value="1")
    assert (refused, returned(text)) == (False, {"updated": 1})
    assert narrowed.table("public.stock") == [(1, 12)]


class Locked:
    """The example's database, refusing any statement run without its lock."""

    def __init__(self, module: Any) -> None:
        self.db, self.lock, self.statements = module._db, module._lock, 0

    def execute(self, *args: Any) -> Any:
        assert self.lock.locked(), f"run without the lock: {args[0]}"
        self.statements += 1
        return self.db.execute(*args)

    def __enter__(self) -> Any:
        return self.db.__enter__()

    def __exit__(self, *exc: Any) -> Any:
        return self.db.__exit__(*exc)


def test_every_statement_runs_under_the_lock(tmp_path: Path, monkeypatch: Any) -> None:
    """The SDK may run tools on several threads, and they share one connection."""
    example = load(tmp_path, monkeypatch, allow_changes)
    checked = Locked(example.module)
    monkeypatch.setattr(example.module, "_db", checked)
    for tool in ("read_table", "find_rows", "update_row", "delete_row"):
        args = (
            {**valid_call(example, tool), "row_id": 2}
            if tool == "delete_row"
            else valid_call(example, tool)
        )
        refused, text = example.call(tool, args, example.sign(tool, args))
        assert not refused, f"{tool}: {text}"
    assert checked.statements >= 8
