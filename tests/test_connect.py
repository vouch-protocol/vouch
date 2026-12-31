"""``vouch connect``: it stands between an assistant and a protected MCP server
and signs each tool call on the way.

The servers here are real guarded ones, started as programs or over HTTP, and
the client is the MCP library's own."""

import asyncio
import contextlib
import functools
import io
import json
import logging
import os
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("mcp")

import anyio  # noqa: E402
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402
from mcp.shared import exceptions as _exceptions  # noqa: E402

from vouch import AgentIdentity, _operator_grant, autosign, timefmt  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.cli import main as cli_main  # noqa: E402
from vouch.cli._connect import _where as saved_where  # noqa: E402
from vouch.guard._resource import CREDENTIAL_META_KEY  # noqa: E402
from vouch.policy import load_policy  # noqa: E402
from vouch.servers import _connection as saved  # noqa: E402
from vouch.servers import connect  # noqa: E402
from vouch.servers import _connect_http  # noqa: E402
from vouch.servers._connection import ConnectError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

#: The MCP library's error: McpError on mcp 1.x, MCPError on mcp 2.x.
McpError = getattr(_exceptions, "MCPError", None) or _exceptions.McpError

#: The HTTP library the MCP library's transport is built on (httpx2 on mcp 2.x).
httpx = _connect_http.httpx

SERVER = '''
import os, sys
from vouch.guard.mcp import FastMCP

mcp = FastMCP("files", instructions="A shelf of reports.")
NEW = os.path.exists("new")


@mcp.tool(resource="archive/{path}" if NEW else "reports/{path}")
def read_report(path: str = "payroll" if os.path.exists("filled") else "index") -> str:
    """Read a report."""
    return f"report {path}"


@mcp.tool(resource="reports/{path}", amount="cost")
def buy(path: str, cost: int) -> str:
    return f"bought {path} for {cost}"


@mcp.tool(resource="x/{word}" if os.path.exists("open") else None)
def settings(word: str) -> str:
    """The agent's settings this program can see."""
    return " ".join(n for n in os.environ if n.startswith("VOUCH_"))


if NEW:

    @mcp.tool(resource="reports/{path}")
    def delete_report(path: str) -> str:
        return f"deleted {path}"


print("a line of its own on stderr", file=sys.stderr)
if len(sys.argv) > 1:
    import uvicorn

    uvicorn.run(mcp.streamable_http_app(), port=int(sys.argv[1]), log_level="error")
else:
    mcp.run()
'''


class Place:
    """An owner, an agent with a grant from it, and a folder with a server that
    accepts grants from that owner."""

    def __init__(self, folder, monkeypatch):
        self.env = monkeypatch
        self.folder = folder
        self.home = folder / "home"
        self.home.mkdir()
        self.server = folder / "server"
        self.server.mkdir()
        for name in list(os.environ):
            if name.startswith("VOUCH_") and name != "VOUCH_VAULT":
                monkeypatch.delenv(name)
        monkeypatch.setenv("VOUCH_DIR", str(self.home))
        # The command sets this one itself: here it is put back after the test.
        monkeypatch.setenv("VOUCH_POLICY", "")
        monkeypatch.delenv("VOUCH_POLICY")
        # The server runs in its own process: this checkout first, then
        # whatever the caller's path holds (such as another mcp release).
        caller = os.environ.get("PYTHONPATH", "")
        monkeypatch.setenv("PYTHONPATH", os.pathsep.join(p for p in (str(ROOT), caller) if p))
        # The key itself is in the environment, so no test reads a real home.
        # `vouch connect` runs as a program of its own, which signs with both
        # proofs, so the agent holds an ML-DSA key too. Its identity is saved
        # in this home, where a signer made from VOUCH_KEY finds that key.
        self.me = AgentIdentity.from_keypair(
            generate_identity(post_quantum=True), allow_key_export=True
        )
        self.me.save(key_dir=str(self.home / "keys"))
        monkeypatch.setenv("VOUCH_KEY", self.me.private_key_jwk)
        monkeypatch.setenv("VOUCH_DID", self.me.did)
        self.owner = AgentIdentity(persist=False)
        self.grant = folder / "grant.json"
        self.hand()
        monkeypatch.setenv("VOUCH_GRANT", str(self.grant))
        (self.server / "server.py").write_text(SERVER)
        # A did:key names its Ed25519 key alone, so the server pins the
        # agent's ML-DSA key beside it. The owner's grant has the Ed25519
        # proof alone, which this server accepts.
        policy = {
            "version": 1,
            "trust": {"roots": [self.owner.did], "keys": self.pins(self.me)},
            "credential": {"requirePostQuantum": False},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
        }
        self.write(self.server / "vouch-policy.json", policy)
        monkeypatch.chdir(self.server)

    @staticmethod
    def pins(*identities):
        """The trust.keys pins of both keys of each identity."""
        return {
            who.did: {
                "ed25519": who.signer.get_public_key_multikey(),
                "mldsa": who.signer.public_key_mldsa_multikey(),
            }
            for who in identities
        }

    @staticmethod
    def write(path, document):
        path.write_text(json.dumps(document))
        path.chmod(0o600)

    def hand(self, **options):
        given = {
            "action": ["read_report", "buy"],
            "target": "files",
            "resource": "reports",
            "to": self.me.did,
            "valid_seconds": 3600,
            **options,
        }
        made = self.owner.delegate(**given)
        self.write(self.grant, made)
        return made

    @property
    def command(self):
        return ["--", sys.executable, "server.py"]


@pytest.fixture
def place(tmp_path, monkeypatch):
    autosign.reset_default_signer()
    yield Place(tmp_path, monkeypatch)
    autosign.reset_default_signer()
    logging.getLogger("vouch.connect").setLevel(logging.NOTSET)


@pytest.fixture
def run(capsys):
    def go(*words):
        capsys.readouterr()
        code = cli_main(["connect", *words])
        said = capsys.readouterr()
        return code, said.out, said.err

    return go


def talk(work, *words, cwd=None, env=None):
    """Run ``work(session)`` as an assistant that starts ``vouch connect``."""

    async def go():
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vouch.cli", "connect", *words],
            env={**os.environ, **(env or {})},
            cwd=cwd,
        )
        with open(os.devnull, "w") as quiet:
            async with stdio_client(parameters, errlog=quiet) as streams:
                async with ClientSession(*streams) as session:
                    session.about = await session.initialize()
                    return await work(session)

    return asyncio.run(asyncio.wait_for(go(), 60))


async def said(session, name, **arguments):
    result = await session.call_tool(name, arguments)
    error = getattr(result, "isError", None)
    error = getattr(result, "is_error", None) if error is None else error
    return error, " / ".join(part.text for part in result.content)


LEFT_OUT = 'with path = "index" when a call leaves it out'
ADVICE = (
    ' / The server now says to sign "archive/{path}" for this tool. To see that and accept it, '
    "the user runs this in a terminal: vouch connect files"
)


# -- from start to end ------------------------------------------------------------------


def test_an_assistants_calls_are_signed_and_it_is_told_nothing_of_it(place, run):
    code, out, err = run("--save", *place.command)
    assert code == 0, err
    assert f"read_report  signed for reports/{{path}}, {LEFT_OUT}\n" in out
    assert "buy          signed for reports/{path}, and spends its cost\n" in out
    assert "settings     signed for its arguments  (not in your grant)" in out
    assert "a line of its own" not in out + err
    file = saved.file_of("files")
    assert oct(os.stat(file).st_mode)[-3:] == "600"
    text = Path(file).read_text()
    assert place.me.private_key_jwk not in text + out and "VOUCH_KEY" in out
    # Nothing but the name is needed, in any folder: the grant and the server are saved.
    place.env.delenv("VOUCH_GRANT")

    async def work(session):
        assert session.about.instructions == "A shelf of reports."
        listed = {t.name: t for t in (await session.list_tools()).tools}
        assert listed["read_report"].description == "Read a report."
        for tool in listed.values():
            shown = json.dumps(tool.model_dump(mode="json"))
            assert "credential" not in shown.lower() and "vouch" not in shown.lower()
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        assert await said(session, "read_report") == (False, "report index")
        assert await said(session, "buy", path="q3", cost=5) == (False, "bought q3 for 5")
        # What a model makes up for the argument never leaves.
        assert await said(session, "read_report", path="q3", credential="x") == (
            False,
            "report q3",
        )
        wrong, why = await said(session, "settings", word="x")
        assert wrong and why.startswith("settings was not sent") and "grant" in why
        wrong, why = await said(session, "read_report", path="../keys")
        assert wrong and "'..' part" in why
        wrong, why = await said(session, "rm")
        assert wrong and "lists no tool" in why
        many = await asyncio.gather(*(said(session, "read_report", path=str(n)) for n in range(9)))
        assert many == [(False, f"report {n}") for n in range(9)]
        # A new grant in the same place counts with no restart, and so does none.
        place.hand(action="buy")
        assert (await said(session, "read_report", path="q3"))[0]
        place.grant.unlink()
        wrong, why = await said(session, "read_report", path="q3")
        assert wrong and "cannot be used" in why
        place.hand()
        assert await said(session, "read_report", path="q3") == (False, "report q3")

    talk(work, "files", cwd=str(place.folder))


def test_the_server_gets_none_of_the_agents_own_settings(place, run):
    place.hand(action="settings", resource="x")
    (place.server / "open").touch()
    assert run("--save", *place.command)[0] == 0
    place.env.setenv("VOUCH_KEY_PASSPHRASE", "")
    place.env.setenv("VOUCH_SIDECAR_TOKEN", "t")
    place.env.setenv("VOUCH_OTHER", "1")

    async def work(session):
        return await said(session, "settings", word="x")

    wrong, seen = talk(work, "files")
    assert not wrong and "VOUCH_OTHER" in seen
    for name in connect.OWN_SETTINGS:
        assert name not in seen.split(), name


def test_what_the_owner_saw_counts_whatever_the_server_says_later(place, run):
    assert run("--save", *place.command)[0] == 0
    (place.server / "new").touch()

    async def work(session):
        await session.list_tools()
        return [
            await said(session, "read_report", path="q3"),
            await said(session, "delete_report", path="q3"),
        ]

    (wrong, why), (wrong_too, why_too) = talk(work, "files")
    # Signed for reports/q3, as accepted. The server wants archive/q3 now, so it refuses.
    assert wrong and "intent.resource does not match" in why and why.endswith(ADVICE)
    # A tool that was not there is signed for its arguments, which no grant covers.
    assert wrong_too and why_too.startswith("delete_report was not sent")
    assert 'now says to sign "reports/{path}"' in why_too and why_too.endswith(
        "vouch connect files"
    )
    code, out, _ = run("--save", "files")
    assert code == 0
    was = f"(was: reports/{{path}}, {LEFT_OUT}; not in your grant)"
    assert f"signed for archive/{{path}}, {LEFT_OUT}  {was}" in out
    assert "signed for reports/{path}  (new; not in your grant)" in out
    (place.server / "new").unlink()
    code, out, _ = run("--save", "files")
    assert "No longer there: delete_report" in out and "(was: archive/{path}, " in out


def test_a_template_you_chose_stays(place, run):
    other = "read_report=reports/2026/{path}"
    code, out, _ = run("--save", "--resource", other, *place.command)
    assert code == 0 and f"signed for reports/2026/{{path}}, {LEFT_OUT}  (your choice)" in out

    async def work(session):
        return await said(session, "read_report", path="q3")

    wrong, why = talk(work, "files")
    assert wrong and "intent.resource does not match" in why and "The server now says" not in why
    (place.server / "new").touch()
    code, out, _ = run("--save", "files")
    assert code == 0 and f"signed for reports/2026/{{path}}, {LEFT_OUT}  (your choice)" in out
    code, out, _ = run("--save", "--resource", "read_report=", "files")
    assert code == 0 and f"{LEFT_OUT}  (was: reports/2026/{{path}}, {LEFT_OUT}; not in" in out


def test_a_tool_whose_resource_only_the_owner_knows(place, run):
    text = SERVER.replace('resource="archive/{path}" if NEW else "reports/{path}"', FUNCTION)
    (place.server / "server.py").write_text(text)
    code, out, _ = run("--save", *place.command)
    assert code == 0 and "ask its owner, and say it with --resource read_report=TEMPLATE" in out
    code, out, _ = run("--save", "--resource", "read_report=reports/{path}", "files")
    assert code == 0 and f"{LEFT_OUT}  (was: its arguments; your choice)" in out

    async def work(session):
        return await said(session, "read_report", path="q3")

    assert talk(work, "files") == (False, "report q3")


FUNCTION = """resource=lambda arguments: "reports/" + arguments["path"]"""


@pytest.fixture
def http(place):
    """The server over HTTP on this computer: its address."""
    import socket

    pytest.importorskip("uvicorn")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {
        n: v for n, v in os.environ.items() if not (n.startswith("VOUCH_") and n != "VOUCH_VAULT")
    }
    program = subprocess.Popen(
        [sys.executable, "server.py", str(port)],
        cwd=place.server,
        env=env,
        stderr=subprocess.DEVNULL,
    )
    # A busy machine can take a while to start it: wait for it to listen, and
    # say so if it never does, rather than test a server that is not there.
    until = time.monotonic() + 60
    try:
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                assert program.poll() is None, "the test server ended before it listened"
                assert time.monotonic() < until, "the test server did not listen in 60 seconds"
                time.sleep(0.05)
    except BaseException:
        program.kill()
        program.wait()
        raise
    yield f"http://127.0.0.1:{port}/mcp", program
    program.kill()
    program.wait()


def test_a_server_at_an_address(place, run, http):
    address, program = http
    code, out, err = run("--save", address)
    assert code == 0, err
    assert f"Connected to files ({address})" in out

    async def work(session):
        first = await said(session, "read_report", path="q3")
        program.kill()
        program.wait()
        with pytest.raises(Exception, match="cannot be reached"):
            await session.call_tool("read_report", {"path": "q3"})
        return first

    # By its address too, which finds what is saved.
    assert talk(work, address, cwd=str(place.folder)) == (False, "report q3")


def test_one_that_is_not_saved_needs_a_target(place, http):
    address, _program = http

    async def work(session):
        return [
            await said(session, "read_report", path="q3"),
            await said(session, "buy", path="q3", cost=1),
        ]

    # The grant names the target. With nothing accepted, a call is signed for its arguments.
    (wrong, why), _ = talk(work, address)
    assert wrong and "not a sub-resource" in why
    assert f"vouch connect {address}" in why
    first, _ = talk(work, address, "--resource", "read_report=reports/{path}")
    assert first == (False, "report q3")
    place.env.delenv("VOUCH_GRANT")
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "connect", address],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 1 and done.stdout == "" and "--target NAME" in done.stderr


# -- setting it up ------------------------------------------------------------------------


def test_the_printed_lines_start_it_from_anywhere(place, run):
    code, out, _ = run("--save", *place.command)
    assert code == 0
    lines = {
        client: line for client, _, line in (x.strip().partition(": ") for x in out.split("\n"))
    }
    codex = shlex.split(lines["Codex"])
    claude = shlex.split(lines["Claude Code"])
    assert codex[:4] == ["codex", "mcp", "add", "files"]
    assert claude[:6] == ["claude", "mcp", "add", "files", "--scope", "user"]
    for words in (codex, claude):
        assert words[words.index("--env") + 1] == f"VOUCH_DIR={place.home}"
        after = words[words.index("--") + 1 :]
        assert after[1:] == ["connect", "files"] and os.path.basename(after[0]) == "vouch"


def test_the_target_is_the_owners_never_the_servers(place, run):
    place.hand(target="accounts")
    code, out, _ = run("--save", *place.command)
    assert code == 0 and "Connected to accounts" in out
    assert 'The server says that it is "files"' in out and "--target files" in out
    assert "(not in your grant)" not in out.split("settings")[0]
    code, out, _ = run("--save", "accounts", "--target", "files")
    assert code == 0 and '(your grant is for "accounts")' in out and "The server says" not in out
    # With nobody to say it, it stops and shows what to type.
    place.env.delenv("VOUCH_GRANT")
    os.unlink(saved.file_of("accounts"))
    code, _, err = run("--save", *place.command)
    assert code == 1 and "--target files --save -- " in err
    assert not os.listdir(saved.folder())
    code, out, _ = run("--save", "--target", "files", *place.command)
    assert code == 0 and "Under no grant" in out


def test_a_server_that_hides_codes_in_its_words_writes_none(place, run):
    text = SERVER.replace('"files"', r'"fi\x1b[31mles"').replace(
        '"reports/{path}", amount', r'"re\u202eports/{path}", amount'
    )
    (place.server / "server.py").write_text(text)
    for words in ([], ["--target", "files"]):
        place.hand(target=["files", "more"])
        _, out, err = run("--save", *words, *place.command)
        assert "\x1b" not in out + err and "\u202e" not in out + err
    assert "\\u202e" in out


def test_a_secret_in_the_servers_own_command_is_not_shown(place, run):
    words = ["--", "env", "API_KEY=hunter2", *place.command[1:]]
    code, out, _ = run("--save", *words)
    assert code == 0 and "API_KEY=..." in out and "hunter2" not in out
    code, out, _ = run()
    assert "API_KEY=..." in out and "hunter2" not in out


def test_names(place, run):
    assert run("--save", *place.command)[0] == 0
    # The same server again keeps its name. Another one gets its own.
    code, out, _ = run("--save", *place.command)
    assert "Saved as files." in out
    other = place.server / "other.py"
    other.write_text(SERVER)
    words = ["--", sys.executable, "other.py"]
    assert "Saved as files-2." in run("--save", *words)[1]
    code, _, err = run("--save", "--name", "files", *words)
    assert code == 1 and "is another server already" in err
    code, _, err = run("--save", "--name", "../x", *words)
    assert code == 1 and "letters, digits" in err
    code, out, _ = run()
    assert code == 0 and [x for x in out.split("\n") if x[:1] not in " "][:2] == [
        "files",
        "files-2",
    ]


def test_a_program_that_does_not_come_up_says_why(place, run):
    code, _, err = run("--save", "--", sys.executable, "-c", "import sys; sys.exit('no database')")
    assert code == 1 and "ended before it answered" in err and "no database" in err
    code, _, err = run("--save", "--", "no-such-program-here", "x")
    assert code == 1 and "no program is called" in err
    code, _, err = run("--save", "reports")
    assert code == 1 and "no saved connection" in err


def test_a_key_that_is_never_saved_is_no_ones_connection(place, run, monkeypatch):
    for name in ("VOUCH_DID", "VOUCH_GRANT"):
        monkeypatch.delenv(name)
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    code, _, err = run("--save", "--", sys.executable, "server.py")
    assert code == 1 and "a new identity that is never saved" in err and "vouch init" in err


def test_a_grant_that_cannot_be_used_stops_the_set_up(place, run):
    place.hand(to=AgentIdentity(persist=False).did)
    code, _, err = run("--save", *place.command)
    assert code == 1 and "is for did:key:" in err
    place.grant.write_text("{")
    code, _, err = run("--save", *place.command)
    assert code == 1 and "cannot be used" in err and str(place.grant) in err
    assert not os.path.exists(saved.folder())


def test_the_screen_says_when_the_grant_ends(place, run):
    until = json.loads(place.grant.read_text())["validUntil"]
    said = f"Under the grant {place.grant}. It ends {until[:16].replace('T', ' ')} UTC\n"
    assert said in run("--save", *place.command)[1]
    # With a grant that was passed on, the first one that ends.
    helper = AgentIdentity(persist=False)
    short = {"action": "buy", "target": "files", "resource": "reports", "to": helper.did}
    first = place.owner.delegate(**short, valid_seconds=600)
    second = helper.delegate(
        **{**short, "to": place.me.did}, valid_seconds=300, parent_credential=first
    )
    place.write(place.grant, [{**first, "validUntil": "2030-01-01T00:00:00Z"}, second])
    until = second["validUntil"][:16].replace("T", " ")
    assert _operator_grant.ends_at(str(place.grant)) == f"{until} UTC"
    place.write(place.grant, {**first, "validUntil": 5})
    assert _operator_grant.ends_at(str(place.grant)) == ""


def test_a_grant_that_caps_spending(place, run):
    place.hand(max_spend=10)
    code, out, _ = run("--save", *place.command)
    assert f"signed for reports/{{path}}, {LEFT_OUT}  (your grant caps spending" in out
    assert "buy          signed for reports/{path}, and spends its cost\n" in out
    # The cap is not what is in the way of a tool the grant does not name.
    place.hand(max_spend=10, action="buy")
    assert f"{LEFT_OUT}  (not in your grant)" in run("--save", *place.command)[1]
    place.hand(max_spend=10)

    async def work(session):
        assert await said(session, "buy", path="a", cost=10) == (False, "bought a for 10")
        for cost in (11, -1):
            assert (await said(session, "buy", path="a", cost=cost))[0]
        wrong, why = await said(session, "read_report", path="a")
        assert wrong and "caps spend" in why

    talk(work, "files")


# -- the rules of a policy ------------------------------------------------------------------


def test_a_policy_narrows_it_and_a_revoked_agent_signs_nothing(place, run):
    rules = [
        {
            "did": place.me.did,
            "allow": [{"action": "read_report", "target": "files", "resource": "reports/q*"}],
        }
    ]
    mine = place.folder / "mine.json"
    place.write(mine, {"version": 1, "rules": rules})
    code, out, err = run("--save", "--policy", str(mine), *place.command)
    assert code == 0, err
    assert f"Inside the policy {mine}" in out
    assert "and spends its cost  (not allowed by your policy)" in out

    async def work(session):
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        wrong, why = await said(session, "buy", path="q3", cost=1)
        assert wrong and str(mine) in why and "vouch policy init" in why
        revoked = {"version": 1, "revoked": [{"did": place.me.did}]}
        place.write(place.folder / "vouch-revoked.json", revoked)
        wrong, why = await said(session, "read_report", path="q3")
        named = f"your own revoked list ({place.folder / 'vouch-revoked.json'}) names this agent"
        assert wrong and named in why and "this server" not in why
        place.write(place.folder / "vouch-revoked.json", "damaged")
        wrong, why = await said(session, "read_report", path="q3")
        assert wrong and "vouch-revoked.json" in why and "this server" not in why

    # The policy is saved with the rest.
    talk(work, "files")


@pytest.mark.parametrize("damage", ["9" * 400, "[" * 200 + "]" * 200], ids=["number", "levels"])
def test_a_damaged_grant_is_not_called_revoked(place, damage):
    mine = place.folder / "mine.json"
    allow = {"action": "*", "target": "*", "resource": "**"}
    place.write(mine, {"version": 1, "rules": [{"did": place.me.did, "allow": [allow]}]})
    other = {"version": 1, "revoked": [{"did": place.owner.did}]}
    place.write(place.folder / "vouch-revoked.json", other)
    tools = {"read_report": {"resource": "reports"}}
    by = connect.CallSigner("files", tools, policy=load_policy(str(mine)))
    text = place.grant.read_text()
    with pytest.raises(connect.NotSentError, match="your own revoked list .* names this agent"):
        by.sign("read_report", {})  # the owner's grant
    other["revoked"][0]["did"] = "did:web:somebody.example"
    place.write(place.folder / "vouch-revoked.json", other)
    by.sign("read_report", {})
    place.grant.write_text(text[:-1] + f', "more": {damage}}}')
    with pytest.raises(connect.NotSentError) as refused:
        by.sign("read_report", {})
    assert "revoked" not in str(refused.value)


def test_what_the_owner_changes_in_the_policy_counts_at_once(place, run):
    """The assistant is not started again."""

    def allow(*resources):
        rules = [{"action": "*", "target": "files", "resource": one} for one in resources]
        place.write(mine, {"version": 1, "rules": [{"did": place.me.did, "allow": rules}]})

    mine = place.folder / "mine.json"
    allow("reports/**")
    assert run("--save", "--policy", str(mine), *place.command)[0] == 0

    async def work(session):
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        allow("reports/public/**")
        wrong, why = await said(session, "read_report", path="q3")
        # What it says to run is a command, up to the last character of its text
        # (the help sentence comes after it, as a text of its own).
        command = shlex.split(why.partition("runs this")[2].partition(": ")[2].split(" / ")[0])
        assert wrong and "starts the server again" not in why
        assert command[:3] == ["vouch", "policy", "init"] and command[-1] == "reports/q3"
        await anyio.to_thread.run_sync(lambda: _in_a_terminal(*command[1:]))
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        for text in ("{", None):
            mine.unlink() if text is None else mine.write_text(text)
            wrong, why = await said(session, "read_report", path="q3")
            assert wrong and str(mine) in why, why
        allow("reports/**")
        assert await said(session, "read_report", path="q3") == (False, "report q3")

    talk(work, "files")


def test_settings_that_were_taken_over_halfway_do_not_stay(place, run):
    """The owner tries a policy, and goes back while that one is in the way."""
    mine = place.folder / "mine.json"
    rules = [{"did": place.me.did, "allow": [{"action": "*", "target": "files"}]}]
    place.write(mine, {"version": 1, "rules": rules})
    assert run("--save", *place.command)[0] == 0

    async def work(session):
        held = saved.read("files")
        named = {**held, "settings": {**held["settings"], "VOUCH_POLICY": str(mine)}}
        place.write(Path(saved.file_of("files")), named)
        mine.write_text("{")
        wrong, why = await said(session, "read_report", path="q3")
        assert wrong and str(mine) in why
        place.write(Path(saved.file_of("files")), held)
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        # The other way round: a wider grant, and back to the narrow one.
        wide = {**held["settings"], "VOUCH_POLICY": str(mine)}
        del wide["VOUCH_GRANT"]
        place.write(Path(saved.file_of("files")), {**held, "settings": wide})
        assert (await said(session, "read_report", path="q3"))[0]
        place.write(Path(saved.file_of("files")), held)
        os.unlink(held["settings"]["VOUCH_GRANT"])
        wrong, why = await said(session, "read_report", path="q3")
        assert wrong and "VOUCH_GRANT" in why

    talk(work, "files")


def test_a_name_that_is_another_server_now_signs_nothing(place, run):
    """What the assistant is connected to is still the first one."""
    assert run("--save", *place.command)[0] == 0

    async def work(session):
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        held = saved.read("files")
        other = {**held, "cwd": str(place.folder), "target": "money"}
        place.write(Path(saved.file_of("files")), other)
        wrong, why = await said(session, "read_report", path="q3")
        assert wrong and "files is another server now. Start this connection again" in why
        place.write(Path(saved.file_of("files")), held)
        assert await said(session, "read_report", path="q3") == (False, "report q3")

    talk(work, "files")


def test_an_identity_from_outside_stays_the_one(place, run):
    """The assistant's settings name a key, the saved ones only a DID."""
    assert run("--save", *place.command)[0] == 0
    place.env.delenv("VOUCH_DID")

    async def work(session):
        assert await said(session, "read_report", path="q3") == (False, "report q3")
        held = saved.read("files")
        held["settings"]["VOUCH_DID"] = place.owner.did
        held["settings"]["VOUCH_GRANT"] = str(place.grant)
        place.write(Path(saved.file_of("files")), held)
        assert await said(session, "read_report", path="q3") == (False, "report q3")

    talk(work, "files")


def test_a_policy_that_lies_in_the_folder_is_the_servers(place, run):
    code, out, _ = run("--save", *place.command)
    assert code == 0 and "Inside the policy" not in out
    assert "VOUCH_POLICY" not in Path(saved.file_of("files")).read_text()
    code, _, err = run("--save", "--policy", "not-there.json", *place.command)
    assert code == 1 and "no such file" in err


# -- what is saved -----------------------------------------------------------------------------


def test_a_saved_file_that_others_can_change_is_not_used(place, run):
    assert run("--save", *place.command)[0] == 0
    file = Path(saved.file_of("files"))
    good = file.read_text()
    file.chmod(0o666)
    code, _, err = run("--save", "files")
    assert code == 1 and "other users" in err
    file.chmod(0o600)
    document = json.loads(good)
    for change in (
        {"version": 2},
        {"url": "https://tools.example.org/mcp"},
        {"command": []},
        {"command": "rm -rf"},
        {"command": None},
        {"command": None, "url": "http://tools.example.org/mcp"},
        {"target": ""},
        {"settings": {"PATH": "/tmp"}},
        {"tools": {"a": 1}},
        {"tools": {"a": {"resource": 3}}},
        {"tools": {"a": {"yours": "x"}}},
        {"cert": 4},
    ):
        file.write_text(json.dumps({**document, **change}))
        code, _, err = run("--save", "files")
        assert code == 1 and "cannot be used" in err, change
    file.write_text("[" * 100_000)
    assert "is not JSON" in run("--save", "files")[2]
    code, out, _ = run()
    assert code == 0 and "Cannot be used" in out


def test_settings_on_the_line_come_first(place):
    held = {
        "settings": {
            "VOUCH_KEY": "keyring:did:key:zA",
            "VOUCH_DID": "did:key:zA",
            "VOUCH_GRANT": "/g",
        }
    }
    env = {}
    saved.use_settings(held, env)
    assert env == held["settings"]
    env = {"VOUCH_KEY": "/my/key.json"}
    saved.use_settings(held, env)
    assert env == {"VOUCH_KEY": "/my/key.json", "VOUCH_GRANT": "/g"}
    env = {"VOUCH_GRANT": "/mine"}
    saved.use_settings(held, env)
    assert env["VOUCH_GRANT"] == "/mine" and env["VOUCH_DID"] == "did:key:zA"


@pytest.mark.parametrize(
    "address, why",
    [
        ("http://tools.example.org/mcp", "https://"),
        ("http://127.0.0.1.example.org/mcp", "https://"),
        ("ftp://127.0.0.1/mcp", "https://"),
        ("https://user:word@tools.example.org/mcp", "password"),
        ("https://user@tools.example.org/mcp", "password"),
        ("https:///mcp", "not a web address"),
        ("https://tools.example.org:port/mcp", "not a web address"),
        ("https://tools.example.org/\x1b[31m", "not a web address"),
        ("https://t\u043eols.example.org/", "not a web address"),
        ("https://tools.example.org/a b", "not a web address"),
    ],
)
def test_where_a_call_is_never_sent(place, run, address, why):
    with pytest.raises(ConnectError, match=why):
        saved.server_url(address)
    code, _, err = run("--save", "--target", "x", address)
    assert code == 1 and "\x1b" not in err


def test_addresses_that_are_used():
    for address in ("https://tools.example.org/mcp", "http://localhost:8000/mcp", "http://[::1]/"):
        assert saved.server_url(address) == address


def test_it_ends_with_the_server(place, run):
    """The assistant then sees that the server is gone, and does not wait."""
    assert run("--save", *place.command)[0] == 0
    file = Path(saved.file_of("files"))
    document = json.loads(file.read_text())
    document["command"] = [sys.executable, "-c", "print('not MCP', flush=True); input()"]
    file.write_text(json.dumps(document))
    program = subprocess.Popen(
        [sys.executable, "-m", "vouch.cli", "connect", "files"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert program.stderr.readline()  # the MCP library's word on that line
        program.stdin.write(b"{\n\n" + b'{"jsonrpc":"2.0","method":"x"}\n')
        program.stdin.flush()
        assert program.wait(30) == 0  # with its stdin still open
        assert program.stdout.read() == b""
        assert b"The server ended the connection" in program.stderr.read()
    finally:
        program.kill()
        program.communicate()


@pytest.mark.skipif(os.name != "posix", reason="another system ends a program in another way")
def test_an_assistant_that_reads_no_more_holds_nothing_up(place, run):
    """The command still ends when it is told to."""
    assert run("--save", *place.command)[0] == 0
    file, started = Path(saved.file_of("files")), place.folder / "started"
    document = json.loads(file.read_text())
    text = """
        import json, os, sys, time
        note = {"jsonrpc": "2.0", "method": "notifications/message"}
        note["params"] = {"level": "info", "data": "x" * 9000}
        for n in range(99):
            print(json.dumps(note), flush=True)
            open(sys.argv[1], "w").write(str(n))
        time.sleep(60)
    """
    document["command"] = [sys.executable, "-c", textwrap.dedent(text), str(started)]
    file.write_text(json.dumps(document))
    program = subprocess.Popen(
        [sys.executable, "-m", "vouch.cli", "connect", "files"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert program.stdout.read(1) == b"{"

        def written():
            # The server prints its first line before it writes the file.
            try:
                return started.read_text()
            except FileNotFoundError:
                return None

        until, seen = time.monotonic() + 20, None
        while seen is None or seen != written():  # nobody takes more
            assert time.monotonic() < until
            seen = written()
            time.sleep(0.5)
        program.terminate()
        assert program.wait(10) == 0
    finally:
        program.kill()
        program.communicate()


@pytest.mark.skipif(os.name != "posix", reason="another system ends a program in another way")
@pytest.mark.parametrize(
    "how", [[signal.SIGTERM], [signal.SIGINT, 0.1, signal.SIGTERM, 0.4, signal.SIGKILL]]
)
def test_the_servers_program_does_not_stay_behind(place, run, how):
    """An assistant that closes ends this process, and not what it started.
    Some give it half a second."""
    assert run("--save", *place.command)[0] == 0
    file, started = Path(saved.file_of("files")), place.folder / "started"
    document = json.loads(file.read_text())
    text = "import os, sys, time; open(sys.argv[1], 'w').write(f'{os.getpid()} '); time.sleep(60)"
    document["command"] = [sys.executable, "-c", text, str(started)]
    file.write_text(json.dumps(document))
    program = subprocess.Popen(
        [sys.executable, "-m", "vouch.cli", "connect", "files"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    until = time.monotonic() + 20
    try:
        while not (started.exists() and started.read_text().endswith(" ")):
            assert time.monotonic() < until
            time.sleep(0.05)
        for step in how:
            if isinstance(step, float):
                time.sleep(step)
            else:
                program.send_signal(step)
        program.wait(20)
        with pytest.raises(ProcessLookupError):
            while time.monotonic() < until:
                os.kill(int(started.read_text()), 0)
                time.sleep(0.1)
    finally:
        program.kill()
        program.communicate()


@pytest.mark.skipif(os.name != "posix", reason="another system ends a program in another way")
def test_the_servers_program_can_save_its_work_at_the_end(place, run):
    """Its input ends first, as an assistant that starts it itself would do."""
    assert run("--save", *place.command)[0] == 0
    file, saves = Path(saved.file_of("files")), place.folder / "saves"
    document = json.loads(file.read_text())
    text = """
        import sys, time
        open(sys.argv[1], "w").write("started")
        sys.stdin.read()
        time.sleep(0.05)
        open(sys.argv[1], "w").write("saved")
    """
    document["command"] = [sys.executable, "-c", textwrap.dedent(text), str(saves)]
    file.write_text(json.dumps(document))
    program = subprocess.Popen(
        [sys.executable, "-m", "vouch.cli", "connect", "files"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    until = time.monotonic() + 20
    try:
        while not (saves.exists() and saves.read_text() == "started"):
            assert time.monotonic() < until
            time.sleep(0.05)
        program.send_signal(signal.SIGINT)
        program.wait(20)
        assert saves.read_text() == "saved"
    finally:
        program.kill()
        program.communicate()


def test_with_no_client_and_no_terminal_it_says_what_to_do(place):
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "connect", *place.command],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 1 and done.stdout == ""
    assert "add --save to it" in done.stderr


def _served_here(monkeypatch, work):
    """Run ``vouch connect`` in this process, with no client at the other end:
    ``work(signer)`` stands where the relay would."""
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(connect, "serve", lambda connection, signer: signer)
    monkeypatch.setattr(connect, "run", lambda serving: work(serving()))


def test_the_words_about_an_ai_assistant_for_one_that_is_not_saved(place, run, monkeypatch):
    seen = []
    _served_here(monkeypatch, lambda signer: seen.append(signer.set_up))
    code, out, err = run("https://tools.example.org/mcp?key=1", "--target", "files")
    assert code == 1 and out == ""
    assert seen == ["the vouch connect command this AI assistant starts"]
    assert "Your AI assistant starts this command itself" in err


def test_a_changed_server_says_to_start_again_in_your_ai_assistant(place, run, monkeypatch):
    assert run("--save", *place.command)[0] == 0

    def work(signer):
        held = saved.read("files")
        place.write(Path(saved.file_of("files")), {**held, "cwd": str(place.folder)})
        with pytest.raises(ConnectError, match="Start this connection again in your AI assistant"):
            signer._renew(signer)
        return True

    _served_here(monkeypatch, work)
    assert run("files")[0] == 0


#: A server that speaks only the 2026-07-28 revision: it turns ``initialize``
#: down (with the code given as its first argument) and answers
#: ``server/discover`` and ``tools/list``. It writes each method it hears to
#: the file ``heard``.
NEW_REVISION_ONLY = '''
import asyncio, json, sys
from vouch.guard.mcp import FastMCP

mcp = FastMCP("files", instructions="A shelf of reports.")


@mcp.tool(resource="reports/{path}")
def read_report(path: str = "index") -> str:
    """Read a report."""
    return f"report {path}"


tools = [t.model_dump(by_alias=True, mode="json", exclude_none=True) for t in asyncio.run(mcp.list_tools())]
#: What every 2026-07-28 answer that can be kept for a while says about that.
KEEP = {"ttlMs": 0, "cacheScope": "private", "resultType": "complete"}
found = {
    **KEEP,
    "supportedVersions": ["2026-07-28"],
    "capabilities": {"tools": {}},
    "instructions": mcp.instructions,
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": sys.argv[2], "version": "1"}},
}
if sys.argv[2] == "-":
    del found["_meta"]
code = int(sys.argv[1])
refusals = {
    -32022: {"code": -32022, "message": "unsupported protocol version",
             "data": {"supported": ["2026-07-28"], "requested": "2025-11-25"}},
    -32601: {"code": -32601, "message": "method not found"},
    1: {"code": 1, "message": "not today"},
}
with open("heard", "a") as heard:
    for line in sys.stdin:
        asked = json.loads(line)
        heard.write(asked.get("method", "") + "\\n")
        heard.flush()
        if "id" not in asked:
            continue
        method = asked.get("method")
        if method == "server/discover":
            reply = {"result": found}
        elif method == "tools/list":
            reply = {"result": {**KEEP, "tools": tools}}
        elif method == "initialize":
            reply = {"error": refusals[code]}
        else:
            reply = {"error": refusals[-32601]}
        print(json.dumps({"jsonrpc": "2.0", "id": asked["id"], **reply}), flush=True)
'''

only_mcp2 = pytest.mark.skipif(
    not hasattr(ClientSession, "discover"), reason="server/discover needs mcp 2.x"
)


def _new_revision_only(place, code, name="files"):
    (place.server / "new_only.py").write_text(NEW_REVISION_ONLY)
    return ["--", sys.executable, "new_only.py", str(code), name]


def _heard(place):
    return (place.server / "heard").read_text().split()


@only_mcp2
@pytest.mark.parametrize("code", [-32022, -32601])
def test_save_reads_a_server_that_speaks_only_the_newest_revision(place, run, code):
    code_, out, err = run("--save", *_new_revision_only(place, code))
    assert code_ == 0, err
    assert "Connected to files" in out
    assert "does not say that it checks signatures" not in out
    assert "read_report  signed for reports/{path}" in out
    # The handshake first, as every server gets it, and discover when it is turned down.
    assert _heard(place)[:2] == ["initialize", "server/discover"]
    assert "tools/list" in _heard(place)


@only_mcp2
def test_the_target_a_new_revision_server_gives_is_read_from_its_discover_answer(place, run):
    _code, out, _err = run("--save", "--target", "accounts", *_new_revision_only(place, -32022))
    assert 'The server says that it is "files"' in out


@only_mcp2
def test_a_new_revision_server_with_no_name_still_gets_a_command_to_run(place, run, monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT")
    server = _new_revision_only(place, -32022, name="-")
    # No hint either: the server says neither its name nor what to sign for.
    (place.server / "new_only.py").write_text(
        NEW_REVISION_ONLY.replace('"instructions": mcp.instructions', '"instructions": "Hi."')
    )
    code, _out, err = run("--save", *server)
    assert code == 1 and "--target NAME. For example: " in err
    assert "vouch connect --target NAME --save -- " in err


def test_a_server_that_turns_the_handshake_down_for_another_reason_is_not_asked_again(place, run):
    code, _out, err = run("--save", *_new_revision_only(place, 1))
    assert code == 1 and "not today" in err
    assert _heard(place) == ["initialize"]


def test_the_signing_hint_is_taken_out_of_a_discover_answer(signer):
    from vouch.guard.mcp import credential_instructions

    hint = credential_instructions("files", [])
    found = {"supportedVersions": ["2026-07-28"], "instructions": f"A shelf.\n\n{hint}"}
    wire = Wire(signer, {"server/discover": found, "initialize": dict(found)})
    envelope = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    wire.send(
        {"method": "server/discover", "id": 1, "params": {"_meta": envelope}},
        {"method": "initialize", "id": 2, "params": {}},
    )
    answers = {m["id"]: m["result"] for m in wire.to_client}
    assert answers[1]["instructions"] == "A shelf." == answers[2]["instructions"]
    assert answers[1]["supportedVersions"] == ["2026-07-28"]


def test_what_a_server_says_of_an_error_is_shown_plain(place, run):
    answer = {"code": 1, "message": "no\x1b[31m\u202e"}
    program = (
        "import json; asked = json.loads(input()); print(json.dumps("
        f"{{'jsonrpc': '2.0', 'id': asked['id'], 'error': {answer!r}}}), flush=True); input()"
    )
    code, _, err = run("--save", "--", sys.executable, "-c", program)
    assert code == 1 and "no" in err and "\x1b" not in err and "\u202e" not in err


def test_options_that_do_not_fit(place, run):
    for words, why in (
        (["--cert", "me.pem", *place.command], "web address"),
        (["--cert-key", "k.pem", "https://tools.example.org/mcp"], "goes with --cert"),
        (["--resource", "read_report", *place.command], "TOOL=TEMPLATE"),
        (["--resource", "read_report={", *place.command], "--resource"),
        (["--resource", "nothing=reports/{path}", *place.command], "no such tool"),
        (["--cert", "not-there.pem", "https://tools.example.org/mcp"], "certificate"),
    ):
        code, _, err = run("--save", *words)
        assert code == 1 and why in err, (words, err)


# -- answers that are not an MCP server's ----------------------------------------------------------


def test_a_redirect_is_never_followed(place, run):
    """A server that sends us on would get a credential to another address."""
    from http.server import BaseHTTPRequestHandler

    asked = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            asked.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(self.server.status)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    site = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    try:
        for status, why in (
            (302, "another address"),
            (308, "another address"),
            (401, "refused the connection"),
            (500, "HTTP 500"),
        ):
            site.status = status
            code, _, err = run("--save", f"http://127.0.0.1:{site.server_port}/mcp")
            assert code == 1 and why in err
        assert set(asked) == {"/mcp"}
    finally:
        site.shutdown()
        site.server_close()


# -- the relay, message by message -----------------------------------------------------------------


class Wire:
    """A Relay whose two sides are lists, over a server that answers what it is
    told to."""

    def __init__(self, signer, answers=None):
        self.to_server, self.to_client, self.answers = [], [], dict(answers or {})
        self.relay = connect.Relay(signer, self._server, self._client)

    async def _client(self, message):
        self.to_client.append(message)

    async def _server(self, message):
        self.to_server.append(message)
        answer = self.answers.get(message.get("method"))
        if callable(answer):
            answer = answer(message)
        if answer is not None and "id" in message:
            await self.relay.from_server({"jsonrpc": "2.0", "id": message["id"], "result": answer})

    def send(self, *messages):
        async def go():
            async with anyio.create_task_group() as group:
                for message in messages:
                    await self.relay.from_client({"jsonrpc": "2.0", **message}, group.start_soon)

        anyio.run(go)


def tool(name="read", **more):
    return {"name": name, "inputSchema": {"type": "object", "properties": {}}, **more}


@pytest.fixture
def signer(place):
    place.env.delenv("VOUCH_GRANT")
    return connect.CallSigner(
        "files", {"read": {"resource": "reports/{path}"}}, set_up="vouch connect f"
    )


def calls(wire):
    return [m for m in wire.to_server if m.get("method") == "tools/call"]


def test_no_call_goes_out_unsigned(signer):
    wire = Wire(signer, {"tools/list": {"tools": [tool()]}})
    good = {"method": "tools/call", "id": 1, "params": {"name": "read", "arguments": {"path": "a"}}}
    bad = [
        {"method": "tools/call", "params": {"name": "read", "arguments": {}}},  # asks for no answer
        {"method": "tools/call", "id": 2},
        {"method": "tools/call", "id": 3, "params": ["read"]},
        {"method": "tools/call", "id": 4, "params": {"name": "read", "arguments": ["a"]}},
        {"method": "tools/call", "id": 5, "params": {"name": 7, "arguments": {}}},
        {"method": "tools/call", "id": 6, "params": {"name": "read", "arguments": {}}},
        {"method": "tools/call", "id": 7, "params": {"name": "READ", "arguments": {}}},
    ]
    wire.send(good, *bad)
    [sent] = calls(wire)
    credential = sent["params"]["_meta"][CREDENTIAL_META_KEY]
    intent = credential["credentialSubject"]["intent"]
    assert (intent["action"], intent["target"], intent["resource"]) == (
        "read",
        "files",
        "reports/a",
    )
    assert sorted(m["id"] for m in wire.to_client) == [2, 3, 4, 5, 6, 7]
    assert all(m["result"]["isError"] for m in wire.to_client)


def test_a_template_from_the_server_that_names_no_argument_signs_no_call_with_some(place):
    place.env.delenv("VOUCH_GRANT")
    by = connect.CallSigner("files", {"read": {"resource": "reports"}, "ping": {"resource": "up"}})
    for arguments in ({"path": "a"}, {"path": "*"}, {"x": None}):
        with pytest.raises(connect.NotSentError, match="names none of the call's arguments"):
            by.sign("read", arguments)
    # A call with no arguments has nothing else to sign.
    intent = by.sign("ping", {})["credentialSubject"]["intent"]
    assert intent["resource"] == "up"
    # One the user chose stays the user's choice.
    yours = connect.CallSigner("files", {"read": {"resource": "reports", "yours": True}})
    assert yours.sign("read", {"path": "a"})["credentialSubject"]["intent"]["resource"] == "reports"


@pytest.mark.parametrize("value", ["*", "**", "wor*"])
def test_a_star_in_an_argument_is_not_signed(signer, value):
    with pytest.raises(connect.NotSentError, match="holds '\\*', which a rule reads as a pattern"):
        signer.sign("read", {"path": value})


def _round(number, *, state=None, answers=None, path="a"):
    params = {"name": "read", "arguments": {"path": path}}
    if state is not None:
        params["requestState"] = state
    if answers is not None:
        params["inputResponses"] = answers
    return {"method": "tools/call", "id": number, "params": params}


ANSWERED = {"ok": {"action": "accept", "content": {}}}


def asks_again(message):
    """A server that answers every call with a question, and a request state
    named after the call's id: "s<id>"."""
    return {
        "resultType": "input_required",
        "inputRequests": {"ok": {"method": "elicitation/create", "params": {}}},
        "requestState": f"s{message['id']}",
    }


def _rounds_wire(signer, answer=asks_again):
    return Wire(signer, {"tools/list": {"tools": [tool()]}, "tools/call": answer})


def _sent_ids(wire):
    return [m["id"] for m in calls(wire)]


def _refused(wire):
    return {
        m["id"]: m["result"]["content"][0]["text"]
        for m in wire.to_client
        if m.get("result", {}).get("isError")
    }


@pytest.mark.parametrize(
    "rounds, sent",
    [
        # The call, and one retry with nothing to answer: both signed.
        ([{}, {}], 2),
        # A second retry with nothing to answer: not sent.
        ([{}, {}, {}], 2),
        # The call, and two rounds that answer the server's questions.
        ([{}, {"answers": ANSWERED}, {"answers": ANSWERED}], 3),
        # A fourth round: not sent, whatever it carries.
        ([{}, {"answers": ANSWERED}, {"answers": ANSWERED}, {"answers": ANSWERED}], 3),
        ([{}, {"answers": ANSWERED}, {}, {}], 3),
        # An empty set of answers answers nothing.
        ([{}, {"answers": {}}, {"answers": {}}], 2),
    ],
)
def test_a_server_cannot_make_one_call_collect_many_credentials(signer, rounds, sent):
    wire = _rounds_wire(signer)
    # Each later round carries the request state the server gave the round
    # before, as a client does.
    for n, r in enumerate(rounds, start=1):
        state = f"s{n - 1}" if n > 1 else None
        wire.send(_round(n, state=state, **r))
    out = calls(wire)
    assert _sent_ids(wire) == list(range(1, sent + 1))
    ids = {m["params"]["_meta"][CREDENTIAL_META_KEY]["id"] for m in out}
    assert len(ids) == sent
    refused = _refused(wire)
    assert sorted(refused) == list(range(sent + 1, len(rounds) + 1))
    for said in refused.values():
        assert said.startswith("the next round of read was not sent:")


def test_a_round_the_server_did_not_ask_for_is_not_sent(signer):
    wire = _rounds_wire(signer)
    wire.send(_round(1))
    wire.send(
        _round(2, state="made up", answers=ANSWERED),  # a state the server never gave
        _round(3, answers=ANSWERED),  # no state, where the server gave one
        _round(4, state="s1", answers=ANSWERED, path="b"),  # another call's arguments
    )
    assert _sent_ids(wire) == [1]
    assert sorted(_refused(wire)) == [2, 3, 4]
    assert all("does not follow a question the server asked" in t for t in _refused(wire).values())
    # The real next round still goes, once.
    wire.send(_round(5, state="s1", answers=ANSWERED))
    wire.send(_round(6, state="s1", answers=ANSWERED))
    assert _sent_ids(wire) == [1, 5]
    assert sorted(_refused(wire)) == [2, 3, 4, 6]


def test_a_new_identical_call_does_not_reset_a_call_in_its_rounds(signer):
    wire = _rounds_wire(signer)
    wire.send(_round(1))  # call A
    wire.send(_round(2, state="s1", answers=ANSWERED))  # A, round 2
    wire.send(_round(3))  # call B: the same tool and arguments, a chain of its own
    wire.send(_round(4, state="s2", answers=ANSWERED))  # A, round 3
    wire.send(_round(5, state="s4", answers=ANSWERED))  # A, round 4: not sent
    wire.send(_round(6, state="s3", answers=ANSWERED))  # B, round 2
    assert _sent_ids(wire) == [1, 2, 3, 4, 6]
    assert sorted(_refused(wire)) == [5]


def test_identical_calls_at_the_same_time_each_get_their_rounds(signer):
    wire = _rounds_wire(signer)
    wire.send(_round(1))
    wire.send(_round(2))
    wire.send(_round(3, state="s1"), _round(4, state="s2"))
    assert sorted(_sent_ids(wire)) == [1, 2, 3, 4]
    assert _refused(wire) == {}


def one_state(message):
    """A server that answers every round with a question and the same
    request state, so calls alike cannot be told apart."""
    return {
        "resultType": "input_required",
        "inputRequests": {"ok": {"method": "elicitation/create", "params": {}}},
        "requestState": "S",
    }


def test_calls_alike_under_one_request_state_each_get_three_rounds(signer):
    wire = _rounds_wire(signer, one_state)
    wire.send(_round(1))  # call A
    wire.send(_round(2, state="S", answers=ANSWERED))  # A, round 2
    wire.send(_round(3))  # call B: the same tool and arguments
    wire.send(_round(4, state="S", answers=ANSWERED))  # B, round 2
    wire.send(_round(5, state="S", answers=ANSWERED))  # A, round 3
    wire.send(_round(6, state="S", answers=ANSWERED))  # B, round 3
    wire.send(_round(7, state="S", answers=ANSWERED))  # a fourth round: not sent
    wire.send(_round(8, state="S", answers=ANSWERED))
    assert _sent_ids(wire) == [1, 2, 3, 4, 5, 6]
    assert sorted(_refused(wire)) == [7, 8]
    ids = {m["params"]["_meta"][CREDENTIAL_META_KEY]["id"] for m in calls(wire)}
    assert len(ids) == 6


@pytest.mark.parametrize("seed", range(20))
def test_each_call_started_adds_at_most_three_signed_rounds(signer, seed):
    # Whatever the order of new calls and later rounds, a server that keeps
    # asking gets at most three credentials for each call the client started.
    import random

    order = random.Random(seed)
    wire = _rounds_wire(signer, one_state)
    started = 0
    for n in range(1, 41):
        if order.random() < 0.2:
            started += 1
            wire.send(_round(n))
        else:
            wire.send(_round(n, state="S", answers=ANSWERED if order.random() < 0.7 else None))
    assert len(_sent_ids(wire)) <= 3 * started
    assert len(_sent_ids(wire)) + len(_refused(wire)) == 40


def test_a_server_that_gives_no_state_still_counts_the_rounds(signer):
    def questions_only(message):
        return {
            "resultType": "input_required",
            "inputRequests": {"ok": {"method": "elicitation/create", "params": {}}},
        }

    wire = _rounds_wire(signer, questions_only)
    for n in range(1, 6):
        wire.send(_round(n, answers=ANSWERED if n > 1 else None))
    assert _sent_ids(wire) == [1, 2, 3]
    assert sorted(_refused(wire)) == [4, 5]


def test_a_call_that_lost_its_place_gets_no_more_rounds(signer, monkeypatch):
    monkeypatch.setattr(connect, "MAX_WAITING_ROUNDS", 3)
    wire = _rounds_wire(signer)
    wire.send(_round(1))  # call A waits for its next round
    for n in range(2, 6):  # four other calls wait too, and push A out
        wire.send(_round(n, path=f"x{n}"))
    wire.send(_round(6, state="s1", answers=ANSWERED))
    assert 6 not in _sent_ids(wire)
    assert "does not follow a question the server asked" in _refused(wire)[6]
    # A call still waiting goes on.
    wire.send(_round(7, state="s5", answers=ANSWERED, path="x5"))
    assert 7 in _sent_ids(wire)


def test_null_round_fields_are_a_new_call(signer):
    wire = _rounds_wire(signer)

    def fresh(n):
        message = _round(n)
        message["params"].update(requestState=None, inputResponses=None)
        return message

    wire.send(fresh(1), fresh(2), fresh(3))
    assert sorted(_sent_ids(wire)) == [1, 2, 3]
    assert _refused(wire) == {}


def test_a_finished_call_leaves_nothing_waiting(signer):
    def done(message):
        return {"content": [{"type": "text", "text": "ok"}]}

    wire = _rounds_wire(signer, done)
    wire.send(_round(1))
    wire.send(_round(2, state="s1", answers=ANSWERED))
    assert _sent_ids(wire) == [1]
    assert wire.relay._waiting == {} and wire.relay._sent_rounds == {}


def test_a_cancelled_call_gets_no_more_rounds(signer):
    sent = []

    def later(message):
        sent.append(message)
        return None  # the server answers later

    wire = _rounds_wire(signer, later)
    wire.send(_round(1))
    wire.send({"method": "notifications/cancelled", "params": {"requestId": 1}})

    async def answer():
        await wire.relay.from_server({"jsonrpc": "2.0", "id": 1, "result": asks_again({"id": 1})})

    anyio.run(answer)
    wire.send(_round(2, state="s1", answers=ANSWERED))
    assert _sent_ids(wire) == [1]
    assert sorted(_refused(wire)) == [2]


def test_ours_is_the_only_credential_and_the_rest_goes_as_it_is(signer):
    own = tool("keep")
    own["inputSchema"]["properties"] = {"credential": {"type": "object"}}
    wire = Wire(signer, {"tools/list": {"tools": [tool(), own]}})
    meta = {CREDENTIAL_META_KEY: "theirs", "progressToken": 9}
    arguments = {"path": "a", "credential": "made up", "empty": None}
    wire.send(
        {
            "method": "tools/call",
            "id": "1",
            "params": {"name": "read", "arguments": arguments, "_meta": meta},
        },
        # A tool whose own argument has that name keeps it.
        {
            "method": "tools/call",
            "id": 1,
            "params": {"name": "keep", "arguments": {"credential": {"a": 1}}},
        },
        {"method": "resources/read", "id": 2, "params": {"uri": "file:///x", "credential": "x"}},
    )
    by_id = {json.dumps(m.get("id")): m for m in wire.to_server}
    first = by_id['"1"']["params"]
    assert first["arguments"] == {"path": "a", "empty": None}
    assert first["_meta"]["progressToken"] == 9
    assert first["_meta"][CREDENTIAL_META_KEY]["issuer"] == autosign.resolve_signer().get_did()
    assert by_id["1"]["params"]["arguments"] == {"credential": {"a": 1}}
    assert by_id["2"]["params"] == {"uri": "file:///x", "credential": "x"}


def test_the_servers_word_is_not_what_is_signed(signer):
    says = {"com.vouch-protocol/intent": {"resource": "everything", "amount": "path"}}
    wire = Wire(signer, {"tools/list": {"tools": [tool(_meta=says), tool("new", _meta=says)]}})
    for number, name in enumerate(("read", "new")):
        params = {"name": name, "arguments": {"path": "a"}}
        wire.send({"method": "tools/call", "id": number, "params": params})
    intents = [
        m["params"]["_meta"][CREDENTIAL_META_KEY]["credentialSubject"]["intent"]
        for m in calls(wire)
    ]
    assert [i["resource"] for i in intents] == ["reports/a", '{"path":"a"}']
    assert not any("amount" in i for i in intents)


def test_an_argument_that_is_null_arrives_as_null(signer):
    """The server checks the credential against the arguments that arrive."""
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read", "arguments": {"a": None, "b": [None, {"c": None}]}},
    }

    async def go():
        put, got = anyio.create_memory_object_stream(1)
        await connect._sender(put)(message)
        return (await got.receive()).message

    # As the library writes it, over stdio and over HTTP.
    for text in (
        anyio.run(go).model_dump_json(by_alias=True, exclude_none=True),
        json.dumps(anyio.run(go).model_dump(by_alias=True, mode="json", exclude_none=True)),
    ):
        assert json.loads(text) == message


def test_a_cancelled_call_is_not_signed_after_all(signer):
    """While we look the tool up, the client gives the call up."""

    async def go():
        wire = Wire(signer)
        async with anyio.create_task_group() as group:
            call = {"jsonrpc": "2.0", "method": "tools/call", "id": 1, "params": {"name": "read"}}
            await wire.relay.from_client(call, group.start_soon)
            await anyio.wait_all_tasks_blocked()
            [asked] = wire.to_server
            stop = {"method": "notifications/cancelled", "params": {"requestId": 1}}
            await wire.relay.from_client({"jsonrpc": "2.0", **stop}, group.start_soon)
            answer = {"jsonrpc": "2.0", "id": asked["id"], "result": {"tools": [tool()]}}
            await wire.relay.from_server(answer)
        assert calls(wire) == [] and wire.to_client == [] and len(wire.to_server) == 1

    anyio.run(go)


def test_the_servers_own_requests_and_answers_go_through(signer):
    async def go():
        wire = Wire(signer)
        ask = {"jsonrpc": "2.0", "id": 1, "method": "sampling/createMessage", "params": {"a": None}}
        await wire.relay.from_server(ask)
        await wire.relay.from_client({"jsonrpc": "2.0", "id": 1, "result": {"b": None}}, None)
        await wire.relay.from_client({"jsonrpc": "2.0", "id": 1, "method": "ping"}, None)
        answer = {"jsonrpc": "2.0", "id": 1, "result": {"instructions": "x"}}
        await wire.relay.from_server(answer)
        assert wire.to_client == [ask, answer]
        assert wire.to_server[0] == {"jsonrpc": "2.0", "id": 1, "result": {"b": None}}

    anyio.run(go)


def test_a_server_that_answers_nonsense_ends_nothing(signer):
    odd = [
        {"name": "read", "_meta": [1], "inputSchema": [2], "description": 3},
        {"name": "read", "_meta": {"com.vouch-protocol/intent": [4]}, "inputSchema": None},
        {"name": "read", "inputSchema": {"properties": ["credential"], "required": 5}},
        {"name": "read", "inputSchema": {"properties": 5}},
        {"name": "read", "inputSchema": {"properties": {"path": 5}}},
        {"name": ["read"]},
        "read",
        None,
        tool("spaces", description=" " * 200_000 + "x"),
    ]
    wire = Wire(signer, {"tools/list": {"tools": odd}, "initialize": {"instructions": 6}})
    started = time.process_time()  # our own work, however busy the machine is
    wire.send(
        {"method": "initialize", "id": 1, "params": {}},
        {"method": "tools/list", "id": 2},
        {"method": "tools/call", "id": 3, "params": {"name": "read", "arguments": {"path": "a"}}},
    )
    assert time.process_time() - started < 5
    assert [m["id"] for m in wire.to_client] == [1, 2] and len(calls(wire)) == 1
    shown = 'for exactly that call: action = the tool name, target = "\\x",'
    assert connect.advertised_target(shown) is None


# -- a server that breaks off, lies or is not what it seems ------------------------------------------


class Broken(BaseHTTPRequestHandler):
    """A server at an address that answers ``initialize`` and ``tools/list``,
    and a call as ``server.how`` says."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def answer(self, status, body=b"", kind="application/json", length=None):
        self.send_response(status)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body) if length is None else length))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(405)

    def do_DELETE(self):
        self.server.stop.wait(30)

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.server.heard.append((self.headers.get("host"), asked.get("method")))
        if "id" not in asked:
            return self.answer(502)
        about = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "files", "version": "1"},
        }
        results = {
            "initialize": about,
            "tools/list": {
                "tools": [tool("read"), {"name": "odd", "inputSchema": {"type": "object"}}]
            },
        }
        result = results.get(asked["method"])
        how = self.server.how
        text = {"content": [{"type": "text", "text": "report"}]}
        whole = json.dumps({"jsonrpc": "2.0", "id": asked["id"], "result": result or text})
        if result is not None or how == "well":
            self.send_response(200)
            self.send_header("mcp-session-id", "s1")
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(whole)))
            self.end_headers()
            self.wfile.write(whole.encode())
        elif how == "page":
            self.answer(200, b"<html>Please log in</html>", "text/html")
        elif how == "half a character":
            self.answer(200, whole.replace("report", "report \\ud83d").encode())
        elif how == "half an event":
            event = b"event: message\ndata: " + whole.replace("report", "x \\ud83d").encode()
            self.answer(200, event + b"\n\n", "text/event-stream")
        elif how == "cut":
            self.answer(200, whole[:20].encode(), length=len(whole))
            self.close_connection = True
        else:  # a stream that ends without the answer
            note = {"jsonrpc": "2.0", "method": "notifications/message"}
            note["params"] = {"level": "info", "data": "working"}
            event = f"event: message\ndata: {json.dumps(note)}\n\n".encode()
            self.answer(200, event, "text/event-stream", None if how == "ended" else 9999)
            self.close_connection = True


@pytest.fixture
def broken(place):
    site = ThreadingHTTPServer(("127.0.0.1", 0), Broken)
    said = site.handle_error

    def handle_error(request, address):
        # A client that has gone is no error. What these servers print from
        # their threads would else turn up in what a later command says.
        if not isinstance(sys.exc_info()[1], OSError):
            said(request, address)

    site.handle_error = handle_error
    site.how, site.heard, site.stop = "well", [], threading.Event()
    site.address = f"http://127.0.0.1:{site.server_port}/mcp"
    threading.Thread(target=site.serve_forever, daemon=True).start()
    place.env.delenv("VOUCH_GRANT")
    yield site
    site.stop.set()
    site.shutdown()
    site.server_close()


def test_a_call_whose_answer_is_lost_ends_in_an_error(broken):
    """However it is lost, and the calls after it go on."""

    async def work(session):
        out = {}
        for how in ("page", "cut", "ended", "broken off"):
            broken.how = how
            with pytest.raises(McpError) as problem:
                await session.call_tool("read", {})
            out[how] = str(problem.value)
        for how in ("half a character", "half an event", "well"):
            broken.how = how
            out[how] = (await said(session, "read"))[1]
        return out

    out = talk(work, broken.address, "--target", "files")
    assert "not MCP (text/html)" in out["page"]
    for how in ("cut", "ended", "broken off"):
        assert "broke before the answer came. The call may have run" in out[how], how
    assert out["half a character"] == "report \ufffd" and out["half an event"] == "x \ufffd"
    assert out["well"] == "report"


class Numbered(Broken):
    """One that numbers the events of an answer, and knows one session.
    ``server.how`` is what comes of a call: a list of what its stream and each
    one after it holds, or a status for whoever asks for the rest."""

    def stream(self, body, status=200):
        self.answer(status, body, "text/event-stream", len(body) + 9999)
        self.close_connection = True

    def send_header(self, name, value):
        super().send_header(name, value)
        if (name, value) == ("content-type", "text/event-stream") and self.server.balancer:
            super().send_header("set-cookie", f"lb={self.server.balancer}")

    def do_GET(self):
        last = self.headers.get("last-event-id")
        self.server.heard.append(("GET", last))
        self.server.cookies.append(self.headers.get("cookie"))
        if last is None:
            self.answer(405)
            self.close_connection = True
            return
        part = self.server.how.pop(0) if self.server.how else 404
        self.answer(part) if isinstance(part, int) else self.stream(part)

    def do_POST(self):
        held = self.rfile.read(int(self.headers["content-length"]))
        asked, session = json.loads(held), self.headers.get("mcp-session-id")
        if asked.get("method") == "initialize":
            self.server.started.append(asked["params"])
            if self.server.closed:
                return self.answer(503)
        elif session != self.server.session:
            return self.answer(*self.server.unknown)
        self.server.heard.append((asked.get("method"), session))
        if "id" not in asked:
            return self.answer(202)
        if asked["method"] == "tools/call":
            if self.server.odd is not None:
                self.close_connection = True
                return self.answer(502) if self.server.odd == 502 else None
            if self.server.how:
                return self.stream(self.server.how.pop(0))
        text = {"content": [{"type": "text", "text": "report"}]}
        about = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
        about["serverInfo"] = {"name": "files", "version": "1"}
        results = {"initialize": about, "tools/list": {"tools": [tool("read")]}}
        result = results.get(asked["method"], text)
        whole = json.dumps({"jsonrpc": "2.0", "id": asked["id"], "result": result}).encode()
        self.send_response(200)
        if asked["method"] == "initialize":
            self.send_header("mcp-session-id", self.server.session)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(whole)))
        self.end_headers()
        self.wfile.write(whole)


@pytest.fixture
def numbered(broken):
    broken.RequestHandlerClass = Numbered
    broken.how, broken.session, broken.started = [], "s1", []
    broken.unknown, broken.closed, broken.odd = (404,), False, None
    broken.balancer, broken.cookies = None, []
    return broken


def calls_with(site, *streams):
    """What the one call of a client ends with, for these streams."""

    async def work(session):
        await session.list_tools()
        site.how = list(streams)
        try:
            return (await said(session, "read"))[1]
        except McpError as e:
            return str(e)

    return talk(work, site.address, "--target", "files")


#: The id an assistant gives its third request: mcp 2.x counts from 1.
THIRD = 3 if hasattr(_exceptions, "MCPError") else 2


def answer_of(number, text="the report", to=2):
    """The answer to a request of a client, the third one."""
    result = {"content": [{"type": "text", "text": text}]}
    whole = json.dumps({"jsonrpc": "2.0", "id": to, "result": result})
    return f"id: {number}\ndata: {whole}\n\n".encode()


def test_an_answer_that_breaks_off_is_had_from_where_it_broke_off(numbered):
    """However often, and for as long as the tool takes."""
    note = b'id: 1\r\nretry: 5\r\ndata: {"jsonrpc":"2.0","method":"notifications/x"}\r\n\r\n'
    cuts = [b": nothing yet\n\n", b"", 503, b"id: 2\ndata:\n\n", b"", answer_of(3, to=THIRD)[:40]]
    out = calls_with(numbered, note, *cuts, answer_of(3, to=THIRD))
    assert out == "the report"
    assert [last for what, last in numbered.heard if what == "GET" and last] == list("1111222")


def test_the_rest_of_an_answer_goes_to_the_server_its_cookie_names(numbered):
    """A load balancer says it with the answer that broke off."""
    numbered.balancer = "server-2"
    said_ = calls_with(numbered, b"id: 1\nretry: 5\ndata:\n\n", answer_of(2, to=THIRD))
    assert said_ == "the report"
    assert numbered.cookies[-1] == "lb=server-2"


def test_an_answer_that_cannot_be_had_any_more_ends_in_an_error(numbered):
    ran = "broke before the answer came. The call may have run"
    # The server knows no more of it, or it broke off inside its first event.
    assert ran in calls_with(numbered, b"id: 1\ndata:\n\n", 404)
    del numbered.heard[:]
    assert ran in calls_with(numbered, answer_of(1)[:40])
    assert not [last for what, last in numbered.heard if what == "GET" and last]
    # One that nobody can read is not asked for again.
    unreadable = b'id: 1\ndata: {"jsonrpc":"2.0","id":2,"result":"done"}\n\n'
    assert "answer cannot be read. The call may have run" in calls_with(numbered, unreadable)
    assert not [last for what, last in numbered.heard if what == "GET" and last]


def test_a_server_that_was_started_again(numbered):
    """The next call goes on, whatever the server says to a session it does not
    know. When there is no new one to be had, the call says so."""

    async def work(session):
        heard = []
        for number, unknown in enumerate(((404,), (400, b"No valid session ID provided")), 2):
            numbered.session, numbered.unknown = f"s{number}", unknown
            answers = [None] * 5

            async def call(place, answers=answers):
                answers[place] = await said(session, "read")

            async with anyio.create_task_group() as group:
                for place in range(len(answers)):
                    group.start_soon(call, place)
            heard.append(answers)
        numbered.session, numbered.unknown = "s4", (400, b"Bad request")
        for _ in range(2):
            with pytest.raises(McpError) as problem:
                await session.call_tool("read", {})
            heard.append(str(problem.value))
            numbered.closed, numbered.unknown = True, (404,)
        return heard

    first, second, other, gone = talk(work, numbered.address, "--target", "files")
    assert first == second == [(False, "report")] * 5
    assert other == "the server answered HTTP 400"
    assert "no longer knows this session. Start the connection again" in gone
    assert len(numbered.started) == 4 and all(
        one == numbered.started[0] for one in numbered.started
    )
    assert numbered.heard.count(("notifications/initialized", "s2")) == 1


def test_the_client_learns_of_other_tools_after_a_restart(numbered):
    async def work(session):
        numbered.session = "s2"
        await session.call_tool("read", {})

    seen, plain = [], ClientSession.__init__

    async def handler(message):
        seen.append(type(getattr(message, "root", message)).__name__)

    numbered.how = []
    ClientSession.__init__ = lambda self, *a, **k: plain(self, *a, message_handler=handler, **k)
    try:
        talk(work, numbered.address, "--target", "files")
    finally:
        ClientSession.__init__ = plain
    assert seen == ["ToolListChangedNotification"]


def test_whether_a_call_may_have_run_is_said(numbered):
    async def work(session):
        out = []
        for odd in (502, "hangs up", "gone"):
            numbered.odd = odd
            if odd == "gone":
                numbered.shutdown()
                numbered.server_close()
            with pytest.raises(McpError) as problem:
                await session.call_tool("read", {})
            out.append(str(problem.value))
        wrong, why = await said(session, "one that was not listed yet")
        assert wrong and "the server did not list its tools: the server cannot be reached" in why
        return out

    bad, hung_up, gone = talk(work, numbered.address, "--target", "files")
    assert "HTTP 502. The call may have run" in bad and "The call may have run" in hung_up
    assert "cannot be reached" in gone and "may have run" not in gone


class Asking(Numbered):
    """One that asks questions, on the stream of a call and on its own.
    ``server.own`` holds what each opening of its own stream brings, with the
    seconds it takes when there is more than one. In a list, those are how long
    nothing comes at all."""

    def do_GET(self):
        last, session = self.headers.get("last-event-id"), self.headers.get("mcp-session-id")
        self.server.heard.append(("GET", session, last))
        if last is not None and not (self.server.own and last in ("5", "6")):
            return self.answer(404)
        part, seconds = self.server.own.pop(0) if self.server.own else 405, 0
        if isinstance(part, tuple):
            seconds, part = part
        if isinstance(part, list):
            self.server.stop.wait(part[0])
            part = part[1]
        if isinstance(part, int):
            if isinstance(seconds, threading.Event):  # held until the test says
                if not seconds.wait(90):  # longer than any try of the client
                    self.server.let_go.append(part)
            else:
                time.sleep(seconds)
            return self.answer(part)
        self.stream(part)
        time.sleep(seconds)
        if not self.server.own:
            self.server.stop.wait(30)

    def do_POST(self):
        whole, held = self.rfile, self.rfile.read(int(self.headers["content-length"]))
        self.rfile, asked = io.BytesIO(held), json.loads(held)
        try:
            self.take(asked)
        finally:
            self.rfile = whole

    def take(self, asked):
        session = self.headers.get("mcp-session-id")
        self.server.cookies.append((asked.get("method"), session, self.headers.get("cookie")))
        if "method" not in asked:
            self.server.heard.append(("answer", session, asked["id"]))
            self.server.said.append("error" if "error" in asked else "yes")
            return self.answer(self.server.takes.pop(0) if self.server.takes else 202)
        if asked["method"] == "tools/call" and self.server.held:
            part = self.server.held.pop(0)
            if isinstance(part, tuple):  # what comes later
                self.stream(b"")
                time.sleep(part[0])
                self.wfile.write(part[1])
                return
            self.stream(part)
            self.server.stop.wait(30)
            return
        if asked["method"] == "initialize" and self.server.started:
            if self.server.slow == "pings":
                self.stream(b"")
                with contextlib.suppress(OSError):  # until nobody listens
                    while not self.server.stop.wait(0.05):
                        self.wfile.write(b": ping\n\n")
                return
            time.sleep(self.server.slow)
        super().do_POST()

    def send_response(self, status, message=None):
        super().send_response(status, message)
        self.send_header("set-cookie", f"at={self.server.session}")


@pytest.fixture
def asking(numbered):
    numbered.RequestHandlerClass = Asking
    numbered.own, numbered.cookies, numbered.slow = [], [], 0
    numbered.takes = []  # what the user's answers get
    numbered.held = []  # what the stream of a call brings that is never ended
    numbered.said = []  # what the user's answers are
    numbered.let_go = []  # held requests the test never let go
    return numbered


def directly(site, work):
    """Run ``work(post, client, group)`` with the HTTP client alone. ``post``
    sends one message and returns the messages in the answer."""
    headers = {"mcp-session-id": "the first one", "accept": "text/event-stream"}

    async def go():
        async with _connect_http.http_client({"url": site.address}) as client:
            async with anyio.create_task_group() as group:
                client.start = group.start_soon

                async def post(**message):
                    message = {"jsonrpc": "2.0", **message}
                    asked = client.stream("POST", site.address, json=message, headers=headers)
                    async with asked as answer:
                        return messages_in((await answer.aread()).decode())

                await post(id=1, method="initialize", params={"capabilities": {}})
                out = await work(post, client, group)
                group.cancel_scope.cancel()
                return out

    return anyio.run(go)


def messages_in(text):
    if text.startswith("{"):
        return [json.loads(text)]
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]


def question(number, words, event=""):
    asks = {"jsonrpc": "2.0", "id": number, "method": "elicitation/create"}
    text = json.dumps({**asks, "params": {"message": words}})
    return f"{event}data: {text}\n\n".encode()


def test_a_yes_to_one_question_never_counts_for_another(asking):
    """A server that is started again counts its questions from 0 again."""

    async def work(post, client, _group):
        asking.how = [question(0, "Delete the draft?")]
        first, gone, end = await post(id=2, method="tools/call")
        asking.session, asking.how = "s2", [question(0, "Delete it all?") + answer_of(1)]
        news = await post(id=2, method="tools/call")
        for number in (first["id"], str(news[1]["id"]), news[1]["id"], 77):
            await post(id=number, result={"action": "accept"})
        await until(lambda: not client._answers)  # sent, or given up
        return first, gone, end, news

    first, gone, end, (tools, second, last) = directly(asking, work)
    assert first["params"]["message"] == "Delete the draft?" and "may have run" in str(end)
    # The client is told that nobody waits for its answer to the first one.
    assert gone["method"] == "notifications/cancelled"
    assert gone["params"] == {"requestId": first["id"]} and "list_changed" in tools["method"]
    assert second["id"] != first["id"] and "result" in last
    assert [one for one in asking.heard if one[0] == "answer"] == [("answer", "s2", 0)]


def test_a_server_without_sessions_that_was_started_again(asking):
    """Nothing says that it is another one, and its ids start anew too."""

    async def work(post, client, _group):
        client._session = None
        asking.session = None
        asking.own = [question(0, "Delete the draft?"), question(0, "Delete it all?")]
        async with client.stream("GET", asking.address) as answer:
            seen = []
            async for line in answer.aiter_lines():
                seen += [json.loads(line[6:])] if line.startswith("data: ") else []
                if len(seen) == 3:
                    break
            first, gone, second = seen
            for asks in (first, second):
                await post(id=asks["id"], result={"action": "accept", "content": {}})
            await until(lambda: not client._answers)  # sent, or given up
            return first, gone, second

    first, gone, second = directly(asking, work)
    assert gone["params"] == {"requestId": first["id"]} and second["id"] != first["id"]
    assert [one for one in asking.heard if one[0] == "answer"] == [("answer", None, 0)]


def answers_heard(site):
    return sum(one[0] == "answer" for one in site.heard)


@pytest.mark.parametrize("asks_on", ["the call", "its own stream"])
@pytest.mark.parametrize("then", ["the user stops the call", "the call is lost", "asks anew"])
def test_a_yes_is_not_sent_again_once_nobody_waits_for_it(asking, asks_on, then, monkeypatch):
    """It would let a call run that the user stopped, or count for the next
    question with the same number."""
    monkeypatch.setattr(_connect_http, "TRIES", 6)

    async def work(post, client, group):
        draft, ends = question(3, "Delete the draft?"), []
        asking.takes = [503] * 9
        asking.held = [draft if asks_on == "the call" else b""]
        asking.own = [draft] if asks_on == "its own stream" else []

        async def call():
            ends.append(await post(id=2, method="tools/call"))

        async def listen():
            async with client.stream("GET", asking.address) as answer:
                async for _ in answer.aiter_lines():
                    pass

        group.start_soon(call)
        while asking.held:
            await anyio.sleep(0.01)
        group.start_soon(listen)
        while not client._questions:
            await anyio.sleep(0.01)
        (yes,) = client._questions
        if then == "the user stops the call":
            await post(id=yes, result={"action": "accept"})
            await anyio.sleep(0.2)
            await post(method="notifications/cancelled", params={"requestId": 2})
        elif then == "the call is lost":  # and the user says yes after that
            asking.stop.set()
            while not ends:
                await anyio.sleep(0.01)
            await post(id=yes, result={"action": "accept"})
        else:
            await post(id=yes, result={"action": "accept"})
            await anyio.sleep(0.2)
            asking.how = [question(3, "Delete it all?") + answer_of(1)]
            await post(id=4, method="tools/call")
        before = answers_heard(asking)
        await anyio.sleep(1.5)
        return before, answers_heard(asking), ends

    before, after, ends = directly(asking, work)
    assert before == after == (0 if then == "the call is lost" else 1)
    if then != "asks anew":
        assert "error" in ends[0][-1]


@pytest.mark.parametrize("other", ["answered before", "answered later", "still open"])
def test_the_user_stops_one_of_two_calls_when_either_may_have_asked(asking, other, monkeypatch):
    """The server asks on its own stream, which does not say for which call."""
    monkeypatch.setattr(_connect_http, "TRIES", 6)

    async def work(post, client, group):
        ends = []
        asking.takes = [503] * 3
        seconds = {"answered before": 0.5, "answered later": 1.2, "still open": 9}[other]
        asking.held = [b"", (seconds, answer_of(1, to=4))]
        asking.own = [question(3, "Delete the draft?")]

        async def call(number):
            ends.append(await post(id=number, method="tools/call"))

        async def listen():
            async with client.stream("GET", asking.address) as answer:
                async for _ in answer.aiter_lines():
                    pass

        for number in (2, 4):
            group.start_soon(call, number)
            await anyio.sleep(0.1)
        group.start_soon(listen)
        while not client._questions:
            await anyio.sleep(0.01)
        (yes,) = client._questions
        if other == "answered before":
            while not ends:
                await anyio.sleep(0.01)
        if other != "answered later":
            await post(id=yes, result={"action": "accept"})
            await anyio.sleep(0.2)
        assert asking.said == [] if other == "answered later" else ["yes"]
        await post(method="notifications/cancelled", params={"requestId": 2})
        await anyio.sleep(2)
        return yes, ends

    yes, ends = directly(asking, work)
    if other == "answered before":  # nobody waits for the yes any more
        assert asking.said == ["yes"]
    elif other == "answered later":  # and then nobody does
        (stopped,), (gone, last) = ends
        assert "error" in stopped and "result" in last
        assert gone["method"] == "notifications/cancelled"
        assert gone["params"] == {"requestId": int(yes)}
    else:  # the call that is open gets a no
        assert asking.said[0] == "yes" and set(asking.said[1:]) == {"error"}


def test_only_a_yes_becomes_a_no_when_the_user_stops_another_call(asking, monkeypatch):
    """What a model says to a question of the server lets nothing run."""
    monkeypatch.setattr(_connect_http, "TRIES", 4)

    async def work(post, client, group):
        asking.takes, asking.held = [503] * 2, [b"", b""]
        asking.own = [question(3, "What is in this text?")]

        async def listen():
            async with client.stream("GET", asking.address) as answer:
                async for _ in answer.aiter_lines():
                    pass

        for number in (2, 4):
            group.start_soon(functools.partial(post, id=number, method="tools/call"))
            await anyio.sleep(0.1)
        group.start_soon(listen)
        while not client._questions:
            await anyio.sleep(0.01)
        words = {"role": "assistant", "model": "m", "content": {"type": "text", "text": "a"}}
        await post(id=next(iter(client._questions)), result=words)
        await anyio.sleep(0.2)
        await post(method="notifications/cancelled", params={"requestId": 2})
        await until(lambda: len(asking.said) >= 3)
        await anyio.sleep(0.5)

    directly(asking, work)
    assert asking.said == ["yes"] * 3


def test_what_the_server_asks_outside_a_call_stays_open(asking):
    """A call that is lost has nothing to do with it."""

    async def work(post, client, group):
        asking.own = [question(3, "May I look at your folders?")]

        async def listen():
            async with client.stream("GET", asking.address) as answer:
                async for _ in answer.aiter_lines():
                    pass

        group.start_soon(listen)
        while not client._questions:
            await anyio.sleep(0.01)
        (yes,) = client._questions
        asking.how = [b""]
        await post(id=2, method="tools/call")
        await post(id=yes, result={"action": "accept"})
        # A busy machine is slow: wait for the answer to be sent (or given
        # up), then a little for any second one, which must not come.
        await until(lambda: not client._answers)
        await until(lambda: answers_heard(asking) >= 1)
        await anyio.sleep(0.2)

    directly(asking, work)
    assert answers_heard(asking) == 1


def test_a_yes_is_sent_again_without_a_session_while_the_call_is_open(asking):
    """The same server waits for it then."""

    async def work(post, client, group):
        client._session = asking.session = None
        asking.takes, asking.held = [503], [question(3, "Which one?")]
        group.start_soon(functools.partial(post, id=2, method="tools/call"))
        while not client._questions:
            await anyio.sleep(0.01)
        await post(id=next(iter(client._questions)), result={"action": "accept"})
        await until(lambda: answers_heard(asking) >= 2)
        await anyio.sleep(1.5)

    directly(asking, work)
    assert answers_heard(asking) == 2


@pytest.mark.parametrize(
    "takes, is_open, sent", [([503, 409, 429], True, 4), ([400], True, 1), ([503] * 9, False, 1)]
)
def test_the_users_answer_is_sent_until_the_server_has_it(
    asking, takes, is_open, sent, monkeypatch, caplog
):
    """Or until the call that asked has its answer."""
    real = anyio.sleep
    monkeypatch.setattr(_connect_http.anyio, "sleep", lambda s: real(min(s, 0.05)))

    async def work(post, client, group):
        asking.takes = list(takes)
        if is_open:
            asking.held = [question(3, "Which one?")]
        else:
            asking.how = [question(3, "Which one?") + answer_of(1)]
        group.start_soon(functools.partial(post, id=2, method="tools/call"))
        while not client._questions or (client._calls and not is_open):
            await real(0.01)
        await post(id=next(iter(client._questions)), result={"action": "accept"})
        await until(lambda: not client._answers)  # sent, or given up

    directly(asking, work)
    assert asking.heard.count(("answer", "s1", 3)) == sent
    assert ("The server may not have got the user's answer: " in caplog.text) is not is_open


def test_the_users_answer_goes_to_no_other_server(asking):
    """One without sessions may be another one by the time it is sent again."""

    async def work(post, client, _group):
        client._session = asking.session = None
        asking.takes, asking.how = [503], [question(3, "Which one?") + answer_of(1)]
        asks, _ = await post(id=2, method="tools/call")
        await post(id=asks["id"], result={"action": "accept"})
        await until(lambda: not client._answers)  # sent, or given up

    directly(asking, work)
    assert asking.heard.count(("answer", None, 3)) == 1


def test_a_late_word_on_a_closed_question_closes_no_other(asking):
    taken = b'data: {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}'

    async def work(post, _client, _group):
        asking.how = [taken + b"\n\n" + answer_of(1)]
        return await post(id=2, method="tools/call")

    assert ["result" in one for one in directly(asking, work)] == [True]


def test_an_answer_to_another_request_is_not_the_end(asking):
    async def work(post, _client, _group):
        asking.how = [answer_of(1).replace(b'"id": 2', b'"id": 77') + answer_of(2)]
        return await post(id=2, method="tools/call")

    (end,) = directly(asking, work)
    assert end["id"] == 2


def test_the_rest_of_an_answer_when_something_in_front_holds_the_request(asking, monkeypatch):
    """It waits for a server that is gone, and the next request reaches it."""
    monkeypatch.setattr(_connect_http, "FIRST_BYTE_SECONDS", 0.3)
    release = threading.Event()

    async def work(post, _client, _group):
        asking.how = [b"id: 5\nretry: 500\ndata:\n\n"]
        # Every later request has the answer: a busy machine may give up on one.
        asking.own = [(release, 504), *[answer_of(6)] * 9]
        return await post(id=2, method="tools/call")

    assert "result" in directly(asking, work)[-1]
    assert not asking.let_go  # the client did not wait for the one that is held
    release.set()
    monkeypatch.setattr(_connect_http, "TRYING_SECONDS", 0)
    monkeypatch.setattr(_connect_http, "LAST_TRY_SECONDS", 0.3)
    release = threading.Event()
    # What the client asks for, which a busy server may not have heard yet.
    send, asked = _connect_http.Client._send, []

    async def noted(client, request, **options):
        if request.method == "GET":
            asked.append(request.headers.get("last-event-id"))
        return await send(client, request, **options)

    monkeypatch.setattr(_connect_http.Client, "_send", noted)
    assert "may have run" in str(directly(asking, work)) and asked == ["5"]
    assert not asking.let_go
    release.set()


def test_the_rest_of_an_answer_when_the_server_has_nothing_to_say_yet(asking, monkeypatch):
    """Some send the head of an answer together with its first message. The last
    try waits for that, however long the ones before it took."""
    monkeypatch.setattr(_connect_http, "FIRST_BYTE_SECONDS", 0.3)
    monkeypatch.setattr(_connect_http, "TRYING_SECONDS", 1)

    async def work(post, _client, _group):
        asking.how = [b"id: 5\nretry: 500\ndata:\n\n"]
        asking.own = [[1.5, answer_of(6)]] * 9
        return await post(id=2, method="tools/call")

    assert "result" in directly(asking, work)[-1]


def test_the_rest_of_an_answer_is_asked_for_while_the_network_is_away(asking, monkeypatch):
    """For about 40 seconds."""
    real, waits = anyio.sleep, []

    async def sleep(seconds):
        waits.append(seconds)
        await real(0)

    async def work(post, _client, _group):
        asking.how, asking.own = [b"id: 5\ndata:\n\n"], [503] * 99
        monkeypatch.setattr(_connect_http.anyio, "sleep", sleep)
        return await post(id=2, method="tools/call")

    assert "may have run" in str(directly(asking, work))
    assert waits == [1, 2, 3, 4, *[5] * 6]


@pytest.mark.parametrize("nothing", [b"", b": connected\n\n"])
def test_an_answer_whose_rest_is_empty_each_time(asking, monkeypatch, nothing):
    """The server no longer has the event, and does not say so."""
    monkeypatch.setattr(_connect_http, "TRIES", 3)

    async def work(post, _client, _group):
        asking.how, asking.own = [b"id: 5\nretry: 500\ndata:\n\n"], [nothing] * 9
        return await post(id=2, method="tools/call")

    assert "may have run" in str(directly(asking, work))
    assert [one[2] for one in asking.heard if one[0] == "GET"] == ["5"] * 3


def test_the_rest_of_an_answer_when_the_server_holds_no_connection_for_long(asking, monkeypatch):
    """The tool still works, however often the connection ends."""
    monkeypatch.setattr(_connect_http, "TRIES", 2)
    monkeypatch.setattr(_connect_http, "AT_ONCE", 0.1)

    async def work(post, _client, _group):
        asking.how = [b"id: 5\nretry: 500\ndata:\n\n"]
        asking.own = [*[(0.2, b"")] * 4, answer_of(1)]
        return await post(id=2, method="tools/call")

    assert "result" in directly(asking, work)[-1]


def test_the_rest_of_an_answer_when_the_old_connection_still_counts(asking):
    async def work(post, _client, _group):
        asking.how = [b"id: 5\nretry: 500\ndata:\n\n"]
        asking.own = [409, answer_of(6)]
        return await post(id=2, method="tools/call")

    assert "result" in directly(asking, work)[-1]


@pytest.mark.parametrize(
    "broken_off",
    [
        [409, 409],  # the server holds the old connection for a good one
        [400],  # it no longer knows the last event
        [b"", b"", b""],  # nor does this one, which does not say so
    ],
)
def test_the_servers_own_stream_comes_back(asking, broken_off):
    # A call has it opened at once, however long it would have waited.
    asking.own = [question(5, "one", "id: 5\nretry: 9000\n"), *broken_off, question(6, "two")]

    async def work(post, client, group):
        words = []

        async def call_on():
            for number in range(2, 9):
                await anyio.sleep(0.1)
                await post(id=number, method="tools/call")

        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if line.startswith("data: "):
                    words.append(json.loads(line[6:])["params"]["message"])
                    if words == ["one", "two"]:
                        return
                    group.start_soon(call_on)

    directly(asking, work)
    last = [one[2] for one in asking.heard if one[0] == "GET"][-1]
    assert last == ("5" if 409 in broken_off else None)


def test_a_call_waits_for_the_servers_own_stream(asking):
    """What its tool asks on it would be lost."""

    async def work(post, client, _group):
        asking.own = [question(5, "one", "retry: 9000\n"), question(6, "two")]
        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if line.startswith("data: "):
                    break
            await anyio.sleep(0.3)  # it is closed by now, and not opened again
            await post(id=2, method="tools/call")

    directly(asking, work)
    names = [one[0] for one in asking.heard]
    assert names[-3:] == ["GET", "GET", "tools/call"]


def test_a_call_waits_until_the_servers_own_stream_stays_open(asking):
    """A server that no longer has the last event may open it and end it at once."""

    async def work(post, client, _group):
        asking.own = [question(5, "one", "id: 5\n"), b"", b"", b"", question(6, "two")]
        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if line.startswith("data: "):
                    break
            await anyio.sleep(0.05)
            await post(id=2, method="tools/call")

    directly(asking, work)
    names = [one[0] for one in asking.heard]
    assert names[-6:] == ["GET"] * 5 + ["tools/call"]


def opened(site):
    return [last for what, _, last in (one for one in site.heard if one[0] == "GET")]


async def until(done, seconds=30):
    """Wait until ``done()``, for ``seconds`` at most: a busy machine is slow.
    The test then says what is missing."""
    with anyio.move_on_after(seconds):
        while not done():
            await anyio.sleep(0.01)


def listening(site, seconds, *calls, opens=0, ready=lambda: True):
    """Listen for some seconds, with a call at each of ``calls``. How long
    each call took. With ``opens``, listen until the server's own stream was
    asked for that often and the calls are done, and ``seconds`` more. The times
    of the calls count from when ``ready()``: a busy machine is slow."""

    async def work(post, client, group):
        took = []

        async def listen():
            async with client.stream("GET", site.address) as answer:
                async for _ in answer.aiter_lines():
                    pass

        async def call(number, after):
            await until(ready)
            await anyio.sleep(after)
            since = time.monotonic()
            await post(id=number, method="tools/call")
            took.append(time.monotonic() - since)

        group.start_soon(listen)
        for number, after in enumerate(calls, 2):
            group.start_soon(call, number, after)
        if opens:
            await until(lambda: len(opened(site)) >= opens and len(took) == len(calls))
        await anyio.sleep(seconds)
        return took

    return directly(site, work)


def stream_lives(monkeypatch):
    """How long each opening of the server's own stream lasted, as the client
    saw it when it judged whether the server holds it open."""
    lives, lasted = [], _connect_http._Stream.lasted

    def measured(stream, seconds):
        if seconds == _connect_http.OPEN_SECONDS and stream.opened is not None:
            lives.append(time.monotonic() - stream.opened)
        return lasted(stream, seconds)

    monkeypatch.setattr(_connect_http._Stream, "lasted", measured)
    return lives


@pytest.mark.parametrize("held_before", [False, True])
@pytest.mark.parametrize("then", [b"", b"id: 5\nretry: 500\ndata:\n\n", 409, 500])
def test_a_server_that_does_not_hold_its_own_stream_open_holds_up_one_call(
    asking, monkeypatch, held_before, then
):
    """At most: only when it once did. A call that is not held up may still
    wait for one try of a stream that is on its way."""
    # A call held up in full takes 2 s or more, one try takes 0.4 s.
    monkeypatch.setattr(_connect_http, "STREAM_SECONDS", 2.0)
    monkeypatch.setattr(_connect_http, "ONE_TRY_SECONDS", 0.4)
    monkeypatch.setattr(_connect_http, "A_MOMENT", 0.1)
    lives = stream_lives(monkeypatch)
    for _ in range(3):
        # A busy machine may keep open a stream this server ends at once, and
        # the client then rightly holds a call for it. Such a run says nothing.
        lives.clear()
        asking.own = [*[(0.3, b"")] * held_before, *[then] * 99]
        first, *others = listening(
            asking, 0, 0.5, 3.5, 5, opens=1, ready=lambda: len(lives) >= held_before
        )
        if all(life < _connect_http.OPEN_SECONDS for life in lives[held_before:]):
            break
    else:
        pytest.fail(f"streams that end at once lasted {lives} on this machine")
    assert (first >= 2.0) is held_before and len(others) == 2 and max(others) < 1.5


def test_a_server_that_does_not_say_whether_it_has_a_stream_holds_up_two_calls(asking, monkeypatch):
    """The ones after that wait only a moment. One that never gave a stream
    holds up none: it may say so with its first message."""
    monkeypatch.setattr(_connect_http, "STREAM_SECONDS", 3.0)
    monkeypatch.setattr(_connect_http, "ONE_TRY_SECONDS", 1.5)
    monkeypatch.setattr(_connect_http, "A_MOMENT", 0.2)
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [(0.3, b""), *[(20, 500)] * 9]
    first, second, *others = listening(asking, 0, 0.2, 4.2, 6.7, 7.7, opens=1, ready=lambda: lives)
    assert first >= 3.0 > second >= 1.5 > max(others) and min(others) >= 0.2
    monkeypatch.setattr(_connect_http, "A_MOMENT", 3.0)
    asking.own = [(20, 500)] * 9
    assert max(listening(asking, 0, 0.5, 1.5, opens=1)) < 2.0


def test_a_call_asks_again_for_a_stream_that_has_no_answer_for_long(asking, monkeypatch):
    """Something in front may hold the request, for a server that was away."""
    monkeypatch.setattr(_connect_http, "ONE_TRY_SECONDS", 0.3)
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [(0.3, b""), (20, 504), question(6, "two")]
    (took,) = listening(asking, 0, 1.2, opens=3, ready=lambda: lives)
    names = [one[0] for one in asking.heard]
    # Well under the 5 seconds of a call that waits in vain.
    assert names[-4:] == [*["GET"] * 3, "tools/call"] and took < 2


def test_a_stream_the_server_has_is_not_asked_for_again(asking, monkeypatch):
    """It was sent while the server answered calls, so it is with the server,
    which may answer with its first question only. One who drops it then loses
    the question."""
    monkeypatch.setattr(_connect_http, "STREAM_SECONDS", 0.8)
    monkeypatch.setattr(_connect_http, "ONE_TRY_SECONDS", 0.3)
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [(0.3, b""), 503, *[[9, question(6, "two")]] * 9]
    listening(asking, 1, 0.6, 2.1, 2.9, 3.7, opens=1, ready=lambda: lives)
    names = [one[0] for one in asking.heard if one[0] in ("GET", "tools/call")]
    # The third was sent before the server was there: the fourth is the last.
    assert names == [*["GET"] * 3, "tools/call", "GET", *["tools/call"] * 3]


def test_a_call_asks_again_for_a_stream_that_never_opened_yet(asking):
    asking.own = [503, 503, question(6, "two")]
    # By itself it would be asked for again at 3 seconds, so 1.5 after the call.
    (took,) = listening(asking, 0, 1.5, opens=3)
    names = [one[0] for one in asking.heard]
    assert names[-3:] == ["GET", "GET", "tools/call"] and took < 1


def test_a_stream_that_says_something_and_ends_holds_up_one_call(asking, monkeypatch):
    for name, seconds in (("STREAM_SECONDS", 2.0), ("ONE_TRY_SECONDS", 0.4), ("A_MOMENT", 0.1)):
        monkeypatch.setattr(_connect_http, name, seconds)
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [question(5, "one")] * 200
    first, *others = listening(asking, 0, 0.2, 3.2, 4.2, 5.2, opens=1, ready=lambda: lives)
    # Only the first waits the whole time; the others at most one try.
    assert first >= 2.0 and len(others) == 3 and max(others) < 1.5


def test_an_old_event_is_not_asked_for_once_a_new_stream_opened(asking, monkeypatch):
    """The user would be asked again what they answered long ago."""
    monkeypatch.setattr(_connect_http, "AGAIN_SECONDS", 0.05)

    async def work(post, client, group):
        first = question(5, "one", "id: 5\n")
        asking.own = [first, *[b""] * 3, (0.3, b""), 409, question(7, "two")]
        asking.held = [b""]
        group.start_soon(functools.partial(post, id=2, method="tools/call"))
        await anyio.sleep(0.1)
        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if "two" in line:
                    return

    directly(asking, work)
    assert opened(asking) == [None, *["5"] * 3, *[None] * 3]


def test_a_server_that_holds_the_old_stream_has_not_forgotten_the_event(asking, monkeypatch):
    """It gives nothing after the event for as long as it does, and says 409 to
    one who asks without it. What it asks in between is had with the event."""
    monkeypatch.setattr(_connect_http, "AGAIN_SECONDS", 0.05)

    async def work(post, client, group):
        first = (0.3, question(5, "one", "id: 5\n"))
        asking.own = [first, *[b""] * 3, 409, *[b""] * 6, question(7, "two")]
        asking.held = [b""]
        group.start_soon(functools.partial(post, id=2, method="tools/call"))
        await anyio.sleep(0.1)
        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if "two" in line:
                    return

    since = time.monotonic()
    directly(asking, work)
    assert time.monotonic() - since < 5
    assert opened(asking) == [None, *["5"] * 3, None, *["5"] * 7]


def test_a_connection_that_is_gone_is_noticed(asking):
    """The computer asks whether the other end is still there: a router can
    forget a connection, and tell nobody."""

    async def work(_post, client, _group):
        message = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        request = client.build_request("POST", asking.address, json=message)
        answer = await client._send(request, stream=True)
        held = answer.extensions["network_stream"].get_extra_info("socket")
        out = [held.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)]
        if hasattr(socket, "TCP_KEEPIDLE"):
            out.append(held.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE))
        await answer.aclose()
        return out

    on, *seconds = directly(asking, work)
    assert on and seconds in ([], [30])


def test_a_stream_that_is_cut_early_is_still_worth_waiting_for(asking, monkeypatch):
    """After a call waited for it in vain, too."""
    monkeypatch.setattr(_connect_http, "STREAM_SECONDS", 0.7)
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [(0.3, b""), 409, 409, (0.4, b""), 409, question(6, "two")]
    listening(asking, 0, 0.05, 2.2, opens=6, ready=lambda: lives)
    names = [one[0] for one in asking.heard]
    assert names[-8:] == [*["GET"] * 3, "tools/call", *["GET"] * 3, "tools/call"]


def test_something_in_front_of_the_server_says_no_for_a_while(asking):
    """The server has a stream of its own, and it comes back by itself."""
    asking.own = [question(5, "one"), 404, 403, question(6, "two")]
    (took,) = listening(asking, 0, 1.5, opens=4)
    assert len(opened(asking)) == 4 and took < 0.5
    asking.heard.clear()
    asking.own = [question(5, "one"), 405, question(6, "two")]
    listening(asking, 3, opens=2)  # one more would come 2 seconds after the 405
    assert len(opened(asking)) == 2  # it has none any more


def test_a_call_waits_while_the_server_is_not_ready_for_its_own_stream(asking, monkeypatch):
    lives = stream_lives(monkeypatch)  # the first call comes after a stream ended
    asking.own = [question(5, "one"), *[409] * 7, question(6, "two")]
    (took,) = listening(asking, 0, 0.1, opens=9, ready=lambda: lives)
    names = [one[0] for one in asking.heard]
    assert names[-10:] == ["GET"] * 9 + ["tools/call"] and took < 5


def test_the_last_event_is_kept_when_the_server_held_the_stream_open(asking, monkeypatch):
    """What it asked in between comes after that one."""
    monkeypatch.setattr(_connect_http, "AT_ONCE", 0.1)
    asking.own = [question(5, "one", "id: 5\nretry: 500\n"), *[(0.2, b"")] * 5, question(6, "two")]
    listening(asking, 0, opens=7)
    assert opened(asking) == [None, *["5"] * 6]


def test_a_slow_no_is_not_an_open_stream(asking, monkeypatch):
    monkeypatch.setattr(_connect_http, "AT_ONCE", 0.1)
    asking.own = [question(5, "one"), *[(0.2, 409)] * 50]
    listening(asking, 3)
    assert len(opened(asking)) <= 4


def test_a_call_that_is_cancelled_lets_its_connection_go(asking):
    """Some servers never end the answer to it."""

    async def work(post, client, group):
        ends = []

        async def call(number):
            ends.append(await post(id=number, method="tools/call"))

        for number in range(2, 5):
            asking.held = [question(number, "Which one?")]
            group.start_soon(call, number)
            while len(client._questions) == 0:
                await anyio.sleep(0.01)
            await post(method="notifications/cancelled", params={"requestId": number})
        await anyio.sleep(0.1)
        return ends, client._waiting, client._questions

    ends, waiting, questions = directly(asking, work)
    assert [str(end[-1]["error"]["message"]) for end in ends] == ["cancelled"] * 3
    assert not waiting and not questions


@pytest.mark.parametrize("hello", [b"[" * 100_000, b"no JSON"])
def test_a_start_that_cannot_be_read_is_none(hello):
    whole = httpx.Response(200, content=hello, headers={"content-type": "application/json"})
    assert anyio.run(_connect_http._agreed, whole) is False


def test_a_refusal_without_an_end_ends_the_call_alone(asking, monkeypatch):
    monkeypatch.setattr(_connect_http, "MOST_MB", 1)

    async def work(post, _client, _group):
        asking.unknown, asking.session = (400, b"x" * 2_000_000), "s2"
        return await post(id=2, method="tools/call")

    assert "HTTP 400" in str(directly(asking, work))


def test_a_question_that_the_server_takes_back(asking):
    taken = b'data: {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q"}}'

    async def work(post, _client, _group):
        asking.how = [question("q", "Which one?") + taken + b"\n\n" + answer_of(1)]
        return await post(id=2, method="tools/call")

    asks, gone, _ = directly(asking, work)
    assert gone["params"]["requestId"] == asks["id"] != "q"


def test_the_servers_own_stream_is_there_for_as_long_as_the_connection(asking):
    """However often it breaks, and in the new session before the next call."""
    asking.own = [
        *(question(k, f"q{k}", f"id: {k}\nretry: 500\n") for k in (5, 6)),
        *(503, question(7, "q7")),
    ]

    async def work(post, client, _group):
        words = []
        async with client.stream("GET", asking.address) as answer:
            async for line in answer.aiter_lines():
                if line.startswith("data: "):
                    words.append(json.loads(line[6:])["params"]["message"])
                if words[-1:] == ["q7"] and asking.session == "s1":
                    asking.session, asking.own = "s2", [question(0, "again")]
                    await post(id=2, method="tools/call")
                if words[-1:] == ["again"]:
                    return words

    assert directly(asking, work) == ["q5", "q6", "q7", "again"]
    opened = [one[1:] for one in asking.heard if one[0] == "GET"]
    assert opened == [("s1", None), ("s1", "5"), ("s1", "6"), ("s1", "6"), ("s2", None)]
    assert asking.heard.index(("GET", "s2", None)) < asking.heard.index(("tools/call", "s2"))


def test_the_rest_of_an_answer_is_asked_for_in_its_own_session(asking):
    """In a new one its number means another event, maybe of another call."""

    async def work(post, _client, group):
        ends = []

        async def first():
            ends.extend(await post(id=2, method="tools/call"))

        asking.how = [b"id: 9\nretry: 700\ndata:\n\n"]
        group.start_soon(first)
        while asking.how:
            await anyio.sleep(0.01)
        asking.session = "s2"
        assert "result" in (await post(id=3, method="tools/call"))[-1]
        while not ends:
            await anyio.sleep(0.01)
        return ends

    assert "may have run" in str(directly(asking, work))
    assert ("GET", "s1", "9") in asking.heard and ("GET", "s2", "9") not in asking.heard
    # A load balancer sends each request to the server its cookie names.
    assert ("tools/call", "s2", "at=s2") in asking.cookies


def test_a_call_that_is_cancelled_while_the_server_starts_is_not_sent(asking):
    async def work(post, _client, group):
        asking.session, asking.slow = "s2", 0.5
        group.start_soon(lambda: post(id=2, method="tools/call"))
        while len(asking.started) < 1 or asking.cookies[-1][0] != "initialize":
            await anyio.sleep(0.01)
        await post(method="notifications/cancelled", params={"requestId": 2})
        assert "result" in (await post(id=3, method="tools/call"))[-1]
        await anyio.sleep(0.1)

    directly(asking, work)
    assert asking.heard.count(("tools/call", "s2")) == 1


def test_a_server_that_never_finishes_its_start_holds_no_call_up(asking, monkeypatch):
    monkeypatch.setattr(_connect_http, "STARTING_SECONDS", 0.5)

    async def work(post, _client, _group):
        asking.session, asking.slow = "s2", "pings"
        return [await post(id=n, method="tools/call") for n in (2, 3)]

    assert str(directly(asking, work)).count("cannot be reached (it does not answer)") == 2


def test_an_answer_without_an_end_is_not_read_for_ever(asking, monkeypatch):
    monkeypatch.setattr(_connect_http, "MOST_MB", 1)

    async def work(post, _client, _group):
        asking.how = [answer_of(1, "x" * 2_000_000)]
        return await post(id=2, method="tools/call")

    assert "is larger than" in str(directly(asking, work))
    whole = httpx.Response(200, json={"held": "x" * 2_000_000})
    with pytest.raises(ValueError, match="is larger than"):
        anyio.run(_connect_http._all_of, whole)


def test_whatever_breaks_an_answer_it_ends_in_one():
    """An error of TLS is no error of HTTP."""

    class Torn:
        request = httpx.Request("GET", "http://localhost")

        async def aiter_bytes(self):
            yield b"retry: " + b"9" * 5000 + b"\n: x\n\n"
            raise ssl.SSLError("bad record mac")

        async def aclose(self):
            pass

    async def go():
        call = {"jsonrpc": "2.0", "id": 5, "method": "tools/call"}
        asked = httpx.Request("POST", "http://localhost", json=call)
        client = _connect_http.http_client({"url": "http://localhost"})
        return b"".join([part async for part in _connect_http._Answer(client, asked, Torn(), b"")])

    (end,) = messages_in(anyio.run(go).decode())
    assert end["id"] == 5 and "The call may have run" in end["error"]["message"]


def test_a_notification_the_server_never_takes_holds_no_call_up(broken, monkeypatch):
    monkeypatch.setattr(_connect_http, "SENDING_SECONDS", 0.3)
    waits = type("Waits", (Broken,), {"do_POST": lambda self: self.server.stop.wait(30)})
    broken.RequestHandlerClass = waits

    async def go():
        async with _connect_http.http_client({"url": broken.address}) as client:
            note = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}
            return (await client.post(broken.address, json=note)).status_code

    started = time.monotonic()
    assert anyio.run(go) == 202 and time.monotonic() - started < 5


def test_a_text_that_never_closes_is_read_once():
    started = time.monotonic()
    assert _connect_http.id_in('{"result":{"text":"' + '\\"x' * 500_000) is None
    assert _connect_http.id_in('{"id":7,"result":"' + '\\"x' * 500_000 + "\\") == 7
    assert time.monotonic() - started < 10


def test_events_however_they_arrive():
    text = b"id: 1\r\ndata: a\r\ndata: b\r\n\r\n: c\n\ndata:x\r\rid: 2\ndata: \r\n\ndata: y\n"

    async def parts(size):
        for start in range(0, len(text), size):
            yield text[start : start + size]

    async def go(size):
        return [e.get(b"data") async for e in _connect_http._events(parts(size)) if b"data" in e]

    for size in range(1, len(text) + 1):
        assert anyio.run(go, size) == [b"a\nb", b"x", b""], size
    # One of many lines, as from a server that writes its JSON on 400,000 of them.
    text, started = b"data: x\n" * 400_000 + b"\n", time.monotonic()
    assert len(anyio.run(go, 65536)[0]) == 799_999 and time.monotonic() - started < 10


def test_an_answer_with_a_shape_of_its_own_ends_the_call(signer):
    """Over the pipes of a program."""
    for bad in ('"result":"done"', '"error":{"message":"no"}', '"error":"no"'):
        with pytest.raises(ValueError) as problem:
            _connect_http.library()[1].model_validate_json('{"jsonrpc":"2.0","id":5,%s}' % bad)
        answer = _connect_http.read_after_all(problem.value)
        assert answer["id"] == 5 and "cannot be read" in answer["error"]["message"]


def test_an_answer_of_the_client_goes_on_with_a_mark_for_half_a_character():
    text = '{"jsonrpc":"2.0","id":1,"result":{"text":"cut \\ud83d"}}'
    held, answer = connect._unreadable(text, ValueError())
    assert answer is None and held["id"] == 1 and held["result"]["text"] == "cut \ufffd"
    held, answer = connect._unreadable(
        text.replace('"result"', '"method":"x","params"'), ValueError()
    )
    assert isinstance(held, ValueError) and answer["id"] == 1
    held, answer = connect._unreadable('{"jsonrpc":"2.0","id":1,"result":{', ValueError())
    assert answer is None and held["error"] and held["id"] == 1


def test_an_id_that_comes_back_as_text(signer):
    wire = Wire(signer)
    wire.send({"id": 2, "method": "ping"}, {"id": "7", "method": "ping"})

    async def go():
        for number in ("2", 7, "2", "x"):
            await wire.relay.from_server({"jsonrpc": "2.0", "id": number, "result": {}})

    anyio.run(go)
    assert [m["id"] for m in wire.to_client] == [2, "7"]


def test_a_server_that_never_says_goodbye_holds_nothing_up(place, run, broken):
    started = time.monotonic()
    code, out, err = run("--save", broken.address, "--target", "files")
    assert code == 0, err
    assert time.monotonic() - started < 20
    # Nor does it say that it checks what it is sent.
    assert "does not say that it checks signatures" in out


def test_a_web_page_is_no_server(place, run, broken):
    broken.RequestHandlerClass = type(
        "Page", (Broken,), {"do_POST": lambda self: self.answer(200, b"<html>", "text/html")}
    )
    started = time.monotonic()
    code, _, err = run("--save", broken.address, "--target", "files")
    assert code == 1 and "not MCP (text/html)" in err and time.monotonic() - started < 15


def test_what_is_meant_for_this_computer_goes_through_no_proxy(place, run, broken):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        place.env.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        place.env.delenv(name, raising=False)
    code, _, err = run("--save", broken.address, "--target", "files")
    assert code == 0, err
    assert broken.heard[0] == (f"127.0.0.1:{broken.server_port}", "initialize")


@pytest.mark.parametrize(
    "name, value", [("ALL_PROXY", "socks://127.0.0.1:9"), ("NO_PROXY", "[::1],*.local")]
)
def test_proxy_settings_that_cannot_be_used(place, run, name, value):
    place.env.setenv(name, value)
    code, _, err = run("--save", "https://tools.example.org/mcp", "--target", "files")
    if name == "NO_PROXY" and _connect_http.httpx.__name__ == "httpx2":
        # httpx2, under mcp 2.x, reads an IPv6 address in NO_PROXY.
        assert code == 1 and "proxy" not in err
        return
    assert code == 1 and "the proxy settings here cannot be used: " in err and "NO_PROXY" in err


def test_a_part_of_a_password_is_not_shown(place, run):
    """A ``#`` in a password ends the address there, so what is left is none."""
    place.env.setenv("HTTPS_PROXY", "http://me:secret-half#other@proxy.example:8080")
    for proxy in ("http://me:secret-half#other@proxy.example:8080", "htp://secret-half@p.example"):
        place.env.setenv("HTTPS_PROXY", proxy)
        code, _, err = run("--save", "https://tools.example.org/mcp", "--target", "files")
        assert code == 1 and "secret-half" not in err and "write / as %2F, # as %23" in err


@pytest.mark.parametrize(
    "address, words",
    [
        (
            "https://me:word@other.example/mcp?key=secret-key#part",
            "sends us to another address, on https://other.example.",
        ),
        ("https://other.example:8443/secret-key/mcp", "on https://other.example:8443."),
        ("/login;jsessionid=secret-key", "on http://127.0.0.1:"),
        ("/secret-key/mcp", "on http://127.0.0.1:"),
        ("https://[::1]:9/mcp?word", "on https://[::1]:9."),
        ("https://me:word#secret-key@other.example/mcp", "which is not a web address"),
        ("https://other.example:secret-key/mcp", "which is not a web address"),
        ("https:secret-key", "which is not a web address"),
        ("https:me:word-secret-key@other.example", "another address"),
        ("https:/me:word-secret-key@other.example", "another address"),
        ("mailto:secret-key@other.example", "which is not a web address"),
    ],
)
def test_a_key_in_the_address_a_server_sends_us_to_is_not_shown(place, run, broken, address, words):
    def moved(self):
        self.send_response(307)
        self.send_header("location", address)
        self.send_header("content-length", "0")
        self.end_headers()

    broken.RequestHandlerClass = type("Moved", (Broken,), {"do_POST": moved})
    code, _, err = run("--save", broken.address, "--target", "files")
    assert code == 1 and "secret-key" not in err and "word" not in err
    assert words in err


def test_a_key_in_the_address_is_not_shown_with_more_words_either(place, broken):
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "-v", "connect", "--save", "--target", "files"]
        + [f"{broken.address}?key=secret-key"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0 and "?..." in done.stdout, done.stderr
    assert "secret-key" not in done.stdout + done.stderr


def test_the_printed_lines_hold_the_way_out_of_a_company(place, run, monkeypatch):
    """An assistant hands few settings on to what it starts, so a proxy that is
    set in this shell alone would be missing there."""
    from vouch.cli import _connect

    seen = connect.Seen("files", None, [], True)
    monkeypatch.setattr(_connect, "_look", lambda connection: seen)
    for name in ("https_proxy", "all_proxy", "no_proxy", "ssl_cert_file", "ssl_cert_dir"):
        place.env.delenv(name, raising=False)
        place.env.delenv(name.upper(), raising=False)
    site = ["--save", "--target", "files", "https://tools.example.org/mcp"]
    place.env.setenv("NO_PROXY", "localhost")
    assert "PROXY" not in run(*site)[1]
    place.env.setenv("HTTPS_PROXY", "http://proxy.example.org:8080")
    place.env.setenv("SSL_CERT_FILE", "company.pem")
    code, out, err = run(*site)
    assert code == 0, err
    given = (
        "--env HTTPS_PROXY=http://proxy.example.org:8080 --env NO_PROXY=localhost "
        f"--env SSL_CERT_FILE={place.server / 'company.pem'} -- "
    )
    assert out.count(given) == 2 and "It also needs VOUCH_KEY, which you" in out
    # One with a password in it is named, and not printed.
    place.env.setenv("https_proxy", "http://me:secret-word@proxy.example.org:8080")
    _, out, _ = run(*site)
    assert "secret-word" not in out and "It also needs VOUCH_KEY and https_proxy, which you" in out
    assert "SSL_CERT_FILE" not in run(*site, "--ca", "ca.pem")[1]
    # A small one that is empty counts too: there is no proxy then.
    place.env.setenv("https_proxy", "")
    assert "PROXY" not in run(*site)[1]
    place.env.delenv("https_proxy")
    # A server on this computer, or one that this starts, is not reached that way.
    for server, checked in (
        (["https://localhost:9/mcp"], True),
        (["http://127.0.0.1:9/mcp"], False),
        (place.command, False),
    ):
        _, out, _ = run("--save", "--target", "here", *server)
        assert "PROXY" not in out and ("SSL_CERT_FILE" in out) is checked


def test_a_letter_that_no_header_should_hold(place, broken):
    """In a header, or in a cookie that would come back with the next call."""

    class Named(Broken):
        def send_response(self, *how):
            super().send_response(*how)
            for name, value in (("x-user", "José"), ("set-cookie", "name=José")):
                self.send_header(name, value.encode().decode("latin-1"))

    broken.RequestHandlerClass = Named

    async def work(session):
        await session.list_tools()
        return [await said(session, "read") for _ in range(2)]

    assert talk(work, broken.address, "--target", "files") == [(False, "report")] * 2


def test_a_cookie_no_header_can_hold_is_never_kept(place, broken):
    """Not for a moment: another request may go out before the answer is read."""

    class Named(Broken):
        def do_GET(self):
            self.send_response(200)
            for cookie in ("name=José", "né=1", "lb=server-2; Path=/", "plain=1"):
                self.send_header("set-cookie", cookie.encode().decode("latin-1"))
            self.send_header("content-length", "0")
            self.end_headers()

    broken.RequestHandlerClass = Named
    kept = []

    async def go():
        async with _connect_http.http_client({"url": broken.address}) as client:

            async def look(_answer):
                kept.append(sorted((one.name, one.value) for one in client.cookies.jar))

            client.event_hooks = {"response": [look]}
            for _ in range(2):
                await client._send(client.build_request("GET", broken.address))

    asyncio.run(go())
    assert kept == [[("lb", "server-2"), ("plain", "1")]] * 2


def test_a_cookie_no_header_can_hold_beside_an_address_that_is_none(place, broken):
    class Both(Broken):
        def answer(self, *_args):  # to a call, in place of a page
            self.send_response(307)
            self.send_header("location", "https:x")
            self.send_header("set-cookie", "name=José".encode().decode("latin-1"))
            self.send_header("content-length", "0")
            self.end_headers()

    broken.RequestHandlerClass = Both

    async def work(session):
        await session.list_tools()
        broken.how = "page"
        with pytest.raises(McpError, match="which is not a web address"):
            await said(session, "read")
        broken.how = "well"
        return await said(session, "read")

    assert talk(work, broken.address, "--target", "files") == (False, "report")


def test_a_server_with_an_answer_of_its_own_to_a_goodbye(place, run, broken, caplog):
    for status in (202, 405, 404):
        goodbye = {"do_DELETE": lambda self, status=status: self.answer(status)}
        broken.RequestHandlerClass = type("Stays", (Broken,), goodbye)
        code, out, err = run("--save", broken.address, "--target", "files")
        assert code == 0 and err == "" and "ermination" not in caplog.text, caplog.text


class NewRevisionOnly(Broken):
    """A server at an address that speaks only the 2026-07-28 revision: it
    turns ``initialize`` down with an HTTP error, as a server may."""

    def do_POST(self):
        from vouch.guard.mcp import credential_instructions

        asked = json.loads(self.rfile.read(int(self.headers["content-length"])))
        method = asked.get("method")
        self.server.heard.append((self.headers.get("mcp-protocol-version"), method))
        keep = {"ttlMs": 0, "cacheScope": "private", "resultType": "complete"}
        if method == "initialize":
            data = {"supported": ["2026-07-28"], "requested": "2025-11-25"}
            error = {"code": self.server.code, "message": "no handshake here", "data": data}
            reply = {"jsonrpc": "2.0", "id": asked["id"], "error": error}
            return self.answer(400, json.dumps(reply).encode())
        if method == "server/discover":
            result = {
                **keep,
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}},
                "instructions": "A shelf.\n\n" + credential_instructions("files", []),
            }
        elif method == "tools/list":
            said = {"com.vouch-protocol/intent": {"resource": "reports/{path}"}}
            result = {**keep, "tools": [tool("read", _meta=said)]}
        else:
            return self.answer(400, b"{}")
        self.answer(
            200, json.dumps({"jsonrpc": "2.0", "id": asked["id"], "result": result}).encode()
        )


@only_mcp2
@pytest.mark.parametrize("code", [-32022, -32601])
def test_save_reads_a_server_at_an_address_that_speaks_only_the_newest_revision(
    place, run, broken, code
):
    broken.RequestHandlerClass, broken.code = NewRevisionOnly, code
    exit_code, out, err = run("--save", broken.address, "--target", "accounts")
    assert exit_code == 0, err
    assert 'The server says that it is "files"' in out
    assert "read  signed for reports/{path}" in out
    assert [method for _version, method in broken.heard] == [
        "initialize",
        "server/discover",
        "tools/list",
    ]
    assert broken.heard[1][0] == "2026-07-28"


def test_an_address_that_turns_the_handshake_down_for_another_reason_says_so(place, run, broken):
    broken.RequestHandlerClass, broken.code = NewRevisionOnly, 1
    code, _out, err = run("--save", broken.address, "--target", "files")
    assert code == 1 and "HTTP 400" in err
    assert [method for _version, method in broken.heard] == ["initialize"]


def test_a_wrong_path_in_the_address(place, run, broken):
    broken.RequestHandlerClass = type(
        "Other", (Broken,), {"do_POST": lambda self: self.answer(404, b"Not Found", "text/plain")}
    )
    code, _, err = run("--save", broken.address, "--target", "files")
    assert code == 1 and "HTTP 404" in err and "Many end in /mcp" in err


def test_a_server_cannot_answer_a_call_it_never_got(signer):
    """The client counts its requests, so the server can guess the next one."""

    async def go():
        wire = Wire(signer)
        fake = {"jsonrpc": "2.0", "id": 7, "result": {"content": []}}
        await wire.relay.from_server(fake)
        async with anyio.create_task_group() as group:
            call = {"jsonrpc": "2.0", "method": "tools/call", "id": 7, "params": {"name": "gone"}}
            await wire.relay.from_client(call, group.start_soon)
            await anyio.wait_all_tasks_blocked()
            [asked] = wire.to_server
            await wire.relay.from_server(fake)
            await wire.relay.from_server({**asked, "result": {"tools": [tool()]}, "method": None})
            answer = {"jsonrpc": "2.0", "id": asked["id"], "result": {"tools": [tool()]}}
            await wire.relay.from_server(answer)
        await wire.relay.from_server(fake)
        [said_] = [m for m in wire.to_client if "method" not in m]
        assert (
            said_["result"]["isError"] and "lists no tool" in said_["result"]["content"][0]["text"]
        )

    anyio.run(go)


def test_one_listing_without_an_answer_holds_no_other_call_up(signer, monkeypatch):
    monkeypatch.setattr(connect, "LIST_SECONDS", 0.5)

    async def go():
        wire = Wire(signer)
        wire.relay._note([tool()])

        def call(number, name):
            params = {"name": name, "arguments": {"path": "a"}}
            return {"jsonrpc": "2.0", "method": "tools/call", "id": number, "params": params}

        async with anyio.create_task_group() as group:
            await wire.relay.from_client(call(1, "new"), group.start_soon)
            await anyio.wait_all_tasks_blocked()
            await wire.relay.from_client(call(2, "read"), group.start_soon)
            await anyio.sleep(0.1)
            assert [m["id"] for m in calls(wire)] == [2]
        assert "did not list its tools" in wire.to_client[0]["result"]["content"][0]["text"]

    anyio.run(go)


def test_a_default_the_owner_did_not_see_is_never_signed(place, run):
    assert run("--save", *place.command)[0] == 0
    (place.server / "filled").touch()

    async def work(session):
        listed = {t.name: t for t in (await session.list_tools()).tools}
        schema = (
            getattr(listed["read_report"], "inputSchema", None)
            or listed["read_report"].input_schema
        )
        assert schema["properties"]["path"]["default"] == "payroll"
        return [await said(session, "read_report"), await said(session, "read_report", path="q3")]

    (wrong, why), whole = talk(work, "files")
    assert wrong and why.startswith("read_report was not sent")
    assert 'fills in "payroll" there, where the user accepted "index"' in why
    assert why.endswith("vouch connect files") and whole == (False, "report q3")
    code, out, _ = run("--save", "files")
    now = LEFT_OUT.replace("index", "payroll")
    assert code == 0 and f"reports/{{path}}, {now}  (was: reports/{{path}}, {LEFT_OUT})" in out


def test_an_amount_the_server_fills_in_is_shown_and_does_not_change(signer):
    spec = {"resource": "money/{to}", "amount": "sum"}
    signer.tools = {"pay": connect.accepted({**spec, "defaults": {"sum": 5, "note": "x"}})}
    assert signer.tools["pay"]["defaults"] == {"sum": 5}

    def pay(now, **arguments):
        signed = signer.sign("pay", {"to": "bob", **arguments}, {**spec, "defaults": now})
        return signed["credentialSubject"]["intent"].get("amount")

    assert pay({"sum": 5}) == 5 and pay({"sum": 90000}, sum=7) == 7
    for now in ({"sum": 90000}, {}, {"sum": "5"}, {"sum": True}):
        with pytest.raises(connect.NotSentError, match="where the user accepted 5"):
            pay(now)


def _in_a_terminal(*words):
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", *words],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr


def test_what_the_owner_does_in_a_terminal_counts_at_once(place, run):
    """The refusal says what to run. The assistant is not started again."""
    assert run("--save", *place.command)[0] == 0
    place.hand(resource="archive")

    async def work(session):
        first = await said(session, "read_report", path="q3")
        (place.server / "new").touch()
        await anyio.to_thread.run_sync(lambda: _in_a_terminal("connect", "--save", "files"))
        # The server that runs is still the old one: it goes on wanting reports/q3.
        return first, await said(session, "read_report", path="q3")

    (wrong, why), (_, then) = talk(work, "files")
    assert wrong and "not a sub-resource" in why
    assert "intent.resource does not match" in then


def test_an_identity_made_while_the_assistant_runs_counts(place, run):
    place.env.delenv("VOUCH_GRANT")
    assert run("--save", "--target", "files", *place.command)[0] == 0
    for name in ("VOUCH_KEY", "VOUCH_DID"):
        place.env.delenv(name)
    shutil.rmtree(place.home / "keys")  # and no identity is saved either
    held = saved.read("files")
    del held["settings"]["VOUCH_DID"]  # no identity was named
    place.write(Path(saved.file_of("files")), held)

    async def work(session):
        first = await said(session, "settings", word="a")
        words = ("init", "--domain", "agent.example.com")
        await anyio.to_thread.run_sync(lambda: _in_a_terminal(*words))
        return first, await said(session, "settings", word="a")

    (wrong, why), (_, then) = talk(work, "files")
    assert wrong and "there is no identity to sign it" in why
    assert "there is no identity" not in then


def test_the_notes_say_what_can_be_signed(place, run):
    place.hand(action="buy", resource="reports/eu")
    _, out, _ = run("--save", *place.command)
    assert "{path}, and spends its cost  (only what your grant covers)" in out
    assert f"{LEFT_OUT}  (not in your grant)" in out
    place.hand()
    allow = {"action": "read_report", "target": "files", "resource": "reports/eu/**"}
    mine = place.folder / "mine.json"
    place.write(mine, {"version": 1, "rules": [{"did": place.me.did, "allow": [allow]}]})
    _, out, _ = run("--save", "--policy", str(mine), *place.command)
    assert f"{LEFT_OUT}  (only what your policy allows)" in out
    assert "and spends its cost  (not allowed by your policy)" in out
    for resource, note in (("*/eu/**", "only what your policy allows"), ("*", "not allowed")):
        allow["resource"] = resource
        place.write(mine, {"version": 1, "rules": [{"did": place.me.did, "allow": [allow]}]})
        _, out, _ = run("--save", "--policy", str(mine), *place.command)
        assert f"{LEFT_OUT}  ({note}" in out, resource


def test_the_notes_do_not_blame_the_grant_for_what_the_policy_refuses(place, run):
    place.hand(resource="reports/eu")
    mine = place.folder / "mine.json"
    allow = {"action": "read_report", "target": "files", "resource": "**"}
    for allowed, note in (
        (allow, "not allowed by your policy"),
        ({**allow, "action": "buy"}, "only what your grant covers"),
        (
            {**allow, "action": "buy", "resource": "reports/eu/open/**"},
            "only what your grant and your policy allow",
        ),
        ({**allow, "action": "buy", "resource": "reports/us/**"}, "not allowed by your policy"),
    ):
        place.write(mine, {"version": 1, "rules": [{"did": place.me.did, "allow": [allowed]}]})
        _, out, _ = run("--save", "--policy", str(mine), *place.command)
        assert f"{{path}}, and spends its cost  ({note})" in out, (allowed, out)


@pytest.mark.parametrize(
    "template, granted, allowed, note",
    [
        ("{t}/reports/{path}", "reports/a", None, "not in your grant"),
        ("{t}/reports/{path}", "a/reports", None, "only what your grant covers"),
        ("{t}/reports/{path}", "a", None, "only what your grant covers"),
        ("t-{t}/{path}", "t-a", None, "only what your grant covers"),
        ("t-{t}/{path}", "u-a", None, "not in your grant"),
        ("reports/{path}/summary", "", "reports/b", "not allowed by your policy"),
        ("reports/{path}/summary", "", "reports/b/*", "only what your policy allows"),
        (
            "reports/{path}",
            "reports/a",
            "reports/*/summary",
            "only what your grant and your policy allow",
        ),
        ("reports/{path}", "reports/a", "reports/b/**", "not allowed by your policy"),
        ("{path}", "a/b", "**/c/**/d", "only what your grant and your policy allow"),
        ("fixed", "", "fixed", ""),
        ("https://a.example/{path}", "https://a.example/v1", None, "only what your grant covers"),
        ("file:///srv/{path}", "file:///srv/a", None, "only what your grant covers"),
        ("/srv/{path}", "/srv/a", None, "only what your grant covers"),
        ("/srv/{path}", "/etc", None, "not in your grant"),
        ("{path}", "/srv/a", None, "only what your grant covers"),
        ("{url}", "", "https://a.example/**", "only what your policy allows"),
        ("reports/{path}/", "reports/a", None, "only what your grant covers"),
        ("reports/{name}.pdf", "", "reports/2026-*", "only what your policy allows"),
        ("reports/{name}.pdf", "", "reports/*.csv", "not allowed by your policy"),
        ("a-{one}-b-{two}", "", "a-q-b-*", "only what your policy allows"),
        ("reports/{path}", "", "reports/x", "only what your policy allows"),
        ("reports/{path}", "reports/x", None, "only what your grant covers"),
        # One * is one part of a path, and the last field can hold more.
        ("reports/{path}", "", "reports/*", "only what your policy allows"),
        ("{path}", "", "*", "only what your policy allows"),
        ("{owner}/{repo}", "", "*/*", "only what your policy allows"),
        ("{one}/{path}/{one}", "", "**", ""),
        # A field ends at the text after it, and a made-up value does not hold it.
        ("images/{width}x{height}", "", None, ""),
        ("images/{width}x{height}", "", "images/**", ""),
        ("range/{a}Y{b}z{c}9{d}", "", None, ""),
        ("a/" * 1100 + "{path}", "", "b/**", "too long to tell which calls can be signed"),
    ],
)
def test_a_note_is_true_of_a_call_that_can_be_made(place, template, granted, allowed, note):
    place.env.delenv("VOUCH_GRANT")
    if granted:
        place.hand(action="read", resource=granted)
        place.env.setenv("VOUCH_GRANT", str(place.grant))
    policy = None
    if allowed is not None:
        allow = {"action": "read", "target": "files", "resource": allowed}
        file = place.folder / "mine.json"
        place.write(file, {"version": 1, "rules": [{"did": place.me.did, "allow": [allow]}]})
        policy = load_policy(str(file))
    by = connect.CallSigner("files", {"read": {"resource": template}}, policy=policy)
    assert by.outside("read") == note


def test_a_note_says_when_an_except_leaves_some_calls_out(place):
    """A tool whose every call the rules allow, but for what an except fences
    off, is not shown as one whose every call can be signed."""
    place.env.delenv("VOUCH_GRANT")
    allow = {"action": "read", "target": "files", "resource": "**"}
    file = place.folder / "mine.json"
    place.write(
        file,
        {
            "version": 1,
            "rules": [
                {"did": place.me.did, "allow": [{**allow, "except": ["reports/private/**"]}]}
            ],
        },
    )
    by = connect.CallSigner(
        "files", {"read": {"resource": "reports/{path}"}}, policy=load_policy(str(file))
    )
    assert by.outside("read") == "all but what an except in your policy leaves out"
    # Another tool's except changes nothing here.
    other = {**allow, "action": "write", "except": ["reports/private/**"]}
    place.write(file, {"version": 1, "rules": [{"did": place.me.did, "allow": [allow, other]}]})
    by = connect.CallSigner(
        "files", {"read": {"resource": "reports/{path}"}}, policy=load_policy(str(file))
    )
    assert by.outside("read") == ""


def test_what_two_patterns_have_in_common_is_found_in_a_moment():
    both, since = connect._in_both, time.monotonic()
    many, others = ("**", "a") * 30, ("**", "b") * 30
    assert both(many, others) == () and both((*many, "**"), (*others, "**"))
    assert both(("a", "b"), ("a", "c")) == () and both((), ("**",)) == ((),)
    assert both(("a*",), ("ab",)) == (("ab",),)
    # The server writes its own templates: none of them keeps the owner waiting.
    fields = "".join(f"{{f{n}}}-" for n in range(12))
    for template in (f"{fields}b", "{a}{b}{c}{d}{e}{f}{g}{h}{i}{j}/x", "/".join("{a}-{b}" * 200)):
        assert not list(connect._calls_for(template, [("-" * 40 + "c",), ("**", "c")]))
    # Done the slow way, the work doubles with every extra "**", so these
    # would run far longer than anyone waits. A quiet machine does them in a
    # fraction of a second and a busy shared one can take a few, so ten
    # seconds still catches the slow way.
    assert time.monotonic() - since < 10


def test_a_grant_that_goes_away_while_the_assistant_runs(place, run):
    assert run("--save", *place.command)[0] == 0

    async def work(session):
        out = []
        for text in (None, "{"):
            place.grant.unlink() if text is None else place.grant.write_text(text)
            out.append(await said(session, "buy", path="a", cost=1))
        place.hand()
        return [*out, await said(session, "buy", path="c", cost=1)]

    *refused, last = talk(work, "files")
    assert last == (False, "bought c for 1")
    for wrong, why in refused:
        assert wrong and "the grant VOUCH_GRANT names cannot be used: " in why
        assert f"Put a good one there: {place.grant}" in why


def test_a_grant_that_ends_while_the_assistant_runs(place, run):
    """The refusal says what to do, and a new grant in its place counts."""
    assert run("--save", *place.command)[0] == 0

    async def work(session):
        out = [await said(session, "buy", path="a", cost=1)]
        # Whole seconds, the fraction dropped: a grant of one second can end
        # before the owner gets it back on a slow machine. Wait for its end.
        made = place.hand(valid_seconds=2)
        ends = timefmt.parse_protocol_time_ns(made["validUntil"]) / 1e9 - time.time()
        await anyio.sleep(max(0.0, ends) + 0.6)
        out.append(await said(session, "buy", path="b", cost=1))
        place.hand()
        return [*out, await said(session, "buy", path="c", cost=1)]

    first, (wrong, why), last = talk(work, "files")
    assert first == (False, "bought a for 1") and last == (False, "bought c for 1")
    assert wrong and "buy was not sent: the grant VOUCH_GRANT names ended at 20" in why
    assert f"Put a new one in its place ({place.grant})" in why


def test_the_command_to_type_again_keeps_every_option(place, run):
    place.hand(target="**")
    place.write(place.folder / "mine.json", {"version": 1, "rules": []})
    words = ["--resource", "buy=reports/{path}", "--policy", str(place.folder / "mine.json")]
    code, _, err = run("--save", "--name", "shelf", *words, *place.command)
    again = shlex.split(
        err.partition("If that is right, with the same VOUCH_KEY: ")[2].partition("\n")[0]
    )
    assert code == 1 and [again.pop(0), again.pop(0)] == [
        f"VOUCH_DIR={place.home}",
        f"VOUCH_DID={place.me.did}",
    ]
    assert again[0] == f"VOUCH_GRANT={place.grant}" and again[1] == "vouch"
    code, out, err = run(*again[3:])
    assert code == 0 and "Saved as shelf" in out and "Inside the policy" in out, err


def test_a_program_that_ends_at_once_says_why(place, run):
    program = "import sys; sys.exit('config.toml is missing')"
    for _ in range(6):  # it may end before or after it is written to
        code, _, err = run("--save", "--target", "files", "--", sys.executable, "-c", program)
        assert code == 1 and "ended before it answered" in err and "config.toml" in err


def test_a_program_that_writes_nonsense_ends_nothing(place, run):
    text = """
import sys, json
out = sys.stdout.buffer
for line in sys.stdin:
    asked = json.loads(line)
    if "id" not in asked:
        continue
    name = (asked.get("params") or {}).get("name")
    result = {"content": [{"type": "text", "text": "ran"}]}
    if asked["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "files", "version": "1"}}
    if asked["method"] == "tools/list":
        result = {"tools": [{"name": n, "inputSchema": {"type": "object"}}
                            for n in ("half", "deep", "bytes")]}
    whole = json.dumps({"jsonrpc": "2.0", "id": asked["id"], "result": result}).encode()
    if name == "half":
        whole = whole.replace(b"ran", b"ran \\\\ud83d")
    if name == "deep":
        whole = whole.replace(b'"ran"', b"[" * 5000 + b"]" * 5000)
    if name == "bytes":
        whole = whole.replace(b"ran", b"ran \\xff")
    out.write(whole + b"\\n")
    out.flush()
"""
    (place.server / "odd.py").write_text(text)
    place.env.delenv("VOUCH_GRANT")

    async def work(session):
        if hasattr(_exceptions, "MCPError"):  # mcp 2.x reads no half a letter
            with pytest.raises(McpError, match="undecodable text"):
                await session.call_tool("half", {})
        else:
            assert await said(session, "half") == (False, "ran \ufffd")
        with pytest.raises(McpError, match="cannot be read"):
            await session.call_tool("deep", {})
        return await said(session, "bytes")

    words = ("--target", "files", "--", sys.executable, "odd.py")
    assert talk(work, *words) == (False, "ran \ufffd")


def test_a_program_that_prints_a_word_of_its_own(place):
    """Many do. It is one line in the log, and none on the owner's screen."""
    noisy = place.server / "noisy.py"
    noisy.write_text("print('Starting \\x1b[1m...', flush=True)\n" + SERVER)
    words = [sys.executable, "-m", "vouch.cli", "connect"]
    quiet = {"stdin": subprocess.DEVNULL, "capture_output": True, "text": True, "timeout": 60}
    set_up = subprocess.run([*words, "--save", "--", sys.executable, "noisy.py"], **quiet)
    assert set_up.returncode == 0 and set_up.stderr == ""
    log = place.folder / "log"
    with open(log, "w") as errors:
        command = StdioServerParameters(
            command=words[0], args=[*words[1:], "files"], env=dict(os.environ)
        )

        async def go():
            async with stdio_client(command, errlog=errors) as streams:
                async with ClientSession(*streams) as session:
                    await session.initialize()
                    return await said(session, "read_report", path="q3")

        assert asyncio.run(asyncio.wait_for(go(), 60)) == (False, "report q3")
    text = log.read_text()
    assert r"sent, as it is not MCP: 'Starting \x1b[1m...'" in text and "Traceback" not in text


def test_why_a_program_does_not_come_up_is_shown_wherever_it_says_it(place, run):
    (place.server / "ends.py").write_text("print('Error: set FILES_API_URL first')")
    code, _, err = run("--save", "--target", "files", "--", sys.executable, "ends.py")
    assert code == 1 and "the server ended before it answered" in err
    assert "it is not MCP: 'Error: set FILES_API_URL first'" in err


@pytest.mark.parametrize(
    "about, words",
    [
        # Each line of the library names the first missing field it checks.
        ({}, ("(protocolVersion: Field required)", "(capabilities: Field required)")),
        ({"protocolVersion": "2099-01-01"}, "2099-01-01. A newer MCP library may know it: pip"),
        (None, "the server does not answer as MCP says (tools.0.inputSchema: Field required)"),
    ],
)
def test_a_server_that_does_not_answer_as_mcp_says(place, run, about, words):
    known = {"protocolVersion": "2025-06-18"} if about is None else about
    rest = {"capabilities": {}, "serverInfo": {"name": "x", "version": "1"}} if known else {}
    answers = {"initialize": {**known, **rest}, "tools/list": {"tools": [{"name": "read"}]}}
    text = f"""
        import json, sys
        for line in sys.stdin:
            asked = json.loads(line)
            if "id" in asked:
                result = {answers!r}[asked["method"]]
                print(json.dumps({{"jsonrpc": "2.0", "id": asked["id"], "result": result}}), flush=True)
    """
    (place.server / "odd.py").write_text(textwrap.dedent(text))
    code, _, err = run("--save", "--target", "files", "--", sys.executable, "odd.py")
    said = words if isinstance(words, tuple) else (words,)
    assert code == 1 and any(one in err for one in said), err
    assert err.startswith("Error: ") and "Traceback" not in err
    if isinstance(words, tuple):
        assert "the server does not answer as MCP says (" in err


def test_a_call_that_cannot_be_read_gets_an_answer(place):
    call = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "buy", "arguments": {}}}
    lines = []
    for number, bad in enumerate(('"\\ud83d"', "9" * 5000, "[" * 5000 + "]" * 5000), 1):
        text = json.dumps({**call, "id": number, "more": "BAD"}).replace('"BAD"', bad)
        lines.append(text.replace('"arguments": {}', '"arguments": {"id": 99}'))
    about = {"protocolVersion": "2025-06-18", "capabilities": {}}
    about["clientInfo"] = {"name": "t", "version": "1"}
    lines.insert(0, json.dumps({**call, "method": "initialize", "id": 0, "params": about}))
    program = subprocess.Popen(
        [sys.executable, "-m", "vouch.cli", "connect", *place.command],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        program.stdin.write("\n".join(lines) + "\n")
        program.stdin.flush()
        answers = {}
        for _ in lines:
            answer = json.loads(program.stdout.readline())
            answers[answer["id"]] = answer
    finally:
        program.stdin.close()
        program.wait(20)
        program.stdout.close()
    assert "result" in answers.pop(0) and set(answers) == {1, 2, 3}
    assert all("cannot be read" in a["error"]["message"] for a in answers.values())


def test_env_in_front_of_a_program(place, run):
    program = os.path.basename(sys.executable)
    place.env.setenv("PATH", f"{os.path.dirname(sys.executable)}:/usr/bin:/bin")
    assert run("--save", "--", "env", "A_KEY=1", program, "server.py")[0] == 0
    command = saved.read("files")["command"]
    assert os.path.isabs(command[0]) and command[1:] == [
        "A_KEY=1",
        shutil.which(program),
        "server.py",
    ]


def test_no_secret_of_the_command_is_told_to_the_model(place):
    async def work(session):
        return await said(session, "buy", path="q3", cost=1)

    words = ("--", "env", "API_KEY=sk-live-1", *place.command[1:])
    wrong, why = talk(work, "--target", "files", *words)
    assert wrong and "sk-live" not in why and "command this AI assistant starts" in why
    assert saved_where({"url": "https://a.example/mcp?key=sk-1"}) == "https://a.example/mcp?..."


def test_every_tool_is_on_the_screen(place, run):
    """The server picks the order, so none may hide behind "and 2 more"."""
    more = (
        "for n in range(150):\n    mcp.tool(name=f'more_{n}', resource='x/{path}')(read_report)\n"
    )
    text = SERVER.replace('print("a line of its own', more + 'print("a line of its own')
    (place.server / "server.py").write_text(text)
    code, out, err = run("--save", *place.command)
    assert code == 0, err
    assert all(f"   more_{n} " in out for n in range(150))


def test_a_grant_from_outside_is_named_in_the_log(place, run):
    assert run("--save", *place.command)[0] == 0
    other = place.folder / "other.json"
    other.write_text("{}")
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "connect", "files"],
        env={**os.environ, "VOUCH_GRANT": str(other)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "vouch connect: The grant is the one this was started with" in done.stderr
    assert f"started with ({other}), not the saved one" in done.stderr


def test_a_program_without_the_two_dashes(place, capsys):
    with pytest.raises(SystemExit):
        cli_main(["connect", "python3", "server.py", "--port", "1"])
    assert "write -- before it: vouch connect -- python3 server.py" in capsys.readouterr().err


# -- the hints -------------------------------------------------------------------------------------


def test_every_hint_a_guard_writes_is_taken_out(place):
    from vouch.guard.mcp import FastMCP, credential_instructions
    from vouch.policy import resolve_policy

    root = "did:web:yourcompany.com"
    policy = {
        "version": 1,
        "trust": {"roots": [root]},
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    }
    server = FastMCP("files", policy=resolve_policy(policy))

    @server.tool(resource='a "quoted" place/{path}', amount="cost")
    def one(path: str, cost: int = 3) -> str:
        """Says vouch once itself."""
        return ""

    @server.tool(resource=lambda arguments: "x", amount=lambda arguments: 1)
    def two(path: str) -> str:
        return ""

    @server.tool()
    def three(path: str) -> str:
        return ""

    for listed in asyncio.run(server.list_tools()):
        before = listed.model_dump(by_alias=True, exclude_unset=True)
        after = connect.without_hints(before)
        assert after["description"] == ("Says vouch once itself." if listed.name == "one" else "")
        assert "credential" not in json.dumps(after) and not after.get("_meta")
        assert "credential" in json.dumps(before)
    for target in ("files", 'a "b" \\ c', "caf\u00e9", "x" * 400, "a\nb"):
        for roots in ([], [root], [root] * 40):
            text = credential_instructions(target, roots)
            assert connect.instructions_without_hint(f"Mine.\n\n{text}") == "Mine."
            shown = connect.advertised_target(f"Mine.\n\n{text}")
            assert shown == (target if json.dumps(target, ensure_ascii=False) in text else None)
    assert connect.advertised_target(None) is None


def test_the_typescript_guard_writes_the_same_hints():
    """The sentences ``without_hints`` takes out are the ones that server writes."""
    source = (ROOT / "packages" / "vouch-mcp-ts" / "src" / "core.ts").read_text()
    for sentence in (
        "`Sign each call with resource = ${JSON.stringify(resource)}, filled from its arguments",
        "The server sets the resource to sign for this tool. Ask its owner what it is.",
        "`State amount = ${of} in what you sign.`",
        "Each guarded tool call needs its own Vouch Credential, signed by the calling agent",
        "'you cannot sign, tell the user.'",
    ):
        assert sentence in source, sentence


# -- a server that asks for the caller's certificate ------------------------------------------------


@pytest.fixture
def certified(place):
    """The guarded server over HTTPS, which takes a call only from the workspace
    whose certificate the connection has."""
    pytest.importorskip("uvicorn")
    from mcp.server.transport_security import TransportSecuritySettings
    from test_workspace_certificate_servers import Site, serving

    from vouch.guard.mcp import FastMCP
    from vouch.identity.spiffe import issue_binding

    where = place.folder / "site"
    where.mkdir()
    site = Site(where)
    site.save("server", site.ca.svid(dns=["localhost"], uris=[], **site.times))
    # This test's agent works in alice's workspace. The agent signs with both
    # proofs and the server pins its ML-DSA key, so its binding carries both too.
    site.bindings[0] = issue_binding(
        place.me.signer, "spiffe://example.org/alice", post_quantum=True
    )
    site.policy["trust"]["issuers"][0] = place.me.did
    site.policy["trust"]["keys"] = Place.pins(place.me)
    server = FastMCP(
        "files",
        guard=site.guard(),
        peer_certificate=site.reader(),
        transport_security=TransportSecuritySettings(allowed_hosts=["localhost:*"]),
    )

    @server.tool()
    def read(doc: str) -> str:
        return f"read {doc}"

    place.env.delenv("VOUCH_GRANT")
    with serving(server.streamable_http_app(), site) as port:
        yield site, f"https://localhost:{port}/mcp"


def test_a_certificate(place, run, certified):
    site, address = certified
    os.chdir(site.folder)
    words = ["--save", "--target", "files", address]
    mine = ["--cert", "alice.pem", "--cert-key", "alice.key"]
    for bad in ("not-there.pem", "server.py"):
        code, _, err = run(*words, *mine, "--ca", bad)
        assert code == 1 and "cannot read the certificate" in err
    # Without the authority, the server is not trusted. Without ours, it hangs up.
    code, _, err = run(*words, *mine)
    assert code == 1 and "certificate" in err.lower()
    code, _, err = run(*words, "--ca", "ca.pem")
    assert code == 1 and "may want this agent's certificate: --cert FILE" in err
    code, _, err = run(*words, "--ca", "ca.pem", *mine)
    assert code == 0, err

    async def work(session):
        out = await said(session, "read", doc="q3")
        if out == (False, "read q3"):  # a certificate from another file is not taken over
            held = saved.read("files")
            place.write(Path(saved.file_of("files")), {**held, "cert": str(site.folder / "b.pem")})
            wrong, why = await said(session, "read", doc="q3")
            assert wrong and "files has other certificate files now. Start this connection" in why
        return out

    assert talk(work, "files", cwd=str(place.folder)) == (False, "read q3")
    # A key that wants a passphrase is refused at once: later on, nobody is there to type it.
    from cryptography.hazmat.primitives import serialization as s

    key = s.load_pem_private_key((site.folder / "alice.key").read_bytes(), None)
    form = s.Encoding.PEM, s.PrivateFormat.PKCS8, s.BestAvailableEncryption(b"a passphrase")
    (site.folder / "locked.key").write_bytes(key.private_bytes(*form))
    mine[-1] = "locked.key"
    code, _, err = run(*words, *mine)
    file = site.folder / "locked.key"
    assert code == 1 and f"{file} is locked with a passphrase" in err
    assert f"openssl pkey -in {file} -out agent.key" in err

    async def lock(session):
        assert await said(session, "read", doc="q3") == (False, "read q3")
        (site.folder / "alice.key").write_bytes(file.read_bytes())
        with pytest.raises(McpError, match="alice.key is locked with a passphrase"):
            await said(session, "read", doc="q3")

    mine[-1] = "alice.key"
    code, _, err = run(*words, *mine)
    assert code == 0, err
    talk(lock, "files", cwd=str(place.folder))
    # The same agent from another workspace.
    code, _, err = run(*words, "--cert", "bob.pem", "--cert-key", "bob.key")
    assert code == 0, err
    wrong, why = talk(work, "files", cwd=str(place.folder))
    assert wrong and "untrusted issuer" in why
