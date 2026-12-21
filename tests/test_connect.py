"""``vouch connect``: it stands between an assistant and a protected MCP server
and signs each tool call on the way.

The servers here are real guarded ones, started as programs or over HTTP, and
the client is the MCP library's own."""

import asyncio
import json
import logging
import os
import shlex
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

import anyio  # noqa: E402
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

from vouch import Agent, autosign  # noqa: E402
from vouch.cli import main as cli_main  # noqa: E402
from vouch.guard._resource import CREDENTIAL_META_KEY  # noqa: E402
from vouch.servers import _connection as saved  # noqa: E402
from vouch.servers import connect  # noqa: E402
from vouch.servers._connection import ConnectError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

SERVER = '''
import os, sys
from vouch.guard.mcp import FastMCP

mcp = FastMCP("files", instructions="A shelf of reports.")
NEW = os.path.exists("new")


@mcp.tool(resource="archive/{path}" if NEW else "reports/{path}")
def read_report(path: str = "index") -> str:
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
            if name.startswith("VOUCH_"):
                monkeypatch.delenv(name)
        monkeypatch.setenv("VOUCH_DIR", str(self.home))
        # The command sets this one itself: here it is put back after the test.
        monkeypatch.setenv("VOUCH_POLICY", "")
        monkeypatch.delenv("VOUCH_POLICY")
        monkeypatch.setenv("PYTHONPATH", str(ROOT))
        # The key itself is in the environment, so no test reads a real home.
        self.me = Agent(persist=False, allow_key_export=True)
        monkeypatch.setenv("VOUCH_KEY", self.me.private_key_jwk)
        monkeypatch.setenv("VOUCH_DID", self.me.did)
        self.owner = Agent(persist=False)
        self.grant = folder / "grant.json"
        self.hand()
        monkeypatch.setenv("VOUCH_GRANT", str(self.grant))
        (self.server / "server.py").write_text(SERVER)
        policy = {
            "version": 1,
            "trust": {"roots": [self.owner.did]},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
        }
        self.write(self.server / "vouch-policy.json", policy)
        monkeypatch.chdir(self.server)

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
        self.write(self.grant, self.owner.delegate(**given))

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
    return result.isError, " / ".join(part.text for part in result.content)


ADVICE = (
    ' / The server now says to sign "archive/{path}" for this tool. To see that and accept it, '
    "the user runs this in a terminal: vouch connect files"
)


# -- from start to end ------------------------------------------------------------------


def test_an_assistants_calls_are_signed_and_it_is_told_nothing_of_it(place, run):
    code, out, err = run("--save", *place.command)
    assert code == 0, err
    assert "read_report  signed for reports/{path}\n" in out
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
    assert "signed for archive/{path}  (was: reports/{path}; not in your grant)" in out
    assert "signed for reports/{path}  (new; not in your grant)" in out
    (place.server / "new").unlink()
    code, out, _ = run("--save", "files")
    assert "No longer there: delete_report" in out and "(was: archive/{path})" in out


def test_a_template_you_chose_stays(place, run):
    other = "read_report=reports/2026/{path}"
    code, out, _ = run("--save", "--resource", other, *place.command)
    assert code == 0 and "signed for reports/2026/{path}  (your choice)" in out

    async def work(session):
        return await said(session, "read_report", path="q3")

    wrong, why = talk(work, "files")
    assert wrong and "intent.resource does not match" in why and "The server now says" not in why
    (place.server / "new").touch()
    code, out, _ = run("--save", "files")
    assert code == 0 and "signed for reports/2026/{path}  (your choice)" in out
    code, out, _ = run("--save", "--resource", "read_report=", "files")
    assert code == 0 and "signed for archive/{path}  (was: reports/2026/{path}; not in" in out


def test_a_tool_whose_resource_only_the_owner_knows(place, run):
    text = SERVER.replace('resource="archive/{path}" if NEW else "reports/{path}"', FUNCTION)
    (place.server / "server.py").write_text(text)
    code, out, _ = run("--save", *place.command)
    assert code == 0 and "ask its owner, and say it with --resource read_report=TEMPLATE" in out
    code, out, _ = run("--save", "--resource", "read_report=reports/{path}", "files")
    assert code == 0 and "signed for reports/{path}  (was: its arguments; your choice)" in out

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
    env = {n: v for n, v in os.environ.items() if not n.startswith("VOUCH_")}
    program = subprocess.Popen(
        [sys.executable, "server.py", str(port)],
        cwd=place.server,
        env=env,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            assert program.poll() is None
            time.sleep(0.05)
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
    assert code == 1 and "--target files -- " in err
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


def test_a_grant_that_cannot_be_used_stops_the_set_up(place, run):
    place.hand(to=Agent(persist=False).did)
    code, _, err = run("--save", *place.command)
    assert code == 1 and "is for did:key:" in err
    place.grant.write_text("{")
    code, _, err = run("--save", *place.command)
    assert code == 1 and "cannot be used" in err and str(place.grant) in err
    assert not os.path.exists(saved.folder())


def test_a_grant_that_caps_spending(place, run):
    place.hand(max_spend=10)
    code, out, _ = run("--save", *place.command)
    assert "read_report  signed for reports/{path}  (your grant caps spending" in out
    assert "buy          signed for reports/{path}, and spends its cost\n" in out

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
        assert wrong and "revoked" in why

    # The policy is saved with the rest.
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


def test_with_no_client_and_no_terminal_it_says_what_to_do(place):
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", "connect", *place.command],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 1 and done.stdout == ""
    assert f"vouch connect --save {shlex.join(place.command)}" in done.stderr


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
    from http.server import BaseHTTPRequestHandler, HTTPServer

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
        await wire.relay.from_server({"jsonrpc": "2.0", "id": 1, "result": {"instructions": "x"}})
        assert wire.to_client[0] == ask and wire.to_client[1]["result"] == {"instructions": "x"}
        assert wire.to_server == [{"jsonrpc": "2.0", "id": 1, "result": {"b": None}}]

    anyio.run(go)


def test_a_server_that_answers_nonsense_ends_nothing(signer):
    odd = [
        {"name": "read", "_meta": [1], "inputSchema": [2], "description": 3},
        {"name": "read", "_meta": {"com.vouch-protocol/intent": [4]}, "inputSchema": None},
        {"name": "read", "inputSchema": {"properties": ["credential"], "required": 5}},
        {"name": ["read"]},
        "read",
        None,
        tool("spaces", description=" " * 200_000 + "x"),
    ]
    wire = Wire(signer, {"tools/list": {"tools": odd}, "initialize": {"instructions": 6}})
    started = time.monotonic()
    wire.send(
        {"method": "initialize", "id": 1, "params": {}},
        {"method": "tools/list", "id": 2},
        {"method": "tools/call", "id": 3, "params": {"name": "read", "arguments": {"path": "a"}}},
    )
    assert time.monotonic() - started < 5
    assert [m["id"] for m in wire.to_client] == [1, 2] and len(calls(wire)) == 1
    shown = 'for exactly that call: action = the tool name, target = "\\x",'
    assert connect.advertised_target(shown) is None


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
    source = (ROOT / "packages" / "vouch-mcp-ts" / "src" / "index.ts").read_text()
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
    # This test's agent works in alice's workspace.
    site.bindings[0] = issue_binding(place.me.signer, "spiffe://example.org/alice")
    site.policy["trust"]["issuers"][0] = place.me.did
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
    # Without the authority, the server is not trusted. Without ours, it hangs up.
    code, _, err = run(*words, *mine)
    assert code == 1 and "certificate" in err.lower()
    code, _, err = run(*words, "--ca", "ca.pem")
    assert code == 1 and "cannot be reached" in err
    code, _, err = run(*words, "--ca", "ca.pem", *mine)
    assert code == 0, err

    async def work(session):
        return await said(session, "read", doc="q3")

    assert talk(work, "files", cwd=str(place.folder)) == (False, "read q3")
    # The same agent from another workspace.
    code, _, err = run(*words, "--cert", "bob.pem", "--cert-key", "bob.key")
    assert code == 0, err
    wrong, why = talk(work, "files", cwd=str(place.folder))
    assert wrong and "untrusted issuer" in why
