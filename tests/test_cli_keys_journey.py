"""The first commands a new user types, from start to end, each by a machine of
its own: the agent makes its line, the owner grants with it, the server trusts
the owner, and a guarded function takes the agent's call. Nobody pins a key by
hand, and every default is the real one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tests.test_cli_first_run_journey import Party, _console_entry, _ok
from vouch.keys import MLDSA, generate_identity

pytestmark = pytest.mark.post_quantum_default

#: A server's own file. It reads the policy of the folder it starts in.
SERVER = """
import sys
from vouch.exceptions import Refused
from vouch.guard import Guard, require

@require(Guard(), action="read", resource="docs/{name}")
def report(name: str) -> str:
    return "report " + name

try:
    print(report("q3", credential=open(sys.argv[1]).read()))
except Refused as e:
    print("refused:", e)
    sys.exit(1)
"""


@pytest.fixture
def machines(tmp_path):
    def machine(name: str) -> Party:
        work = tmp_path / f"{name}-work"
        work.mkdir()
        return Party(_console_entry(), tmp_path / name, work)

    return machine


def _served(server: Party, credential: str):
    import subprocess

    (server.work / "server.py").write_text(SERVER)
    return subprocess.run(
        [sys.executable, "server.py", credential],
        cwd=str(server.work),
        env=server.env(),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _send(file: str, sender: Party, *to: Party) -> None:
    for party in to:
        (party.work / file).write_bytes((sender.work / file).read_bytes())


def _signed(agent: Party, grant: str = "grant.json") -> None:
    intent = '{"action":"read","target":"acme","resource":"docs/q3"}'
    _ok(agent.run("sign", "--json", intent, "--parent", grant, stdout_to="call.json"))


GRANT = ("--action", "read", "--target", "acme", "--resource", "docs")


def test_the_first_commands_work_from_start_to_end(machines):
    owner, agent, helper, server = (machines(n) for n in ("owner", "agent", "helper", "server"))
    said = _ok(agent.run("init", "-y")).stdout
    assert "vouch whoami --keys > agent.txt" in said
    for who in (owner, helper):
        _ok(who.run("init", "-y"))
    _ok(agent.run("whoami", "--keys", stdout_to="agent.txt"))
    _ok(owner.run("whoami", "--keys", stdout_to="owner.txt"))
    _send("agent.txt", agent, owner)
    _send("owner.txt", owner, server)

    granted = _ok(owner.run("delegate", "--to", "agent.txt", *GRANT, "--out", "grant.json"))
    assert "ML-DSA" not in granted.stderr
    _send("grant.json", owner, agent)
    made = _ok(server.run("policy", "init", "--root", "owner.txt", "--target", "acme")).stdout
    assert "vouch delegate --to agent.txt --action TOOL --target acme" in made
    assert _ok(server.run("policy", "check")).stdout.count("ML-DSA") == 0

    _signed(agent)
    _send("call.json", agent, server)
    answer = _served(server, "call.json")
    assert (answer.returncode, answer.stdout) == (0, "report q3\n"), answer.stderr

    # The agent passes a part on. The server learns nothing new.
    _ok(helper.run("whoami", "--keys", stdout_to="helper.txt"))
    _send("helper.txt", helper, agent)
    part = ("--to", "helper.txt", "--action", "read", "--target", "acme", "--resource", "docs/q3")
    _ok(agent.run("delegate", *part, "--parent", "grant.json", "--out", "part.json"))
    _send("part.json", agent, helper)
    _signed(helper, "part.json")
    _send("call.json", helper, server)
    answer = _served(server, "call.json")
    assert (answer.returncode, answer.stdout) == (0, "report q3\n"), answer.stderr


def test_a_did_alone_says_what_is_missing_and_the_command_that_works(machines):
    owner, agent, server = (machines(n) for n in ("owner", "agent", "server"))
    for who in (owner, agent):
        _ok(who.run("init", "-y"))
    owner_did = _ok(owner.run("whoami")).stdout.strip()
    agent_did = _ok(agent.run("whoami")).stdout.strip()

    # The server cannot know the owner's second key: the policy is written,
    # and the line that adds the key works as printed, with KEY filled in.
    key = _ok(owner.run("whoami", "--mldsa-key")).stdout.strip()
    for argv in (("policy", "init", "--root", owner_did, "--target", "acme"), ("trust", owner_did)):
        said = _ok(server.run(*argv)).stdout
        assert "Calls stay refused until this policy also has the second key" in said
        line = next(x for x in said.splitlines() if "To add it: " in x)
        words = line.partition("To add it: vouch ")[2].split()
        assert words == ["trust", "--mldsa-key", f"{owner_did}=KEY"]
    assert words[-1] in _ok(server.run("policy", "check")).stdout
    _ok(server.run(*words[:-1], words[-1].replace("KEY", key)))
    assert "ML-DSA" not in _ok(server.run("policy", "check")).stdout
    assert "stay refused" not in _ok(server.run("trust", owner_did)).stdout

    # A grant to a bare DID is signed, and one line says what it leaves open.
    out = ("--out", "grant.json")
    granted = _ok(owner.run("delegate", "--to", agent_did, *GRANT, *out))
    notes = [line for line in granted.stderr.splitlines() if "ML-DSA" in line]
    assert len(notes) == 1
    again = "vouch delegate --to agent.txt --action read --resource docs --target acme"
    assert "must pin this agent's ML-DSA key" in notes[0] and again in notes[0]
    _send("grant.json", owner, agent)
    _signed(agent)
    _send("call.json", agent, server)
    answer = _served(server, "call.json")
    assert answer.returncode == 1 and answer.stdout.startswith("refused:")
    assert f"does not name the ML-DSA key of {agent_did}" in answer.stderr

    # The way out that the log names: pin the agent at this server.
    _ok(agent.run("whoami", "--keys", stdout_to="agent.txt"))
    _send("agent.txt", agent, server)
    _ok(server.run("trust", "--mldsa-key", "agent.txt"))
    _signed(agent)
    _send("call.json", agent, server)
    assert _served(server, "call.json").returncode == 0


def test_an_identity_saved_on_this_computer_is_found(machines):
    here, elsewhere = machines("here"), machines("elsewhere")
    saved = [generate_identity() for _ in range(2)]
    for identity in saved:
        here.keystore().save_identity(identity)
    owner, agent = (identity.did for identity in saved)
    _ok(elsewhere.run("init", "-y"))
    stranger = _ok(elsewhere.run("whoami")).stdout.strip()

    _ok(here.run("policy", "init", "--root", owner, "--target", "acme"))
    policy = json.loads((here.work / "vouch-policy.json").read_text())
    assert policy["trust"]["roots"] == [owner]
    assert set(policy["trust"]["keys"][owner]) == {"ed25519", "mldsa"}
    say = ("delegate", "--did", owner, *GRANT, "--out", "g.json", "--to")
    assert "must pin" not in _ok(here.run(*say, agent)).stderr
    intent = json.loads((here.work / "g.json").read_text())["credentialSubject"]["intent"]
    assert intent["delegateeKeys"]["mldsa"] == saved[1].key_for(MLDSA).public_key
    assert "must pin" in _ok(here.run(*say, stranger)).stderr
    # With Ed25519 alone there is no other key to speak of.
    assert "must pin" not in _ok(here.run(*say, stranger, "--no-post-quantum")).stderr


def test_every_key_is_in_the_line_and_a_new_one_asks_for_new_grants(machines):
    owner, agent, server = (machines(n) for n in ("owner", "agent", "server"))
    _ok(owner.run("init", "-y"))
    agent.keystore().save_identity(generate_identity(post_quantum=False))
    none = agent.run("whoami", "--keys")
    assert none.returncode == 1 and "vouch init --add-post-quantum-key" in none.stderr
    added = _ok(agent.run("init", "--add-post-quantum-key", "--slh-dsa")).stdout
    assert "Ask for each of them again" in added
    line = _ok(agent.run("whoami", "--keys", stdout_to="agent.txt")).stdout.strip()
    assert line.count(",") == 1
    _ok(owner.run("whoami", "--keys", stdout_to="owner.txt"))
    _send("agent.txt", agent, owner)
    _send("owner.txt", owner, server)
    _ok(owner.run("delegate", "--to", "agent.txt", *GRANT, "--out", "grant.json"))
    _ok(server.run("policy", "init", "--root", "owner.txt", "--target", "acme"))
    _send("grant.json", owner, agent)
    _signed(agent)
    _send("call.json", agent, server)
    answer = _served(server, "call.json")
    assert answer.returncode == 0, answer.stderr


def test_a_did_web_line_is_its_did(machines):
    me = machines("me")
    _ok(me.run("init", "-y", "--domain", "agent.example.org"))
    assert _ok(me.run("whoami", "--keys")).stdout == "did:web:agent.example.org\n"


def test_a_file_that_is_not_a_line_is_refused_and_a_domain_is_never_a_file(machines):
    me, agent = machines("me"), machines("agent")
    for who in (me, agent):
        _ok(who.run("init", "-y"))
    line = _ok(agent.run("whoami", "--keys")).stdout
    for text in ("", "hello\n", line * 2, line[:-9] + "\n"):
        (me.work / "agent.txt").write_text(text)
        assert me.run("delegate", "--to", "agent.txt", *GRANT).returncode == 1
        assert me.run("policy", "init", "--root", "agent.txt").returncode == 1
    assert "there is no file" in me.run("trust", "--mldsa-key", "none.txt").stderr
    # What PowerShell writes for `vouch whoami --keys > agent.txt`.
    (me.work / "agent.txt").write_bytes(b"\xff\xfe" + line.encode("utf-16-le"))
    _ok(me.run("delegate", "--to", "agent.txt", *GRANT))
    # A file in the folder does not change what a domain means.
    (me.work / "acme.com").write_text(line)
    _ok(me.run("policy", "init", "--root", "acme.com"))
    policy = json.loads(Path(me.work / "vouch-policy.json").read_text())
    assert policy["trust"] == {"roots": ["did:web:acme.com"]}


def test_policy_check_names_a_root_with_no_second_key(machines):
    me = machines("me")
    _ok(me.run("init", "-y"))
    did = _ok(me.run("whoami")).stdout.strip()
    (me.work / "vouch-policy.json").write_text(
        json.dumps({"version": 1, "target": "acme", "trust": {"roots": [did]}})
    )
    said = _ok(me.run("policy", "check")).stdout
    assert f"vouch trust --mldsa-key {did}=KEY" in said
    _ok(me.run("whoami", "--keys", stdout_to="root.txt"))
    _ok(me.run("trust", "root.txt"))
    assert "ML-DSA" not in _ok(me.run("policy", "check")).stdout
