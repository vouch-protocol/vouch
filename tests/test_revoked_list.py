"""``vouch revoke``: a server refuses an agent, or everything under one grant,
from the next call on.

What a list refuses is decided in the core (test-vectors/revoked-list holds the
cases every SDK runs). Here: the file is found, read again for each call and
never quietly left out, the command changes it safely, and everything that
reads a policy applies its list.
"""

import argparse
import copy
import errno
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import vouch
from _guard_kit import identity
from vouch import cli
from vouch.autosign import reset_default_signer, resolve_signer
from vouch.delegation.grants import grant_chain
from vouch.did.web import DIDWebFetchError
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.keys import KeyManager
from vouch.policy import Policy, _revoked, load_policy
from vouch.replay import MemoryNonceTracker

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors" / "revoked-list"
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
LIST = "vouch-revoked.json"


def _generator():
    spec = importlib.util.spec_from_file_location("revoked_vector", VECTORS / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VECTOR = json.loads((VECTORS / "vector.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_the_shared_cases(case):
    assert _generator().answer(VECTOR, case) == case["expect"]
    # The same through the verifier people call.
    outcome = vouch.Verifier.verify(
        VECTOR["credential"],
        trusted_roots=VECTOR["trustedRoots"],
        key_resolver=VECTOR["resolvedKeys"].get,
        now=datetime.fromisoformat(VECTOR["now"].replace("Z", "+00:00")),
        replay_store=False,
        check_status=False,
        allow_did_resolution=False,
        revoked_list=case["revokedList"],
    )
    expect = case["expect"]
    assert (outcome.valid, outcome.reason) == (expect["valid"], expect["reason"])
    assert outcome.revoked_entry == expect["entry"]


# -- a server --------------------------------------------------------------------


class World:
    """A company, an agent with a grant, a helper it passed a part on to, and a
    server that trusts the company."""

    def __init__(self, folder):
        self.folder = folder
        self.company, self.company_signer = identity()
        self.agent, self.agent_signer = identity()
        self.helper, self.helper_signer = identity()
        self.grant = self.give(self.company_signer, self.agent)
        self.passed_on = self.give(self.agent_signer, self.helper, parent_credential=self.grant)
        self.policy = folder / "vouch-policy.json"
        self.write_policy()

    @staticmethod
    def give(signer, to, seconds=1800, **kw):
        intent = {"action": "read", "target": "files", "resource": "reports", "delegatee": to}
        return signer.sign(intent, valid_seconds=seconds, **kw)

    def write_policy(self, **checks):
        document = {
            "version": 1,
            "target": "files",
            "trust": {"roots": [self.company]},
            "rules": [{"did": "*", "allow": [{"action": "read", "resource": "reports/**"}]}],
        }
        if checks:
            document["checks"] = checks
        self.policy.write_text(json.dumps(document, indent=2) + "\n")
        self.policy.chmod(0o600)

    def file(self, name, value):
        path = self.folder / name
        path.write_text(json.dumps(value))
        return name

    def by_agent(self, grant=None):
        return self.agent_signer.sign(self.intent, parent_credential=grant or self.grant)

    def by_helper(self):
        chain = grant_chain(self.grant, self.passed_on)
        return self.helper_signer.sign(self.intent, parent_credential=chain)

    intent = {"action": "read", "target": "files", "resource": "reports/q3"}
    call = Call("read", "reports/q3")

    def guard(self, policy=None, **kw):
        kw.setdefault("replay_store", MemoryNonceTracker())
        return Guard(policy or load_policy(str(self.policy)), **kw)


@pytest.fixture
def world(tmp_path, monkeypatch):
    home, folder = tmp_path / "home", tmp_path / "server"
    home.mkdir()
    folder.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VOUCH_DIR", str(home / ".vouch"))
    for name in ("VOUCH_POLICY", "VOUCH_GRANT", "VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    # The saved keys of whoever runs the tests are no part of them.
    keys, start = home / ".vouch" / "keys", KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: start(self, str(keys)))

    def no_network(did, *_args):
        raise DIDWebFetchError(f"{did}: the tests ask nobody")

    monkeypatch.setattr("vouch.did.web._fetch_document", no_network)
    monkeypatch.setattr(_revoked, "_SEEN", set())
    monkeypatch.setattr(_revoked, "_TOLD", {})
    monkeypatch.chdir(folder)
    return World(folder)


@pytest.fixture
def run(capsys):
    def go(*argv):
        capsys.readouterr()
        code = cli.main(list(argv))
        said = capsys.readouterr()
        return code, said.out, said.err

    return go


def verdict(decision):
    return decision.allowed, decision.reason, decision.detail


AGENT = (False, "credential revoked", "this server revoked the agent, or one above it")
GRANT = (False, "grant revoked", "this server revoked it")
UNUSABLE = (False, "revocation status unavailable", "this server's revoked list cannot be used")


def test_revoking_an_agent_stops_it_and_everyone_it_passed_a_part_on_to(world, run):
    guard = world.guard()
    assert guard.check(world.by_agent(), world.call).allowed
    assert guard.check(world.by_helper(), world.call).allowed
    code, said, _ = run("revoke", world.agent)
    assert code == 0 and f"Revoked: {world.agent}" in said and str(world.folder / LIST) in said
    # The same guard, with no restart.
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    assert verdict(guard.check(world.by_helper(), world.call)) == AGENT
    # A new guard, and one that finds the policy by itself.
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT
    # Another agent of the same company goes on working.
    other, other_signer = identity()
    held = world.give(world.company_signer, other)
    signed = other_signer.sign(world.intent, parent_credential=held)
    assert guard.check(signed, world.call).allowed
    # The command it prints takes it back.
    back = next(line for line in said.splitlines() if "To take it back: " in line)
    assert run(*shlex.split(back.partition(": ")[2])[1:])[0] == 0
    assert guard.check(world.by_agent(), world.call).allowed


def test_the_first_giver_and_the_last_receiver_can_be_revoked(world, run):
    guard = world.guard()
    assert run("revoke", world.helper)[0] == 0
    assert verdict(guard.check(world.by_helper(), world.call)) == AGENT
    assert guard.check(world.by_agent(), world.call).allowed
    assert run("revoke", world.company)[0] == 0
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


def test_revoking_a_grant_stops_what_was_made_from_it(world, run):
    guard = world.guard()
    second = world.give(world.company_signer, world.agent)
    code, said, _ = run("revoke", world.file("grant.json", world.grant))
    assert code == 0 and f"Revoked: the grant from {world.company} to {world.agent}" in said
    assert verdict(guard.check(world.by_agent(), world.call)) == GRANT
    assert verdict(guard.check(world.by_helper(), world.call)) == GRANT
    # Another grant to the same agent is not that grant.
    assert guard.check(world.by_agent(second), world.call).allowed
    assert run("revoke", "--undo", "grant.json")[0] == 0
    assert guard.check(world.by_agent(), world.call).allowed


def test_a_chain_file_means_its_last_grant(world, run):
    guard = world.guard()
    chain = grant_chain(world.grant, world.passed_on)
    code, said, _ = run("revoke", world.file("chain.json", chain))
    assert code == 0 and f"the grant from {world.agent} to {world.helper}" in said
    assert verdict(guard.check(world.by_helper(), world.call)) == GRANT
    assert guard.check(world.by_agent(), world.call).allowed


def test_a_grant_that_is_signed_again_as_it_was_stays_revoked(world, run):
    """Its own issuer can make a new proof for the same grant."""
    from vouch.crypto import data_integrity

    assert run("revoke", world.file("grant.json", world.grant))[0] == 0
    again = {k: v for k, v in world.grant.items() if k != "proof"}
    signer = world.company_signer
    again["proof"] = data_integrity.build_proof(
        again,
        signer._raw_priv,
        data_integrity.signer_verification_method(world.company),
        created=datetime.now(timezone.utc) - timedelta(seconds=5),
    )
    assert again["proof"] != world.grant["proof"]
    assert verdict(world.guard().check(world.by_agent(again), world.call)) == GRANT


def test_a_refused_call_works_after_it_is_taken_back(world, run):
    """The refusal does not use the credential up."""
    guard, signed = world.guard(), world.by_agent()
    assert run("revoke", world.agent)[0] == 0
    assert verdict(guard.check(signed, world.call)) == AGENT
    assert run("revoke", "--undo", world.agent)[0] == 0
    assert guard.check(signed, world.call).allowed
    assert guard.check(signed, world.call).reason == "credential already used"


# -- a list that cannot be used ----------------------------------------------------


def test_a_list_that_goes_missing_refuses_every_call(world, run, caplog):
    guard = world.guard()
    other, _ = identity()
    assert run("revoke", other)[0] == 0
    assert guard.check(world.by_agent(), world.call).allowed
    os.remove(LIST)
    for _ in range(3):
        refused = guard.check(world.by_agent(), world.call)
        assert verdict(refused) == UNUSABLE and "the revoked list is not there" in refused.note
    told = [
        r for r in caplog.records if r.name == "vouch.policy" and "is not there" in r.getMessage()
    ]
    assert len(told) == 1 and str(world.folder / LIST) in told[0].getMessage()
    # The policy names it, so a server does not start without it either.
    with pytest.raises(PolicyError, match="is not there"):
        world.guard()


def test_a_list_the_policy_does_not_name_counts_once_it_was_read(world):
    guard = world.guard()
    (world.folder / LIST).write_text('{"version": 1, "revoked": []}')
    os.chmod(LIST, 0o600)
    assert guard.check(world.by_agent(), world.call).allowed
    os.remove(LIST)
    assert verdict(guard.check(world.by_agent(), world.call)) == UNUSABLE


def test_a_list_is_checked_again_only_when_it_changed(world, run, monkeypatch):
    from vouch.policy import _revoked

    real, checked = _revoked._entries, []
    monkeypatch.setattr(_revoked, "_entries", lambda *a: checked.append(a) or real(*a))
    assert run("revoke", identity()[0])[0] == 0
    guard = world.guard()
    checked.clear()
    for _ in range(3):
        assert guard.check(world.by_agent(), world.call).allowed
    assert len(checked) <= 1
    assert run("revoke", world.agent)[0] == 0
    assert guard.check(world.by_agent(), world.call).reason == "credential revoked"


@posix
@pytest.mark.parametrize(
    "broken", ["text", "half", "unknown", "folder", "pipe", "open", "big", "link"]
)
def test_a_list_that_cannot_be_used_refuses_every_call_and_stops_a_start(
    world, run, broken, caplog
):
    guard = world.guard()
    assert run("revoke", identity()[0])[0] == 0
    good = Path(LIST).read_text()
    if broken in ("folder", "pipe", "link"):
        os.remove(LIST)
        {
            "folder": lambda: os.mkdir(LIST),
            "pipe": lambda: os.mkfifo(LIST),
            "link": lambda: os.symlink("nowhere", LIST),
        }[broken]()
    elif broken == "open":
        os.chmod(LIST, 0o666)
    else:
        entry = '{"version": 1, "revoked": [{"tool": "x"}]}'
        text = {"text": "x", "half": good[:-4], "unknown": entry, "big": good + " " * 2**20}
        Path(LIST).write_text(text[broken])
    caplog.clear()
    for _ in range(2):
        refused = guard.check(world.by_agent(), world.call)
        assert verdict(refused) == UNUSABLE and refused.note.startswith("revoked_list:/")
    # The log names the file, once.
    told = [r.getMessage() for r in caplog.records if r.name == "vouch.policy"]
    assert len(told) == 1 and told[0].startswith(str(world.folder / LIST))
    assert refused.note == f"revoked_list:{told[0]}"
    with pytest.raises(PolicyError):
        world.guard()
    # The command changes nothing in a list it does not understand.
    before = os.lstat(LIST)
    code, _, said = run("revoke", identity()[0])
    assert code == 1 and "Error" in said
    assert os.lstat(LIST).st_mtime_ns == before.st_mtime_ns


def test_a_policy_built_in_code_has_no_list_unless_it_names_one(world, run):
    document = json.loads(world.policy.read_text())
    assert run("revoke", world.agent)[0] == 0
    guard = world.guard(Policy.from_dict(document))
    assert guard.check(world.by_agent(), world.call).allowed
    named = Policy.from_dict({**document, "checks": {"revokedList": str(world.folder / LIST)}})
    assert verdict(world.guard(named).check(world.by_agent(), world.call)) == AGENT


def test_the_policy_may_put_the_list_somewhere_else(world, run):
    shared = world.folder / "shared"
    shared.mkdir()
    world.write_policy(revokedList="shared/ours.json")
    # It names a list, so there has to be one.
    with pytest.raises(PolicyError, match="is not there"):
        world.guard()
    # The command does not start an empty one by itself: the real one may have
    # gone missing. It prints the command that does.
    code, _, said = run("revoke", world.agent)
    assert code == 1 and f"start it: vouch revoke {world.agent} --new-list" in said
    assert not (shared / "ours.json").exists()
    assert "a server does not start with it on this computer" in run("policy", "check")[1]
    code, said, _ = run("revoke", "--new-list")
    assert code == 0 and str(shared / "ours.json") in said
    # Once more does no harm, and never empties it.
    assert run("revoke", world.helper)[0] == 0
    code, said, _ = run("revoke", "--new-list")
    assert code == 0 and "The list is there already" in said and "Start the server again" in said
    assert world.helper in run("revoke")[1]
    assert run("revoke", world.helper, "--new-list", "--undo")[0] == 1
    assert run("revoke", world.helper, "--undo")[0] == 0
    assert "does not start" not in run("policy", "check")[1]
    guard = world.guard()
    code, said, _ = run("revoke", world.agent)
    assert code == 0 and str(shared / "ours.json") in said and not Path(LIST).exists()
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


@posix
def test_a_linked_policy_uses_the_list_beside_the_real_file(world, run, tmp_path):
    elsewhere = tmp_path / "links"
    elsewhere.mkdir()
    (elsewhere / "vouch-policy.json").symlink_to(world.policy)
    guard = world.guard(load_policy(str(elsewhere / "vouch-policy.json")))
    assert run("revoke", world.agent, "--policy", str(elsewhere / "vouch-policy.json"))[0] == 0
    assert Path(LIST).exists() and not (elsewhere / LIST).exists()
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


def test_servers_come_to_share_a_list_with_one_command(world, run, tmp_path, caplog):
    """Whoever was stopped before stays stopped, at each of them."""
    shared, other = tmp_path / "shared", tmp_path / "second"
    shared.mkdir()
    other.mkdir()
    shutil.copy2(world.policy, other)
    second = ("--policy", str(other / "vouch-policy.json"))
    assert run("revoke", world.agent)[0] == 0
    assert run("revoke", world.helper, *second)[0] == 0
    code, said, note = run("revoke", "--list", str(shared), "--new-list")
    assert (code, note) == (0, "") and f"Made the list: {shared / LIST}" in said
    command = f"vouch revoke --list {shared / LIST} --policy ITS-POLICY.json"
    told = f"If another server uses {world.folder / LIST} too, run this with the name of its policy"
    assert f"{told}: {command}\n" in said
    assert f"took over one agent or grant from {world.folder / LIST}" in said
    assert "Start the server again" in said
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT
    assert "lets in" not in caplog.text
    code, said, _ = run("revoke", "--list", str(shared / LIST), *second)
    assert code == 0 and "The list is there already" in said and "took over one" in said
    see = shlex.join(["vouch", "revoke", *second])
    assert "It stops one agent or grant that this server let in until now" in said
    assert f"To see them: {see}\n" in said and "If another server uses" in said
    listing = run("revoke")[1]
    assert world.agent in listing and world.helper in listing
    # Again, from a folder of its own, changes nothing.
    before = (shared / LIST).read_text()
    code, said, _ = run("revoke", "--list", str(shared / LIST))
    assert code == 0 and "took over" not in said and (shared / LIST).read_text() == before
    assert "If another server uses" not in said
    # Words that do not go together.
    for words in ((world.agent,), ("--undo",), ("--refresh",)):
        code, _, note = run("revoke", *words, "--list", str(shared / LIST))
        assert code == 1 and "--list stands alone" in note


def test_a_shared_list_that_went_missing_is_never_made_again(world, run, tmp_path):
    """A disk that is not there, and a script that says --list each time."""
    shared = tmp_path / "shared"
    shared.mkdir()
    assert run("revoke", world.agent)[0] == 0
    assert run("revoke", "--list", str(shared), "--new-list")[0] == 0
    Path(LIST).unlink()
    guard = world.guard()
    (shared / LIST).rename(tmp_path / "away.json")
    for word in (str(shared), str(shared / LIST)):
        code, said, note = run("revoke", "--list", word)
        assert code == 1 and said == "" and "put it back" in note
        assert f"the revoked list of {world.policy}" in note
    # A server that is only now to use it, in the folder it is in or without one.
    third = tmp_path / "third"
    third.mkdir()
    (third / "vouch-policy.json").write_text('{"version": 1}')
    (third / "vouch-policy.json").chmod(0o600)
    named = ("--policy", str(third / "vouch-policy.json"))
    before = (third / "vouch-policy.json").read_text()
    for word in (str(shared), f"{tmp_path}/none/"):
        code, said, note = run("revoke", "--list", word, *named)
        assert code == 1 and said == "" and "went missing and other servers use it" in note
        assert f"start it: vouch revoke --list {word} --new-list {' '.join(named)}" in note
    assert (third / "vouch-policy.json").read_text() == before
    assert not (tmp_path / "none").exists()
    assert not (shared / LIST).exists()
    assert verdict(guard.check(world.by_agent(), world.call)) == UNUSABLE
    (tmp_path / "away.json").rename(shared / LIST)
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


def test_a_server_that_lost_the_list_it_shared_is_told(world, run, tmp_path):
    """Another server reads the list next to this one's policy, and this one
    is put there again from a repository that has neither list nor line."""
    text = world.policy.read_text()
    assert "This made a new revoked list" in run("revoke", world.agent)[1]
    other = tmp_path / "second"
    other.mkdir()
    named = ("--policy", str(other / "vouch-policy.json"))
    shutil.copy2(world.policy, other)
    (other / "vouch-policy.json").write_text(text)
    assert run("revoke", "--list", str(world.folder / LIST), *named)[0] == 0
    Path(LIST).unlink()
    world.policy.write_text(text)
    _revoked._SEEN.clear()  # a new command knows nothing of it
    for word in (LIST, ".", str(world.folder / LIST)):
        code, said, note = run("revoke", "--list", word)
        assert code == 1 and said == "" and "put it back" in note, word
    assert not Path(LIST).exists() and world.policy.read_text() == text
    code, said, _ = run("revoke", world.helper)
    assert code == 0 and f"This made a new revoked list, {Path(LIST).resolve()}" in said
    assert (
        "keep using it instead (this entry moves into it): vouch revoke --list OLD-LIST.json"
        in said
    )
    assert "This made a new revoked list" not in run("revoke", world.company)[1]


def test_who_is_let_in_after_a_move_stays_let_in(world, run, tmp_path, caplog):
    shared = tmp_path / LIST
    assert run("revoke", world.agent)[0] == 0
    assert run("revoke", "--list", str(shared), "--new-list")[0] == 0
    code, said, note = run("revoke", "--undo", world.agent)
    assert (code, note) == (0, "") and f"Taken off {world.folder / LIST} too" in said
    guard = world.guard()
    assert caplog.text == ""
    for words in (("--list", str(shared)), ("--new-list",), (world.helper, "--new-list")):
        code, said, note = run("revoke", *words)
        assert (code, note) == (0, "") and "took over" not in said, words
        assert guard.check(world.by_agent(), world.call).allowed
    # Another server took it off the shared list: here it is on the old one still.
    old = {"version": 1, "revoked": [{"did": world.agent}]}
    Path(LIST).write_text(json.dumps(old))
    world.guard()
    assert "To let one in for good: vouch revoke --undo DID" in caplog.text
    # Asking for the list that counts already takes nothing over, and says so.
    code, said, note = run("revoke", "--list", str(shared))
    assert code == 0 and "took over" not in said and "stops one agent" in note
    code, said, note = run("revoke", "--undo", world.agent)
    assert code == 0 and "Not on the list" in note and f"Taken off {world.folder / LIST}" in said
    # The one that was just stopped is no longer one that is let in.
    Path(LIST).write_text(json.dumps(old))
    code, said, note = run("revoke", world.agent)
    assert (code, note) == (0, "") and "Revoked" in said
    # What a new list takes over is said here too.
    Path(LIST).write_text(json.dumps({"version": 1, "revoked": [{"did": world.company}]}))
    code, said, note = run("revoke", world.agent, "--new-list")
    assert code == 0 and "Already revoked" in said
    assert f"took over one agent or grant from {world.folder / LIST}" in said


def test_a_move_says_what_else_has_to_change(world, run, tmp_path):
    shared = tmp_path / "shared lists"
    shared.mkdir()
    code, said, _ = run("revoke", "--list", str(shared), "--new-list")
    assert code == 0 and f"Changed {world.policy}: checks.revokedList" in said
    assert "If another server uses" not in said  # there was no list yet
    assert "A release without it lets in everybody on this list" in said
    assert f"-v '{shared}:{shared}:ro'" in said
    said = run("revoke", "--list", str(shared))[1]
    assert "Changed" not in said


def test_a_list_in_the_servers_folder_goes_where_the_folder_goes(world, run, tmp_path):
    """Into a container, for example."""
    shared = tmp_path / LIST
    assert run("revoke", world.agent)[0] == 0
    assert run("revoke", "--list", str(shared), "--new-list")[0] == 0
    code, said, _ = run("revoke", "--list", LIST)
    assert code == 0 and "-v " not in said
    assert load_policy(str(world.policy)).checks.revoked_list == LIST
    moved = tmp_path / "policy"
    world.folder.rename(moved)
    guard = world.guard(load_policy(str(moved / "vouch-policy.json")))
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


def test_list_takes_a_file_a_folder_or_nothing(world, run, tmp_path):
    assert run("revoke", world.agent)[0] == 0
    # What most people type to see the list.
    code, said, _ = run("revoke", "--list")
    assert code == 0 and world.agent in said and said == run("revoke")[1]
    for word in (world.helper, "https://agent.example.com"):
        code, said, note = run("revoke", "--list", word)
        assert code == 1 and said == "" and f"vouch revoke {word}" in note
    # A folder that is not there yet is made for a new list.
    code, said, _ = run("revoke", "--list", f"{tmp_path}/new/one/", "--new-list")
    assert code == 0 and f"Made the list: {tmp_path}/new/one/{LIST}" in said
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT


@posix
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere")
def test_a_folder_that_this_user_may_not_write(world, run, tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o500)
    new = ("--list", str(shared), "--new-list")
    code, _, note = run("revoke", *new)
    assert code == 1 and f"cannot change {shared}: Permission denied" in note
    # The folder may be one like /etc: it is never given to this user.
    assert ".tmp" not in note and "chown" not in note
    assert f'sudo install -d -o "$(id -u)" {shared}/vouch' in note
    assert f"Then: vouch revoke --list {shared}/vouch/{LIST} --new-list" in note
    # One that is not there and cannot be made.
    code, _, note = run("revoke", "--list", f"{shared}/ours/", "--new-list")
    assert code == 1 and f'sudo install -d -o "$(id -u)" {shared}/ours' in note
    assert f"--list {shared}/ours/{LIST} --new-list" in note
    # A list that somebody else keeps there: their folder is no use to this one.
    shared.chmod(0o700)
    (shared / LIST).write_text('{"version": 1, "revoked": []}')
    shared.chmod(0o500)
    assert run("revoke", world.agent)[0] == 0
    code, _, note = run("revoke", "--list", str(shared))
    assert code == 1 and "sudo" not in note
    # A folder that is there already is somebody's, whatever is in it.
    shared.chmod(0o700)
    (shared / LIST).unlink()
    (shared / "vouch").mkdir()
    shared.chmod(0o500)
    code, _, note = run("revoke", "--list", str(shared), "--new-list")
    assert code == 1 and "Permission denied" in note and "sudo" not in note
    # One that this user may not look into is not called empty.
    shared.chmod(0)
    for more in ((), ("--new-list",)):
        code, _, note = run("revoke", "--list", f"{shared}/deep/{LIST}", *more)
        assert code == 1 and "Permission denied" in note
        assert "there is no file" not in note and "sudo" not in note
    shared.chmod(0o700)
    # The policy that would name the list is not this user's either.
    (shared / "vouch").rmdir()
    shared.chmod(0o500)
    world.folder.chmod(0o500)
    code, _, note = run("revoke", "--list", str(shared), "--new-list")
    world.folder.chmod(0o700)
    shared.chmod(0o700)
    assert code == 1 and "sudo" not in note


@posix
def test_who_should_run_it_when_a_folder_is_somebody_elses(world, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 54321)
    (tmp_path / "vouch").mkdir()
    for args in ({"list": None, "new_list": False}, {"list": f"{tmp_path}/", "new_list": True}):
        args = argparse.Namespace(policy=None, **args)
        cli._say_who_may_write(args, str(world.policy), str(tmp_path))
        said = capsys.readouterr().err
        assert "Run this command as the user it belongs to" in said and "sudo" not in said


@posix
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere")
def test_a_list_that_the_policy_names_already(world, run, tmp_path):
    """The policy came with its line from a repository, to a new machine."""
    there = tmp_path / "srv"
    listed = there / "vouch" / LIST
    text = json.loads(world.policy.read_text())
    world.policy.write_text(json.dumps({**text, "checks": {"revokedList": str(listed)}}))
    there.mkdir(mode=0o500)
    for words in ((), (world.agent,)):
        code, _, note = run("revoke", *words, "--new-list")
        assert code == 1 and f'sudo install -d -o "$(id -u)" {listed.parent}\n' in note
        assert f"Then: {shlex.join(['vouch', 'revoke', *words, '--new-list'])}\n" in note
    there.chmod(0o700)
    listed.parent.mkdir()
    there.chmod(0o500)
    assert run("revoke", world.agent, "--new-list")[0] == 0
    there.chmod(0o700)
    # A folder that is there is somebody's, and the policy names no other.
    listed.unlink()
    listed.parent.chmod(0o500)
    code, _, note = run("revoke", "--new-list")
    listed.parent.chmod(0o700)
    assert code == 1 and "Permission denied" in note and "sudo" not in note


@posix
def test_a_policy_and_a_folder_of_two_users(world, tmp_path, monkeypatch, capsys):
    """Neither of them can run it: root takes no policy from another user."""
    mine = os.stat
    owners = {str(world.policy): 501, str(tmp_path): 0}

    def stat(path, *more, **options):
        found = mine(path, *more, **options)
        if str(path) not in owners:
            return found
        return os.stat_result([*found[:4], owners[str(path)], *found[5:]])

    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    args = argparse.Namespace(policy=None, list=None, new_list=False, what=world.agent)
    cli._say_who_may_write(args, str(world.policy), str(tmp_path))
    said = capsys.readouterr().err
    assert "belongs to somebody else than" in said and "One user has to own both, or root" in said


def test_a_policy_that_the_shell_names_comes_first_and_is_named(world, run, tmp_path, monkeypatch):
    other = tmp_path / "second"
    other.mkdir()
    shutil.copy2(world.policy, other)
    assert run("revoke", world.helper)[0] == 0
    monkeypatch.setenv("VOUCH_POLICY", str(world.policy))
    code, said, note = run("revoke", "--list", str(tmp_path / LIST), "--new-list")
    command = f"vouch revoke --list {tmp_path / LIST} --policy"
    assert code == 0 and note == "" and f"{command} ITS-POLICY.json\n" in said
    monkeypatch.chdir(other)
    code, said, note = run("revoke", "--list", str(tmp_path / LIST))
    assert f"this is for the server of {world.policy}, which VOUCH_POLICY names" in note
    assert "add --policy vouch-policy.json" in note and f"{world.policy} reads it already" in said
    assert "revokedList" not in (other / "vouch-policy.json").read_text()
    code, said, note = run(*shlex.split(command)[1:], "vouch-policy.json")
    assert code == 0 and note == ""
    assert load_policy("vouch-policy.json", env={}).checks.revoked_list == str(tmp_path / LIST)


@posix
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may read anything")
def test_a_policy_in_a_folder_that_this_user_may_not_open(world, run, tmp_path, monkeypatch):
    world.folder.chmod(0)
    try:
        for named in ({}, {"VOUCH_POLICY": str(world.policy)}):
            for name, value in named.items():
                monkeypatch.setenv(name, value)
            policy = () if named else ("--policy", str(world.policy))
            for words in ((), (world.agent,), ("--list", str(tmp_path / "shared") + "/")):
                code, _, note = run("revoke", *words, "--new-list", *policy)
                assert code == 1 and "Permission denied" in note
                assert "Run this command as the user it belongs to" in note and "sudo" not in note
    finally:
        world.folder.chmod(0o700)


def test_a_server_goes_on_when_the_folder_it_was_started_in_is_removed(
    world, tmp_path, monkeypatch
):
    """The policy's folder is the one that counts."""
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    policy = load_policy(str(world.policy))
    gone.rmdir()
    listed = _revoked.RevokedList.of(policy)
    assert listed is not None and listed.path == str(world.folder / LIST)
    assert verdict(world.guard(policy).check(world.by_agent(), world.call))[0]
    # A policy that was built in code, too, when it names the whole path.
    named = Policy.from_dict({"version": 1, "checks": {"revokedList": str(world.folder / LIST)}})
    assert _revoked.RevokedList.of(named).path == str(world.folder / LIST)


def test_a_full_disk_is_named_by_the_file_that_did_not_fit(world, run, monkeypatch):
    def full(_fd):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(os, "fsync", full)
    code, _, note = run("revoke", world.agent)
    assert code == 1 and f"cannot change {world.folder / LIST}: No space left" in note
    assert sorted(entry.name for entry in world.folder.iterdir()) == ["vouch-policy.json"]


def test_a_link_that_leads_to_another_link(world, run, tmp_path):
    """A container has to find what the first one names."""
    data = tmp_path / "data"
    (data / "v1").mkdir(parents=True)
    (data / "now").symlink_to("v1")
    (world.folder / "shared").symlink_to(data / "now")
    code, said, _ = run("revoke", "--list", "shared/", "--new-list")
    own = world.folder
    assert code == 0 and f"-v {data}/now:{data}/now:ro -v {own}:{own}:ro -e VOUCH_POLICY=" in said


def test_a_folder_that_each_release_links_to(world, run, tmp_path, monkeypatch):
    """releases/5/shared leads to one folder for all, and release 5 is deleted."""
    shared = tmp_path / "shared"
    shared.mkdir()
    for release in ("5", "6"):
        folder = tmp_path / "releases" / release
        folder.mkdir(parents=True)
        shutil.copy2(world.policy, folder)
        (folder / "shared").symlink_to("../../shared")
    (tmp_path / "current").symlink_to("releases/5")
    for start in (tmp_path / "releases" / "5", tmp_path / "current"):
        monkeypatch.chdir(start)
        for word in ("shared/", f"{tmp_path}/current/shared/{LIST}"):
            shutil.copy2(world.policy, start)
            (shared / LIST).unlink(missing_ok=True)
            code, said, _ = run("revoke", "--list", word, "--new-list")
            policy = tmp_path / "releases" / "5" / "vouch-policy.json"
            mounts = f"-v {shared}:{shared}:ro -v {policy.parent}:{policy.parent}:ro"
            assert code == 0 and f": {mounts} -e VOUCH_POLICY={policy}\n" in said
            assert load_policy(str(policy)).checks.revoked_list == f"shared/{LIST}"
    assert run("revoke", world.agent)[0] == 0
    six = tmp_path / "releases" / "6" / "vouch-policy.json"
    shutil.copy2(policy, six)
    guard = world.guard(load_policy(str(six)))
    monkeypatch.chdir(tmp_path)
    shutil.rmtree(tmp_path / "releases" / "5")
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


@posix
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere")
def test_undo_says_what_it_did_when_the_old_list_cannot_be_changed(world, run, tmp_path):
    assert run("revoke", world.agent)[0] == 0
    assert run("revoke", "--list", str(tmp_path / LIST), "--new-list")[0] == 0
    world.folder.chmod(0o500)
    try:
        code, said, _ = run("revoke", "--undo", world.agent)
    finally:
        world.folder.chmod(0o700)
    assert code == 0 and "No longer revoked" in said and "Taken off" in said
    assert f"Taken off {world.folder / LIST} too" not in said


def test_every_command_it_prints_is_for_the_same_server(world, run, tmp_path, monkeypatch):
    """From another folder, with --policy."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    named = ("--policy", str(world.policy))
    said = [run("revoke", *words, *named) for words in ((), ("--list", world.agent), ("--undo",))]
    said.append(run("revoke", world.agent, *named))
    Path(world.folder, LIST).unlink()
    said.append(run("revoke", world.agent, *named))
    printed = re.findall(r"vouch revoke [^\n]*", "\n".join(out + err for _, out, err in said))
    assert len(printed) >= 5 and all(str(world.policy) in line for line in printed), printed


def test_a_policy_to_change_by_hand_goes_on_reading_its_own_list(world, run, tmp_path):
    pytest.importorskip("yaml")
    policy = world.folder / "vouch-policy.yaml"
    policy.write_text("version: 1\nchecks: {chain: auto}\n")
    policy.chmod(0o600)
    named = ("--policy", str(policy))
    listed = {"version": 1, "revoked": [{"did": world.agent}]}
    (tmp_path / LIST).write_text(json.dumps(listed))
    code, said, note = run("revoke", "--list", str(tmp_path / LIST), *named)
    assert code == 1 and "It stops" not in said and "Changed" not in said
    assert f"Until then this server reads {world.folder / LIST}" in note


@pytest.mark.parametrize("yaml", [False, True])
def test_the_policy_keeps_its_look_when_its_list_moves(world, run, tmp_path, yaml):
    if yaml:
        pytest.importorskip("yaml")
        text = "# ours\nversion: 1\ntarget: files\nchecks:\n  revokedList: a b.json  # here\n"
        world.policy = world.folder / "vouch-policy.yaml"
    else:
        text = '{"version": 1, "target": "files",\n  "checks": {"revokedList":"a b.json"}}\n'
    world.policy.write_text(text)
    world.policy.chmod(0o600)
    named = ("--policy", str(world.policy))
    assert run("revoke", "--new-list", *named)[0] == 0
    there = tmp_path / "it's \\ here.json"
    assert run("revoke", "--list", str(there), "--new-list", *named)[0] == 0
    old = "a b.json" if yaml else '"a b.json"'
    assert world.policy.read_text() == text.replace(old, json.dumps(str(there)))
    assert load_policy(str(world.policy)).checks.revoked_list == str(there)


def test_a_list_that_no_longer_counts_is_never_left_behind_unsaid(world, run, tmp_path, caplog):
    """Its policy was changed by hand to name another list."""
    assert run("revoke", world.agent)[0] == 0
    shared = tmp_path / "shared.json"
    shared.write_text('{"version": 1, "revoked": []}')
    world.write_policy(revokedList=str(shared))
    guard = world.guard()
    line = f"{world.folder / LIST} stops one agent or grant that this server lets in"
    assert line in caplog.text and "vouch revoke --new-list" in caplog.text
    assert guard.check(world.by_agent(), world.call).allowed
    assert line in run("revoke", world.company)[2]
    assert run("revoke", "--undo", world.company)[0] == 0
    code, said, _ = run("revoke", "--new-list")
    assert code == 0 and "took over one agent or grant" in said
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    caplog.clear()
    world.guard()
    assert caplog.text == ""
    # The same when the new list was not there yet.
    shared.unlink()
    _revoked._SEEN.clear()
    assert run("revoke", world.helper, "--new-list")[0] == 0
    assert {e["did"] for e in json.loads(shared.read_text())["revoked"]} == {
        world.agent,
        world.helper,
    }


def test_a_grant_from_a_stranger_is_not_the_one_to_stop(world, run):
    """Anyone can sign a grant that names the agent, and hand it over."""
    guard = world.guard()
    _, stranger = identity()
    made_up = world.give(stranger, world.agent)
    code, _, note = run("revoke", world.file("grant.json", made_up))
    assert code == 0 and f"takes no grant from {stranger.did}" in note
    assert f"To stop the agent: vouch revoke {world.agent}" in note
    assert guard.check(world.by_agent(), world.call).allowed
    # A file with the whole chain: the giver that counts is the first one.
    chain = world.file("chain.json", [made_up, world.passed_on])
    note = run("revoke", chain)[2]
    assert note == "" or f"takes no grant from {stranger.did}" in note
    assert run("revoke", "--undo", chain)[0] == 0
    # Something else in the place of the first giver: nothing is known of them.
    for odd in (1, {"credentialSubject": "x", "issuer": stranger.did}):
        assert run("revoke", world.file("odd.json", [odd, world.passed_on]))[0] in (0, 1)
        run("revoke", "--undo", world.file("passed.json", world.passed_on))
    # One that was passed on comes from the agent, whom the policy does not name.
    code, _, note = run("revoke", world.file("passed.json", world.passed_on))
    assert (code, note) == (0, "")
    assert verdict(guard.check(world.by_helper(), world.call)) == GRANT


def test_whom_a_server_takes_grants_from_is_what_its_guard_says(world, run):
    """Without roots it is the issuers, and those whose keys are pinned. With
    roots it is they alone."""
    document = json.loads(world.policy.read_text())
    grant = world.file("grant.json", world.grant)
    pinned = {world.company: {"ed25519": world.company_signer.get_public_key_multikey()}}
    for trust, taken in (
        ({"issuers": [world.agent], "keys": pinned}, True),
        ({"issuers": [world.agent, world.company]}, True),
        ({"roots": [world.helper], "issuers": [world.company]}, False),
        ({"allowAnyIssuer": True}, False),
        ({"allowAnyIssuer": True, "roots": [world.company]}, True),
    ):
        world.write_policy()
        world.policy.write_text(json.dumps({**document, "trust": trust}))
        _revoked._SEEN.clear()
        assert world.guard().check(world.by_agent(), world.call).allowed is taken, trust
        code, _, note = run("revoke", grant)
        assert code == 0 and ("takes no grant" in note) is not taken, trust
        assert run("revoke", "--undo", grant)[0] == 0


@posix
def test_a_list_that_is_a_link_to_nowhere(world, run, tmp_path):
    world.write_policy(revokedList=LIST)
    Path(LIST).symlink_to(tmp_path / "gone.json")
    for words in ((world.agent,), (world.agent, "--new-list"), ("--new-list",), ()):
        code, _, note = run("revoke", *words)
        assert code == 1 and "leads nowhere" in note and "start it" not in note, words
    assert not (tmp_path / "gone.json").exists()


def test_letting_an_agent_in_never_ends_in_stopping_it(world, run):
    world.write_policy(revokedList="ours.json")
    code, _, note = run("revoke", "--undo", world.agent)
    assert code == 1 and "start it: vouch revoke --new-list" in note and world.agent not in note


def test_a_new_list_may_start_with_an_agent(world, run):
    world.write_policy(revokedList="ours.json")
    assert run("revoke", world.agent, "--new-list")[0] == 0
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT


@posix
def test_a_link_to_another_folder_lets_nobody_in_again(world, run, tmp_path):
    """Release folders behind a link: the new one has the policy, and no list."""
    old, new, current = tmp_path / "1", tmp_path / "2", tmp_path / "current"
    for folder in (old, new):
        folder.mkdir()
        shutil.copy2(world.policy, folder)
    current.symlink_to(old)
    policy = str(current / "vouch-policy.json")
    guard = world.guard(load_policy(policy))
    assert run("revoke", world.agent, "--policy", policy)[0] == 0
    ask = {"policy": policy, "replay_store": False}
    assert vouch.verify(world.by_agent(), **ask).reason == "revoked_here:agent"
    current.unlink()
    current.symlink_to(new)
    assert verdict(guard.check(world.by_agent(), world.call)) == UNUSABLE
    assert vouch.verify(world.by_agent(), **ask).reason == "revoked_list_unavailable"


def test_a_program_may_go_to_another_folder(world, run, tmp_path):
    policy = load_policy("vouch-policy.json")
    assert run("revoke", world.agent)[0] == 0
    os.chdir(tmp_path)
    assert verdict(world.guard(policy).check(world.by_agent(), world.call)) == AGENT


@posix
def test_a_file_that_is_mounted_by_itself(world, run, tmp_path, monkeypatch, caplog):
    """A container that has the policy file and not its folder never sees a
    change, and a change made inside it is lost with it."""
    mounts = tmp_path / "mountinfo"
    monkeypatch.setattr(_revoked, "_MOUNTS", str(mounts))
    line = "36 35 98:0 /a {} rw,noatime master:1 - ext4 /dev/sda1 rw\n"
    mounts.write_text(line.format("/") + line.format(world.folder) + "junk\n\n")
    world.guard()
    assert "mounted by itself" not in caplog.text
    mounts.write_text(line.format(world.policy))
    world.guard()
    assert f"{world.policy} is mounted by itself" in caplog.text
    # Also when the policy names the list, which the container cannot have.
    world.write_policy(revokedList=LIST)
    caplog.clear()
    with pytest.raises(PolicyError, match="is not there"):
        world.guard()
    assert f"{world.policy} is mounted by itself" in caplog.text
    world.write_policy()
    code, _, said = run("revoke", world.agent)
    assert code == 1 and "would be lost with this container" in said
    assert not Path(LIST).exists() and "checks" not in json.loads(world.policy.read_text())
    # A list with a place of its own is not beside the policy.
    lists = world.folder / "our lists"
    lists.mkdir()
    world.write_policy(revokedList=str(lists / LIST))
    assert run("revoke", world.agent, "--new-list")[0] == 0
    mounts.write_text(line.format(str(lists / LIST).replace(" ", "\\040")))
    assert "would be lost" in run("revoke", world.helper)[2]


def test_a_company_at_a_domain_can_take_its_grant_back(world, run, monkeypatch):
    """Its key is pinned in the policy, or saved on its own computer: nothing
    is fetched for it."""
    keys = vouch.generate_identity("yourcompany.com")
    company = vouch.Signer.from_keypair(keys)
    grant = world.file("theirs.json", world.give(company, world.agent))
    assert "could not be confirmed" in run("revoke", grant)[2]
    document = json.loads(world.policy.read_text())
    pin = company.get_public_key_multikey()
    document["trust"] = {"roots": [company.did], "keys": {company.did: pin}}
    document["network"] = {"didResolution": False}
    world.policy.write_text(json.dumps(document))
    guard = world.guard()
    signed = json.loads(Path(grant).read_text())
    assert guard.check(world.by_agent(signed), world.call).allowed
    code, said, _ = run("revoke", grant)
    assert code == 0 and f"To stop the agent: vouch revoke {world.agent}" in said
    assert verdict(guard.check(world.by_agent(signed), world.call)) == GRANT
    # A pinned key that is not the one that signed it says no.
    other = vouch.Signer.from_keypair(vouch.generate_identity("yourcompany.com"))
    forged = world.file("forged.json", world.give(other, world.agent))
    assert "could not be confirmed" in run("revoke", forged)[2]
    # On the company's own computer the saved key does.
    del document["trust"]["keys"]
    world.policy.write_text(json.dumps(document))
    KeyManager().save_identity(keys)
    assert run("revoke", world.file("mine.json", world.give(company, world.helper)))[0] == 0
    # So does the post-quantum key saved with it.
    monkeypatch.setenv("VOUCH_DID", keys.did)
    reset_default_signer()
    intent = {"action": "read", "resource": "reports", "delegatee": world.helper}
    both = resolve_signer().sign_hybrid(intent, valid_seconds=600)
    reset_default_signer()
    assert len(both["proof"]) == 2
    assert run("revoke", world.file("both.json", both))[0] == 0


# -- the command -------------------------------------------------------------------


def test_a_mistyped_file_name_is_not_an_agent(world, run):
    for typed in ("grant.txt", "grant.jsonl", "grant.JSON", "my.grant", "agent.example.com"):
        code, said, note = run("revoke", typed)
        assert code == 1 and said == "" and f"there is no file {typed}" in note
        assert f"vouch revoke did:web:{typed.lower()}" in note
    assert not Path(LIST).exists()
    assert run("revoke", "https://agent.example.com/")[0] == 0


def test_the_policy_of_this_computer_s_signer_counts_when_it_is_named(world, run, monkeypatch):
    own = Path(os.environ["VOUCH_DIR"]) / "policy.json"
    own.parent.mkdir(exist_ok=True)
    shutil.copy2(world.policy, own)
    world.policy.unlink()
    code, _, said = run("revoke", world.agent)
    command = f"vouch revoke {world.agent} --policy {own}"
    assert code == 1 and command in said and not (own.parent / LIST).exists()
    assert run(*command.split()[1:])[0] == 0
    monkeypatch.setenv("VOUCH_POLICY", str(own))
    assert run("revoke", world.helper)[0] == 0
    assert len(json.loads((own.parent / LIST).read_text())["revoked"]) == 2


def test_the_policy_names_the_list_from_the_first_revoke_on(world, run):
    before = json.loads(world.policy.read_text())
    assert run("revoke", world.agent)[0] == 0
    after = json.loads(world.policy.read_text())
    assert after.pop("checks") == {"revokedList": LIST} and after == before
    text = world.policy.read_text()
    assert run("revoke", world.helper)[0] == 0
    assert world.policy.read_text() == text


def test_a_yaml_policy_keeps_its_comments(world, run):
    pytest.importorskip("yaml")
    world.policy.unlink()
    text = (
        "version: 1  # ours\ntarget: files\ntrust:\n  roots:\n    - " + world.company + "\n"
        "checks:\n  # keep this on\n  revocation: true\nrules:\n  - did: '*'\n    allow:\n"
        "      - {action: read, resource: 'reports/**'}\n"
    )
    path = world.folder / "vouch-policy.yaml"
    path.write_text(text)
    path.chmod(0o600)
    assert run("revoke", world.agent)[0] == 0
    added = [x for x in path.read_text().splitlines() if x not in text.splitlines()]
    assert added == [f'  revokedList: "{LIST}"']
    guard = world.guard(load_policy(str(path)))
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT


def test_a_changed_copy_of_a_grant_is_not_taken_for_the_grant(world, run):
    """The agent that is asked for its grant could hand over a changed one, and
    the real one would go on working."""
    copied = copy.deepcopy(world.grant)
    copied["credentialSubject"]["intent"]["resource"] = "reports/other"
    code, out, said = run("revoke", world.file("grant.json", copied))
    assert code == 1 and "nothing was revoked" in said and out == ""
    assert f"vouch revoke {world.agent}" in said
    assert not Path(LIST).exists()


@pytest.mark.parametrize(
    "name", ["did:web:x\x1b[2K\rNothing to do.\x1b[8m", "did:web:x`id`", 5, None]
)
def test_an_odd_name_in_a_file_is_not_printed(world, run, name):
    """It could wipe the error, or be a command someone pastes."""
    call = {**world.by_agent(), "issuer": name}
    given = json.loads(json.dumps(world.grant))
    given["credentialSubject"]["intent"]["delegatee"] = name
    undone = run("revoke", world.file("changed.json", given), "--undo")
    assert not {"\x1b", "\r"} & set(undone[1] + undone[2]), undone
    for file, value in (("call.json", call), ("changed.json", given)):
        code, out, said = run("revoke", world.file(file, value))
        assert code == 1 and said and "Traceback" not in said
        assert not {"\x1b", "\r", "`"} & set(out + said)
    assert not Path(LIST).exists()


def test_a_grant_with_an_odd_proof_is_refused_in_words(world, run):
    given = json.loads(json.dumps(world.grant))
    given["proof"]["cryptosuite"] = ["eddsa-jcs-2022"]
    code, _, said = run("revoke", world.file("changed.json", given))
    assert code == 1 and "nothing was revoked" in said and world.agent in said


def test_a_validator_that_was_revoked_vouches_for_nobody(world, run):
    from vouch.credential import build_session_voucher, sign_session_voucher

    names = [identity() for _ in range(2)]
    document = json.loads(world.policy.read_text())
    document["heartbeat"] = {"trustedValidators": [did for did, _ in names]}
    document["freshness"] = {"tiers": {"critical": {"requireSession": True}}}
    document["rules"][0]["allow"][0]["tier"] = "critical"
    world.policy.write_text(json.dumps(document))
    guard = world.guard()

    def says(which):
        did, signer = names[which]
        voucher = build_session_voucher(
            subject_did=world.agent,
            validator_dids=[did],
            decay_lambda=0.0001,
            initial_trust=1.0,
            max_ttl_seconds=600,
            scope=["agent_actions"],
            valid_seconds=600,
        )
        voucher = sign_session_voucher(voucher, signer)
        call = Call("read", "reports/q3", session_voucher=voucher)
        return guard.check(world.by_agent(), call)

    assert says(0).allowed and says(1).allowed
    assert run("revoke", names[0][0])[0] == 0
    assert says(0).reason == "no live session" and says(1).allowed
    assert run("revoke", names[0][0], "--undo")[0] == 0
    assert says(0).allowed


def test_a_call_a_word_or_a_missing_file_is_not_a_grant(world, run):
    code, _, said = run("revoke", world.file("call.json", world.by_agent()))
    assert code == 1 and f"vouch revoke {world.agent}" in said
    for typed in ("not a did", "did:key:", "missing.json", "vouch-policy.json", ""):
        code, _, said = run("revoke", typed)
        assert code == 1 and said, typed
    assert not Path(LIST).exists()
    assert "checks" not in json.loads(world.policy.read_text())


def test_a_grant_that_ended_needs_no_entry(world, run, monkeypatch):
    start = datetime.now(timezone.utc) - timedelta(hours=2)
    intent = {"action": "read", "resource": "reports", "delegatee": world.agent}
    old = world.company_signer.sign(intent, valid_from=start, valid_seconds=600)
    code, said, _ = run("revoke", world.file("old.json", old))
    assert code == 0 and "Nothing to do" in said and not Path(LIST).exists()
    # One that ended a moment ago may still be taken: a server's clock may be
    # a little behind (credential.clockSkew).
    start = datetime.now(timezone.utc) - timedelta(seconds=610)
    late = world.company_signer.sign(intent, valid_from=start, valid_seconds=600)
    code, said, _ = run("revoke", world.file("late.json", late))
    assert code == 0 and "Revoked" in said and Path(LIST).exists()


def test_the_list_says_who_and_since_when(world, run):
    assert "Nothing is revoked" in run("revoke")[1]
    run("revoke", world.agent)
    run("revoke", world.file("grant.json", world.passed_on))
    code, said, _ = run("revoke")
    assert (
        code == 0
        and world.agent in said
        and f"a grant from {world.agent} to {world.helper}" in said
    )
    digest = next(line.split()[0] for line in said.splitlines() if "(a grant from" in line)
    assert run("revoke", "--undo", digest)[0] == 0
    assert digest not in run("revoke")[1]
    code, _, said = run("revoke", "--undo", world.company)
    assert code == 1 and "Not on the list" in said


def test_an_agent_already_on_the_list_is_not_added_twice(world, run):
    run("revoke", "did:web:Partner.example")
    code, said, _ = run("revoke", "https://partner.example")
    assert code == 0 and "Already revoked" in said
    assert len(json.loads(Path(LIST).read_text())["revoked"]) == 1
    assert run("revoke", "--undo", "did:web:partner.example#key-1")[0] == 0
    assert json.loads(Path(LIST).read_text())["revoked"] == []


@posix
def test_the_list_belongs_to_whoever_owns_the_policy(world, run):
    os.chmod(world.policy, 0o640)
    run("revoke", world.agent)
    held = os.stat(LIST)
    assert stat.S_IMODE(held.st_mode) == 0o640 and held.st_uid == os.stat(world.policy).st_uid


def test_without_a_server_policy_the_command_says_where_to_run_it(world, run, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    os.chdir(empty)
    code, _, said = run("revoke", world.agent)
    assert code == 1 and "folder that holds the server's vouch-policy.json" in said
    assert os.listdir(empty) == []


def test_two_at_the_same_moment_both_count(world):
    agents = [identity()[0] for _ in range(8)]
    failed = []

    def one(did):
        try:
            _revoked.change(str(world.policy), {"did": did})
        except Exception as e:  # noqa: BLE001 - reported below
            failed.append(e)

    threads = [threading.Thread(target=one, args=(did,)) for did in agents]
    [t.start() for t in threads]
    [t.join() for t in threads]
    held = json.loads(Path(LIST).read_text())["revoked"]
    assert not failed and sorted(e["did"] for e in held) == sorted(agents)
    assert load_policy(str(world.policy)).checks.revoked_list == LIST


def test_a_full_list_drops_the_grants_that_ended_and_then_says_so(world, monkeypatch):
    digests = ["uEi" + f"{n:044d}" for n in range(3)]
    past = "2026-01-01T00:00:00Z"
    entries = [{"grant": d, "until": past, "at": past} for d in digests]
    monkeypatch.setattr(_revoked, "MAX_POLICY_BYTES", 420)
    text = _revoked._list_text([*entries, {"did": world.agent}])
    assert [*json.loads(text)["revoked"]] == [{"did": world.agent}]
    with pytest.raises(PolicyError, match="is full"):
        _revoked._list_text([{"did": identity()[0]} for _ in range(9)])


# -- everything else that reads a policy -------------------------------------------


def test_vouch_verify_applies_the_policy_s_list(world, run):
    policy = str(world.policy)
    signed = world.by_agent()
    assert vouch.verify(signed, policy=policy, replay_store=False).valid
    assert run("revoke", world.agent)[0] == 0
    refused = vouch.verify(signed, policy=policy, replay_store=False)
    assert (refused.valid, refused.reason) == (False, "revoked_here:agent")
    assert refused.revoked_entry == world.agent
    for name, value in (("call.json", signed), ("grant.json", world.grant)):
        code, said, _ = run("verify", world.file(name, value))
        assert code == 1 and "this server revoked the agent" in said, name
        code, said, _ = run("verify", name, "--json")
        assert code == 1 and json.loads(said)["valid"] is False
        code, said, _ = run("verify", name, "--trust", world.company, "--policy", policy)
        assert code == 1 and "this server revoked the agent" in said, name
    # A grant chain, and an unusable list.
    chain = world.file("chain.json", grant_chain(world.grant, world.passed_on))
    assert run("verify", chain)[0] == 1
    Path(LIST).write_text("x")
    code, said, _ = run("verify", "call.json")
    assert code == 1 and "revoked list cannot be used" in said
    assert vouch.verify(signed, policy=policy).reason == "revoked_list_unavailable"


def test_an_unusable_list_is_said_once(world, caplog):
    (world.folder / LIST).write_text("x")
    os.chmod(LIST, 0o666)
    for _ in range(3):
        outcome = vouch.verify(world.by_agent(), policy=str(world.policy), replay_store=False)
        assert outcome.reason == "revoked_list_unavailable"
    assert len([r for r in caplog.records if LIST in r.getMessage()]) == 1


def test_two_long_lists_count_together(world):
    grant = {"issuer": world.company, "delegatee": world.agent, "until": "2030-01-01T00:00:00Z"}
    lists = [[{"grant": f"uEi{half}{i:043d}", **grant} for i in range(3500)] for half in ("A", "B")]
    lists[1].append({"did": world.agent})
    one, other = (_revoked._as_text(entries) for entries in lists)
    assert max(len(one), len(other)) < 2**20 < len(one) + len(other)
    held = _revoked.joined(one, other)
    assert _revoked.refused_by(held, {"issuer": world.agent})[0] == "revoked_here:agent"
    assert _revoked.refused_by(held, {"issuer": world.company}) is None


def test_the_one_line_verify_takes_a_list_beside_the_policy_s(world):
    """Each of the two counts, and one that is no list refuses everything."""
    signed = world.by_agent()
    other = '{"version": 1, "revoked": [{"did": "did:web:someone.example"}]}'
    own = json.dumps({"version": 1, "revoked": [{"did": world.agent}]})

    def why(**options):
        options = {"trusted_roots": [world.company], "replay_store": False, **options}
        return vouch.verify(signed, **options).reason

    assert why(revoked_list=other) is None
    assert why(revoked_list=own) == "revoked_here:agent"
    assert why(revoked_list="{}") == "revoked_list_unavailable"
    policy = str(world.policy)
    assert why(policy=policy, revoked_list=other) is None
    assert why(policy=policy, revoked_list=own) == "revoked_here:agent"
    for held, given in ((own, other), ("{}", other), (other, "{}")):
        Path(LIST).write_text(held)
        Path(LIST).chmod(0o600)
        expect = "revoked_here:agent" if held == own else "revoked_list_unavailable"
        assert why(policy=policy, revoked_list=given) == expect


def test_the_signer_server_signs_nothing_for_who_is_revoked(world, run, monkeypatch):
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer

    did, _ = identity()
    keys = vouch.generate_identity()
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", keys.did)
    reset_default_signer()
    document = {
        "version": 1,
        "signing": {"allowGrants": True},
        "rules": [
            {"did": who, "allow": [{"action": "read", "target": "files", "resource": "**"}]}
            for who in (keys.did, did)
        ],
    }
    session = {"action": "create_session", "target": "session", "resource": "reports"}
    document["rules"][0]["allow"].append(session)
    world.policy.write_text(json.dumps(document))
    monkeypatch.setattr(mcp_signer, "_POLICY_PATH", str(world.policy))
    monkeypatch.setattr(mcp_signer, "_policy_cache", {})
    try:
        assert "proof" in mcp_signer.sign("read", "files", "reports")
        assert "proof" in mcp_signer.delegate("read", "files", "reports", to=did)
        assert run("revoke", did)[0] == 0
        said = mcp_signer.delegate("read", "files", "reports", to=did)
        assert "this server revoked the agent" in said and "proof" not in said
        assert mcp_signer.check_action("read", "files", "reports", did).startswith("DENY: this")
        assert "proof" in mcp_signer.sign("read", "files", "reports")
        assert mcp_signer.check_action("read", "files", "reports", keys.did).startswith("ALLOW")
        # Under a grant this server revoked it signs nothing, sessions included.
        grant = world.file("mine.json", world.give(world.company_signer, keys.did))
        monkeypatch.setenv("VOUCH_GRANT", grant)
        assert mcp_signer.check_action("read", "files", "reports", keys.did).startswith("ALLOW")
        assert run("revoke", grant)[0] == 0
        for said in (
            mcp_signer.sign("read", "files", "reports"),
            mcp_signer.check_action("read", "files", "reports", keys.did),
        ):
            assert "this server revoked the grant" in said and "proof" not in said
        call = ("read", "files", "reports")
        _, under = mcp_signer._under_grant(mcp_signer.resolve_signer(), *call, 60)
        assert "this server revoked the grant" in under
        monkeypatch.delenv("VOUCH_GRANT")
        signed = mcp_signer.sign("read", "files", "reports")
        voucher = mcp_signer.create_session("reports")
        assert mcp_signer.check_trust(voucher).startswith("ALLOW"), voucher
        assert mcp_signer.check_revocation(signed).startswith("NOT REVOCABLE")
        assert run("revoke", keys.did)[0] == 0
        assert mcp_signer.check_revocation(signed).startswith("REVOKED: this server revoked")
        said = mcp_signer.check_trust(voucher)
        assert said.startswith("DENY") and "this server revoked the agent" in said
        said = mcp_signer.verify(signed)
        assert said.startswith("REJECTED: this server revoked the agent"), said
        for said in (
            mcp_signer.sign("read", "files", "reports"),
            mcp_signer.check_action("read", "files", "reports", keys.did),
        ):
            assert "this server revoked the agent" in said and "proof" not in said
        Path(LIST).write_text("x")
        assert mcp_signer.check_revocation(signed).startswith("UNAVAILABLE")
        with pytest.raises(PolicyError):
            mcp_signer._check_config_at_startup()
    finally:
        reset_default_signer()


def test_the_heartbeat_validator_vouches_for_nobody_who_is_revoked(world, run, monkeypatch):
    pytest.importorskip("fastapi")
    from test_validator_cli import TestClient, beat, did_key_agent, parse
    from vouch.servers.validator import server

    keys = vouch.generate_identity("validator.example")
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", keys.did)
    agent, other = did_key_agent(), did_key_agent()
    document = {
        "version": 1,
        "heartbeat": {"validator": {"acceptAnyDidKey": True, "requireAudience": False}},
    }
    world.policy.write_text(json.dumps(document))
    app, _ = server.build_validator(parse("--dev", "--policy", str(world.policy)))
    client = TestClient(app)
    first = client.post("/heartbeat", json=beat(agent)).json()
    assert first["ok"] is True, first
    assert run("revoke", agent.did)[0] == 0
    refused = client.post("/heartbeat", json=beat(agent)).json()
    assert refused["ok"] is False and "session_voucher" not in refused
    assert client.post("/heartbeat", json=beat(other)).json()["ok"] is True
    Path(LIST).write_text("x")
    assert client.post("/heartbeat", json=beat(other)).json()["ok"] is False


def test_the_command_a_new_list_prints_keeps_an_older_list_in_use(world, run, tmp_path):
    """The first `vouch revoke` makes a new list and prints one command for a
    list made before. Run as printed, with the older list's place, it keeps
    whoever either list stops stopped."""
    older = tmp_path / "older"
    older.mkdir()
    second = older / "vouch-policy.json"
    shutil.copy2(world.policy, second)
    assert run("revoke", world.helper, "--policy", str(second))[0] == 0
    old_list = older / LIST
    assert old_list.exists()

    code, said, _ = run("revoke", world.agent)
    assert code == 0
    line = next(x for x in said.splitlines() if "keep using it instead" in x)
    command = line.split("): ", 1)[1].replace("OLD-LIST.json", str(old_list))
    words = shlex.split(command)
    assert words[:3] == ["vouch", "revoke", "--list"]
    assert run(*words[1:])[0] == 0

    guard = world.guard()
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    assert not guard.check(world.by_helper(), world.call).allowed
