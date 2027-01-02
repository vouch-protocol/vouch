"""``vouch delegate --status-list URL`` and ``vouch revoke``: one published
list of revoked grants that every server reads.

A slot is never given twice, a list never loses what it revokes, and what the
command prints is what a server then does.
"""

import json
import os
import re
import shlex
import stat
import threading
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vouch import Call, Guard, KeyPair, Policy, Signer, generate_identity
from vouch import cli
from vouch.keys import KeyManager
from vouch.net.fetch import default_fetcher
from vouch.replay import MemoryReplayStore
from vouch.status import _issued
from vouch.status.list import StatusList

URL = "https://yourcompany.com/lists/agents.json"
INTENT = {"action": "read", "target": "files", "resource": "reports/q3"}
CALL = Call("read", "reports/q3")
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """The computer of the one who gives the grants, with nothing at URL yet."""
    folder = tmp_path / "work"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "home" / ".vouch"))
    for name in ("VOUCH_POLICY", "VOUCH_GRANT", "VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    keys, start = tmp_path / "home" / ".vouch" / "keys", KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: start(self, str(keys)))
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(False))
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def run(capsys):
    def go(*argv):
        capsys.readouterr()
        code = cli.main(list(argv))
        said = capsys.readouterr()
        return code, said.out, said.err

    return go


def save(keys):
    KeyManager().save_identity(keys)
    return keys


@pytest.fixture
def owner():
    return save(generate_identity())


@pytest.fixture
def agent():
    return Signer.from_keypair(generate_identity())


def give(run, agent, *more, out="grant.json", url=URL):
    code, said, note = run(
        *("delegate", "--to", agent.did, "--action", "read", "--resource", "reports"),
        *("--target", "files", "--status-list", url, "--out", out, *more),
    )
    assert code == 0, note
    return json.loads(Path(out).read_text()), note


def listed(url=URL):
    return Path(_issued.place(url)[1])


def ask(agent, grant, owner, document=None, keys=None):
    """One server, anywhere: it trusts the owner and reads the list at URL.
    ``keys`` are the keys it pins (the policy's trust.keys)."""
    policy = {
        "version": 1,
        "target": "files",
        "trust": {"roots": [owner.did], **({"keys": keys} if keys else {})},
        "network": {"didResolution": document is not None},
        "rules": [{"did": "*", "allow": [{"action": "read", "resource": "reports/**"}]}],
    }
    guard = Guard(
        Policy.from_dict(policy),
        replay_store=MemoryReplayStore(),
        status_fetch=lambda url: json.loads(listed(url).read_text()),
        did_fetch=lambda did: document,
    )
    decision = guard.check(agent.sign(INTENT, parent_credential=grant), CALL)
    return "allowed" if decision.allowed else decision.reason


def test_one_command_stops_a_grant_on_every_server(run, owner, agent):
    grant, note = give(run, agent)
    assert URL in note and str(listed()) in note and "vouch revoke grant.json" in note
    other, _ = give(run, agent, out="other.json")
    assert ask(agent, grant, owner) == ask(agent, other, owner) == "allowed"
    code, said, _ = run("revoke", "grant.json")
    assert code == 0 and f"Revoked: the grant from {owner.did} to {agent.did}" in said
    assert URL in said and str(listed()) in said
    assert ask(agent, grant, owner) == "grant revoked"
    assert ask(agent, other, owner) == "allowed"
    # Said again, it changes nothing.
    code, said, _ = run("revoke", "grant.json")
    assert code == 0 and "Already revoked" in said
    assert ask(agent, grant, owner) == "grant revoked"
    assert ask(agent, other, owner) == "allowed"


def test_a_grant_made_from_a_stopped_one_stops_too(run, owner, agent):
    grant, _ = give(run, agent)
    helper = Signer.from_keypair(generate_identity())
    part = {**INTENT, "resource": "reports", "delegatee": helper.did}
    from vouch.delegation.grants import grant_chain

    chain = grant_chain(grant, agent.sign(part, parent_credential=grant, valid_seconds=600))
    assert ask(helper, chain, owner) == "allowed"
    assert run("revoke", "grant.json")[0] == 0
    assert ask(helper, chain, owner) == "grant revoked"


def test_an_agent_s_did_stops_every_grant_with_a_slot(run, owner, agent):
    grants = [give(run, agent, out=f"{n}.json")[0] for n in range(3)]
    stranger = Signer.from_keypair(generate_identity())
    kept, _ = give(run, stranger, out="kept.json")
    code, said, _ = run("revoke", agent.did)
    assert code == 0 and "3 grants you gave" in said and "until you revoke it at each" in said
    assert {ask(agent, grant, owner) for grant in grants} == {"grant revoked"}
    assert ask(stranger, kept, owner) == "allowed"
    code, said, _ = run("revoke")
    assert code == 0 and said.count("Revoked: a grant to") == 3 and "1 grant with a slot" in said


def test_with_a_server_policy_at_hand_both_are_done(run, owner, agent, home):
    grant, _ = give(run, agent)
    (home / "vouch-policy.json").write_text(
        json.dumps({"version": 1, "trust": {"roots": [owner.did]}, "rules": []})
    )
    os.chmod("vouch-policy.json", 0o600)
    code, said, _ = run("revoke", "grant.json")
    assert (
        code == 0
        and "A server that reads that file refuses" in said
        and "For the other servers, put" in said
    )
    assert len(json.loads(Path("vouch-revoked.json").read_text())["revoked"]) == 1
    assert ask(agent, grant, owner) == "grant revoked"
    # This server takes it back. The published list does not.
    code, said, note = run("revoke", "--undo", "grant.json")
    assert code == 0 and "No longer revoked" in said and "goes on revoking the grant from" in note
    assert json.loads(Path("vouch-revoked.json").read_text())["revoked"] == []
    assert ask(agent, grant, owner) == "grant revoked"


def test_a_server_that_takes_no_grant_from_the_owner_says_so(run, owner, agent):
    """The agent may get in there in another way, and goes on doing so."""
    give(run, agent)
    policy = {"version": 1, "trust": {"roots": [Signer.from_keypair(generate_identity()).did]}}
    Path("vouch-policy.json").write_text(json.dumps({**policy, "rules": []}))
    os.chmod("vouch-policy.json", 0o600)
    code, said, note = run("revoke", "grant.json")
    assert code == 0 and f"takes no grant from {owner.did}" in note
    assert f"To stop the agent: vouch revoke {agent.did}" in note


def test_undo_alone_says_it_took_nothing_back(run, owner, agent):
    grant, _ = give(run, agent)
    assert run("revoke", "grant.json")[0] == 0
    code, said, note = run("revoke", "--undo", "grant.json")
    assert code == 1 and said == "" and "goes on revoking the grant from" in note
    assert ask(agent, grant, owner) == "grant revoked"


# -- slots -------------------------------------------------------------------------


def _slot(grant):
    return int(grant["credentialStatus"]["statusListIndex"])


def test_no_two_grants_share_a_slot(run, owner, agent, monkeypatch):
    drawn = iter([7, 7, 7, 9, 9, 7, 11])
    monkeypatch.setattr(_issued.secrets, "randbelow", lambda n: next(drawn))
    assert [_slot(give(run, agent, out=f"{n}.json")[0]) for n in range(3)] == [7, 9, 11]


def test_a_slot_is_not_given_again_after_its_grant_ended(owner):
    held, _ = _issued.IssuedList.at(URL, owner.did)
    slot = held.take_slot()
    held.open[slot] = {"to": "did:web:a.example", "until": "2026-01-01T00:00:00Z", "grant": "x"}
    held.revoked.revoke(slot)
    held.save()
    held, new = _issued.IssuedList.at(URL, owner.did)
    assert not new and held.open == {} and held.used.get_status(slot) and held.is_revoked(slot)


def test_a_full_list_says_so(owner, monkeypatch):
    held, _ = _issued.IssuedList.at(URL, owner.did)
    monkeypatch.setattr(held.used, "get_status", lambda slot: True)
    with pytest.raises(_issued.IssuedListError, match="is full"):
        held.take_slot()


@posix
def test_grants_given_at_the_same_moment_have_their_own_slots(owner, agent):
    """Eight at once: the record is read and written by one at a time."""
    signer = Signer.from_keypair(owner)
    grants, failed = [], []
    args = type("Args", (), {"status_list": URL, "to_did": agent.did, "out": None})()
    terms = {"intent": {**INTENT, "delegatee": agent.did}, "valid_seconds": 600}

    def one():
        try:
            grants.append(cli._grant_with_a_slot(signer, args, terms)[0])
        except Exception as e:  # noqa: BLE001 - reported below
            failed.append(e)

    threads = [threading.Thread(target=one) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    held, _ = _issued.IssuedList.at(URL, owner.did)
    assert not failed and set(held.open) == {_slot(g) for g in grants} and len(held.open) == 8


def test_a_command_that_stops_halfway_leaves_no_list_without_its_record(
    run, owner, agent, monkeypatch
):
    """The record is there before the list, so the address goes on working."""
    signs = _issued.IssuedList.sign

    def stops(self, signer):
        signs(self, signer)
        raise KeyboardInterrupt

    with monkeypatch.context() as during:
        during.setattr(_issued.IssuedList, "sign", stops)
        with pytest.raises(KeyboardInterrupt):
            give(run, agent)
    assert listed().exists()
    grant, _ = give(run, agent)
    held, new = _issued.IssuedList.at(URL, owner.did)
    assert not new and _slot(grant) in held.open


# -- a list never loses what it revokes ----------------------------------------------


def test_a_lost_record_does_not_start_an_empty_list_over_the_real_one(
    run, owner, agent, monkeypatch
):
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(True, {}))
    code, said, note = run(
        *("delegate", "--to", agent.did, "--action", "read", "--resource", "reports"),
        *("--status-list", URL),
    )
    assert code == 1 and said == "" and "no record of it" in note
    assert "--status-list https://yourcompany.com/lists/agents-2.json" in note
    assert not listed().exists()
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(None))
    code, said, note = run(
        *("delegate", "--to", agent.did, "--action", "read", "--resource", "reports"),
        *("--status-list", URL),
    )
    assert code == 1 and said == "" and "did not say whether" in note and "add --new-list" in note
    assert not listed().exists()
    give(run, agent, "--new-list")
    assert listed().exists()


def test_a_damaged_record_is_never_started_afresh(run, owner, agent):
    grant, _ = give(run, agent)
    record = Path(str(listed()) + _issued.RECORD)
    whole = record.read_text()
    for broken in ("", whole[:-20], "[]", "{}", json.dumps({**json.loads(whole), "version": 2})):
        record.write_text(broken)
        for command in (
            ("delegate", "--to", agent.did, "--action", "read", "--resource", "r")
            + ("--status-list", URL),
            ("revoke", "grant.json"),
            ("revoke", "--refresh"),
        ):
            code, _, note = run(*command)
            assert code == 1 and "damaged" in note, command
        assert record.read_text() == broken
    record.write_text(whole)
    assert run("revoke", "grant.json")[0] == 0
    assert ask(agent, grant, owner) == "grant revoked"


def test_one_damaged_record_does_not_keep_the_others_from_working(run, owner, agent, home):
    grant, _ = give(run, agent)
    give(run, agent, out="other.json", url="https://yourcompany.com/lists/two.json")
    two = Path(str(listed("https://yourcompany.com/lists/two.json")) + _issued.RECORD)
    two.write_text("{}")
    policy = {"version": 1, "target": "files", "trust": {"roots": [owner.did]}}
    (home / "vouch-policy.json").write_text(json.dumps(policy))
    (home / "vouch-policy.json").chmod(0o600)
    code, said, note = run("revoke", agent.did)
    assert code == 1 and "two.json" in note and "Nothing was changed in that list" in note
    assert f"Revoked: {agent.did}" in said and (home / "vouch-revoked.json").exists()
    assert ask(agent, grant, owner) == "grant revoked"
    for words in (("revoke",), ("revoke", "--refresh"), ("revoke", "--undo", agent.did)):
        code, said, note = run(*words)
        assert code == 1 and "two.json" in note and "agents.json" in said + note, words
    # A server's own list that is gone does not keep them from it either.
    (home / "vouch-revoked.json").unlink()
    third, _ = give(run, agent)
    code, said, note = run("revoke", agent.did)
    assert code == 1 and "vouch-revoked.json, the revoked list" in note
    assert ask(agent, third, owner) == "grant revoked"


def test_an_old_record_put_back_brings_nobody_back(run, owner, agent):
    """What the list says was revoked stays so, and a grant the old record
    does not know is stopped by its file."""
    grant, _ = give(run, agent)
    record = Path(str(listed()) + _issued.RECORD)
    old = record.read_text()
    later, _ = give(run, agent, out="later.json")
    assert run("revoke", "grant.json")[0] == 0
    record.write_text(old)
    code, said, _ = run("revoke")
    assert code == 0 and "Revoked: a grant to" in said and "0 grants with a slot" in said
    assert run("revoke", "--refresh")[0] == 0
    assert ask(agent, grant, owner) == "grant revoked"
    assert ask(agent, later, owner) == "allowed"
    # Undoing does not find it on any server's list, and changes nothing.
    assert run("revoke", "--undo", "later.json")[0] == 1
    assert ask(agent, later, owner) == "allowed"
    code, said, _ = run("revoke", "later.json")
    assert code == 0 and "Revoked: the grant from" in said
    assert ask(agent, later, owner) == "grant revoked"
    # Its slot is known again: nobody else gets it, and the list says whose it is.
    held = _issued.IssuedList.at(URL, owner.did)[0]
    slot = int(_slot(later))
    assert held.used.get_status(slot) and held.open[slot]["to"] == agent.did


def test_a_whole_folder_put_back_brings_nobody_back(run, owner, agent, monkeypatch):
    """The record and the list are both old then. The website knows better."""
    import shutil

    grant, _ = give(run, agent)
    folder = Path(os.environ["VOUCH_DIR"])
    shutil.copytree(folder, folder.parent / "backup")
    later, _ = give(run, agent, out="later.json")
    assert run("revoke", "grant.json")[0] == 0 and run("revoke", "later.json")[0] == 0
    website = json.loads(listed().read_text())

    def put_back():
        shutil.rmtree(folder)
        shutil.copytree(folder.parent / "backup", folder)

    put_back()
    kept, _ = give(run, agent, out="kept.json")
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(True, website))
    code, _, note = run("revoke", "--refresh")
    assert code == 0 and "revokes 2 grants that this computer's record did not know of" in note
    assert ask(agent, grant, owner) == ask(agent, later, owner) == "grant revoked"
    assert ask(agent, kept, owner) == "allowed"
    # Known now, so it is not said again.
    code, _, note = run("revoke", "--refresh")
    assert code == 0 and "did not know" not in note
    # Revoking another grant does the same.
    put_back()
    kept, _ = give(run, agent, out="kept.json")
    code, _, note = run("revoke", "kept.json")
    assert code == 0 and "The new list revokes them too" in note
    assert ask(agent, grant, owner) == ask(agent, kept, owner) == "grant revoked"
    # So does a new grant, when the list is signed again for it.
    from vouch import timefmt

    put_back()
    with monkeypatch.context() as later_on:
        real = timefmt.utc_now
        later_on.setattr(timefmt, "utc_now", lambda: real() + timedelta(days=16))
        _, note = give(run, agent, "--valid-for", "60d", out="new.json")
    assert "revokes 2 grants" in note
    slot = int(_slot(grant))
    assert _issued.IssuedList.at(URL, owner.did)[0].is_revoked(slot)


def test_what_the_website_does_not_say_is_said(run, owner, agent, monkeypatch):
    """Revoking goes on without the website, and only the owner's own list is
    listened to."""
    grant, _ = give(run, agent)
    kept, _ = give(run, agent, out="kept.json")
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(None))
    code, said, note = run("revoke", "grant.json")
    assert code == 0 and "Revoked: the grant from" in said
    assert "your website did not show the list" in note and "vouch revoke --refresh" in note
    assert ask(agent, grant, owner) == "grant revoked"
    mine = json.loads(listed().read_text())
    all_of_it = StatusList(URL)
    all_of_it._bits = bytearray(b"\xff" * len(all_of_it._bits))
    stranger = Signer.from_keypair(generate_identity())
    other = StatusList("https://yourcompany.com/lists/other.json")
    other._bits = all_of_it._bits
    me = Signer.from_keypair(owner)
    for there in (
        stranger.sign_status_list(all_of_it),
        {**stranger.sign_status_list(all_of_it), "issuer": owner.did},
        me.sign_status_list(other),
        {**mine, "credentialSubject": me.sign_status_list(all_of_it)["credentialSubject"]},
        {},
    ):
        monkeypatch.setattr(
            _issued, "published", lambda url, there=there: _issued.Published(True, there)
        )
        code, _, note = run("revoke", "--refresh")
        assert code == 0 and "is not signed with the key you have here" in note
        assert ask(agent, kept, owner) == "allowed"


def test_a_file_that_may_be_old_is_not_offered(run, owner, agent, monkeypatch):
    """The grant is revoked in the backup too. The list next to it may know
    less than the one on the website, so it is not the file to publish."""
    import shutil

    a, _ = give(run, agent)
    b, _ = give(run, agent, out="b.json")
    assert run("revoke", "grant.json")[0] == 0
    folder = Path(os.environ["VOUCH_DIR"])
    shutil.copytree(folder, folder.parent / "backup")
    assert run("revoke", "b.json")[0] == 0
    website = json.loads(listed().read_text())
    shutil.rmtree(folder)
    shutil.copytree(folder.parent / "backup", folder)
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(True, website))
    code, said, _ = run("revoke", "grant.json")
    assert code == 0 and "Already revoked" in said and "on your web server" not in said
    assert f"The list on your website says so too: {URL}" in said
    assert run("revoke", "--refresh")[0] == 0
    assert ask(agent, a, owner) == ask(agent, b, owner) == "grant revoked"


def test_a_grant_whose_list_was_never_put_on_the_website(run, owner, agent, monkeypatch):
    """Said again, the command tells what is still to be done."""
    grant, _ = give(run, agent)
    website = json.loads(listed().read_text())
    assert run("revoke", "grant.json")[0] == 0
    monkeypatch.setattr(_issued, "published", lambda url: _issued.Published(True, website))
    for what in ("grant.json", agent.did):
        code, said, _ = run("revoke", what)
        assert code == 0 and "Already revoked: " in said
        assert f"Put this file on your web server, as {URL}" in said and "It counts once" in said
        assert ("Any other grant" in said) is (what == agent.did)
    # An old answer of the website, or one that is not this list, says nothing.
    held = _issued.IssuedList.at(URL, owner.did)[0]
    website = json.loads(listed().read_text())
    slots = [n for n in held.open if held.is_revoked(n)]
    assert slots and held.shows(website, slots)
    for odd in ({"validUntil": "2020-01-01T00:00:00Z"}, {"id": f"{URL}x"}, {"issuer": agent.did}):
        assert not held.shows({**website, **odd}, slots)
    assert not held.shows({}, slots) and not held.shows(None, slots)
    code, said, _ = run("revoke", "grant.json")
    assert code == 0 and "says so too" in said and "Put this file" not in said
    for seen, says in (
        (_issued.Published(None), "did not show it. If you never put the file there"),
        (_issued.Published(None, moved=True), "sends that address on to another one"),
    ):
        monkeypatch.setattr(_issued, "published", lambda url, seen=seen: seen)
        code, said, _ = run("revoke", agent.did)
        assert code == 0 and says in said and "Put this file" not in said
        assert "vouch revoke --refresh: it says which file" in said and "Any other grant" in said


def test_each_answer_of_the_website_is_said_in_words(run, owner, agent, monkeypatch):
    grant, _ = give(run, agent)
    for seen, says in (
        (_issued.Published(False), "there is no list at https://yourcompany.com"),
        (_issued.Published(None), "only then put the file there"),
        (_issued.Published(None, moved=True), "servers do not follow that"),
    ):
        monkeypatch.setattr(_issued, "published", lambda url, seen=seen: seen)
        code, _, note = run("revoke", "--refresh")
        assert code == 0 and note.count("Note:") == 1 and says in note
        # The record here may be an old one, whatever the website answers.
        assert "record back from a backup" in note and "only then put the file there" in note
    # A new list is not started at an address that servers do not read.
    elsewhere = "https://yourcompany.com/other.json"
    ask_for = ("delegate", "--to", agent.did, "--action", "pay", "--target", "t")
    ask_for += ("--resource", "r", "--status-list", elsewhere)
    code, _, note = run(*ask_for)
    assert code == 1 and "Use the address it ends at" in note
    assert run(*ask_for, "--new-list")[0] == 0


def test_a_list_that_was_never_signed_says_so(run, owner, agent, monkeypatch):
    give(run, agent)
    assert "Not signed yet" not in run("revoke")[1]
    with monkeypatch.context() as locked:
        locked.setattr(cli, "_sign_list", lambda held, seen: False)
        assert run("revoke", "grant.json")[0] == 1
    said = run("revoke")[1]
    assert "Not signed yet, so it does not count: vouch revoke --refresh" in said
    assert run("revoke", "--refresh")[0] == 0
    assert "Not signed yet" not in run("revoke")[1]


def test_only_the_word_of_a_signed_grant_names_a_slot(run, owner, agent):
    """A grant this record does not know, changed to name another one's slot."""
    grant, _ = give(run, agent)
    lost = json.loads(json.dumps(grant))
    lost["credentialSubject"]["intent"]["resource"] = "other"
    Path("lost.json").write_text(json.dumps(lost))
    code, _, note = run("revoke", "lost.json")
    assert code == 1 and "nothing was revoked" in note
    assert ask(agent, grant, owner) == "allowed"
    for status in (None, [], "x", {"statusListIndex": "9" * 12}, {"statusPurpose": "suspension"}):
        assert _issued.slot_named_by({**grant, "credentialStatus": status}, "uEi") == []
    odd = {**grant["credentialStatus"], "statusListIndex": "-1"}
    assert _issued.slot_named_by({**grant, "credentialStatus": odd}, "uEi") == []


def test_two_owners_at_one_address_are_told_who_can_revoke(run, owner, agent):
    """The record here is good, and belongs to somebody else."""
    give(run, agent)
    other = Signer.from_keypair(generate_identity())
    entry = _issued.IssuedList.at(URL, owner.did)[0].entry(7)
    theirs = other.sign(
        {**INTENT, "delegatee": agent.did}, valid_seconds=600, credential_status=entry
    )
    Path("theirs.json").write_text(json.dumps(theirs))
    code, _, note = run("revoke", "theirs.json")
    assert code == 1 and "backup" not in note
    assert "on the computer that gave the grant" in note


def test_a_list_without_its_record_says_to_put_it_back(run, owner, agent):
    give(run, agent)
    Path(str(listed()) + _issued.RECORD).unlink()
    code, _, note = run("revoke", "grant.json")
    assert code == 1 and f"Put {listed()}{_issued.RECORD} back from a backup" in note
    assert "on the computer that gave the grant" not in note


def test_words_that_do_not_go_together(run, owner, agent):
    code, _, note = run(
        *("delegate", "--to", agent.did, "--action", "read", "--resource", "r", "--new-list")
    )
    assert code == 1 and "--new-list goes with --status-list" in note


def test_a_list_that_could_not_be_signed_is_signed_the_next_time(run, owner, agent, monkeypatch):
    grant, _ = give(run, agent)

    def fail(self, *args, **kwargs):
        raise OSError(28, "No space left on device", str(listed()))

    with monkeypatch.context() as full:
        full.setattr(_issued.IssuedList, "sign", fail)
        code, said, note = run("revoke", "grant.json")
        assert code == 1 and "does not revoke" in note and "Run this command again" in note
    assert ask(agent, grant, owner) == "allowed"
    code, said, _ = run("revoke", "grant.json")
    assert code == 0 and ask(agent, grant, owner) == "grant revoked"


def test_without_the_key_the_list_is_not_said_to_be_changed(run, owner, agent, monkeypatch):
    give(run, agent)
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    code, said, note = run("revoke", "grant.json")
    assert code == 1 and "Revoked" not in said and "does not revoke" in note


def test_a_list_has_one_signer(run, owner, agent):
    give(run, agent)
    second = save(generate_identity())
    code, _, note = run(
        *("delegate", "--to", agent.did, "--action", "read", "--resource", "r"),
        *("--status-list", URL, "--did", second.did),
    )
    assert code == 1 and "a list has one signer" in note


# -- a changed or foreign grant ------------------------------------------------------


def test_a_changed_copy_cannot_stop_another_grant(run, owner, agent):
    """Its slot number points at somebody else's grant."""
    mine, _ = give(run, agent)
    theirs, _ = give(run, Signer.from_keypair(generate_identity()), out="theirs.json")
    mine["credentialStatus"] = theirs["credentialStatus"]
    Path("grant.json").write_text(json.dumps(mine))
    before = listed().read_text()
    code, _, note = run("revoke", "grant.json")
    assert code == 1 and "nothing was revoked" in note and listed().read_text() == before


def test_on_another_computer_the_command_says_where_to_run_it(run, owner, agent, monkeypatch, home):
    give(run, agent)
    monkeypatch.setenv("VOUCH_DIR", str(home / "elsewhere"))
    code, _, note = run("revoke", "grant.json")
    assert code == 1 and "computer that gave the grant" in note and URL in note


# -- the signature and the dates -----------------------------------------------------


def _pin(signer):
    """A policy pin of both keys of ``signer``."""
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


@pytest.mark.post_quantum_default
@pytest.mark.parametrize("domain", [None, "yourcompany.com"])
def test_an_owner_with_a_post_quantum_key_signs_a_list_servers_can_check(run, agent, domain):
    """A did:web publishes its ML-DSA key in its DID document (#key-2, by
    default). A did:key cannot, so the server pins it with the Ed25519 key.
    Either way the grant and the list carry both proofs, and a grant with
    the Ed25519 proof alone is refused."""
    keys = save(generate_identity(domain))
    pins = {agent.did: _pin(agent)}
    document = None
    if domain is not None:
        assert run("did-document", "--out", "did.json")[0] == 0
        document = json.loads(Path("did.json").read_text())
        assert "#key-2" in json.dumps(document["assertionMethod"])
    else:
        pins[keys.did] = _pin(Signer.from_keypair(keys))
    grant, _ = give(run, agent)
    assert isinstance(grant["proof"], list)
    assert ask(agent, grant, keys, document, pins) == "allowed"
    classical, _ = give(run, agent, "--no-post-quantum", out="classical.json")
    assert ask(agent, classical, keys, document, pins) != "allowed"
    assert run("revoke", "grant.json")[0] == 0
    assert ask(agent, grant, keys, document, pins) == "grant revoked"


def test_the_file_is_signed_again_in_good_time(run, owner, agent, monkeypatch):
    from vouch import timefmt

    _, note = give(run, agent, "--valid-for", "60d")
    assert "vouch revoke --refresh" in note  # it ends after the list does
    first = listed().read_text()
    _, note = give(run, agent)
    assert listed().read_text() == first and str(listed()) not in note
    real = timefmt.utc_now
    monkeypatch.setattr(timefmt, "utc_now", lambda: real() + timedelta(days=16))
    _, note = give(run, agent)
    assert listed().read_text() != first and str(listed()) in note


def test_one_list_that_fails_does_not_keep_the_others_waiting(run, owner, agent, monkeypatch):
    first, second = "https://yourcompany.com/a.json", "https://yourcompany.com/b.json"
    give(run, agent, url=first)
    give(run, agent, out="other.json", url=second)
    sign = cli._sign_list
    monkeypatch.setattr(
        cli, "_sign_list", lambda held, seen: held.url != first and sign(held, seen)
    )
    code, said, note = run("revoke", agent.did)
    assert code == 1 and first in note and second in said and first not in said
    code, said, note = run("revoke", "--refresh")
    assert code == 1 and f"Not signed again: {first}" in note and second in said


def test_the_agent_s_did_with_a_policy_at_hand(run, owner, agent, home):
    """What the published list does not reach is said with a policy too."""
    give(run, agent)
    policy = {"version": 1, "trust": {"roots": [owner.did]}, "rules": []}
    (home / "vouch-policy.json").write_text(json.dumps(policy))
    os.chmod("vouch-policy.json", 0o600)
    code, said, _ = run("revoke", agent.did)
    assert code == 0 and "Any other grant" in said
    note = run("revoke", "--undo", agent.did)[2]
    assert f"goes on revoking the grants you gave {agent.did}" in note


def test_refresh_keeps_what_is_revoked(run, owner, agent):
    assert "keeps no published list" in run("revoke", "--refresh")[1]
    grant, _ = give(run, agent)
    kept, _ = give(run, agent, out="kept.json", url="https://yourcompany.com:8443/b.json")
    run("revoke", "grant.json")
    code, said, _ = run("revoke", "--refresh")
    assert code == 0 and said.count("Signed again, good for 30 days") == 2
    assert ask(agent, grant, owner) == "grant revoked" and ask(agent, kept, owner) == "allowed"
    assert run("revoke", "--refresh", "grant.json")[0] == 1


def test_a_new_list_on_the_website_counts_at_the_next_call(run, owner, agent, monkeypatch):
    """A list that was kept is only used again while it is good enough for the
    call: young enough for its tier, and with a signature that holds."""
    issuer, asked = Signer.from_keypair(owner), []
    grant, _ = give(run, agent)
    slot = int(grant["credentialStatus"]["statusListIndex"])
    now = datetime.now(timezone.utc)

    def publish(minutes, signer=issuer, stops=()):
        document = StatusList(status_list_id=URL)
        for slot in stops:
            document.revoke(slot)
        signed = signer.sign_status_list(document, valid_from=now - timedelta(minutes=minutes))
        monkeypatch.setattr(web, "body", json.dumps(signed).encode())

    web = types.SimpleNamespace(body=b"")
    fetcher = default_fetcher()
    fetcher.invalidate()
    monkeypatch.setattr(fetcher, "transport", lambda url, *_: asked.append(url) or web.body)
    rule = {"action": "read", "resource": "reports/**"}

    def server(tier):
        rules = [{"did": "*", "allow": [{**rule, "tier": tier}]}]
        trust = {"roots": [owner.did]}
        policy = {"version": 1, "target": "files", "trust": trust, "rules": rules}
        return Guard(Policy.from_dict(policy), replay_store=MemoryReplayStore())

    def answer(guard):
        decision = guard.check(agent.sign(INTENT, parent_credential=grant), CALL)
        return "allowed" if decision.allowed else decision.reason

    routine, critical = server("routine"), server("critical")
    try:
        publish(minutes=90)
        assert (answer(routine), answer(critical)) == ("allowed", "grant status unavailable")
        assert answer(routine) == "allowed" and len(asked) == 2  # the first one, kept
        publish(minutes=1)
        assert answer(critical) == answer(critical) == "allowed" and len(asked) == 3
        # One signed by somebody else is not kept, so the right one counts at once.
        fetcher.invalidate()
        publish(minutes=1, signer=Signer.from_keypair(generate_identity()))
        assert answer(routine) == "grant status unavailable"
        publish(minutes=1, stops=[slot])
        assert answer(routine) == answer(critical) == "grant revoked" and len(asked) == 5
    finally:
        fetcher.invalidate()


def test_a_kept_list_is_fetched_again_when_its_issuer_has_a_new_key(monkeypatch):
    """The owner changes their key and signs the list again with the new one.
    The kept list, signed with the old one, stops nobody."""
    from vouch import verify
    from vouch.status.list import build_status_list_entry

    owners = [generate_identity("yourcompany.com") for _ in range(2)]
    entry = build_status_list_entry(status_list_credential=URL, status_list_index=5)
    web, asked = types.SimpleNamespace(body=b""), []
    fetcher = default_fetcher()
    fetcher.invalidate()
    monkeypatch.setattr(fetcher, "transport", lambda url, *_: asked.append(url) or web.body)
    try:
        for keys in owners:
            signer = Signer.from_keypair(keys)
            web.body = json.dumps(signer.sign_status_list(StatusList(status_list_id=URL))).encode()
            for _ in range(2):
                signed = signer.sign(INTENT, credential_status=entry)
                resolve = {keys.did: keys.public_key_jwk}.get
                assert verify(signed, key_resolver=resolve, allow_did_resolution=True)
        assert len(asked) == 2
    finally:
        fetcher.invalidate()


# -- the address and the files -------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        *("http://a.example/x.json", "ftp://a.example/x", "a.example/x.json", "", "https://"),
        *("https://a.example", "https://a.example/", "https://a.example/x/", "https://a/../x"),
        *("https://a.example/..", "https://a.example/.hidden", "https://a.example/x?y=1"),
        *("https://a.example/x#1", "https://a.example/x?", "https://u:p@a.example/x"),
        *("https://a.example/%2e%2e/x", "https://a.example/a b", "https://a.example//x"),
        *("https://a.example:99999/x", "https://a_b.example/x", "https://a.example/x\\y"),
        *("https://a.example/x.slots", "https://[::1]/x", "https://a.example/x\n"[:-1] + "\r\ny"),
    ],
)
def test_only_the_plain_https_address_of_a_file_is_taken(url, tmp_path):
    with pytest.raises(_issued.IssuedListError):
        _issued.place(url)
        # Nothing may ever leave the folder for lists.


def test_two_spellings_of_one_address_are_one_list():
    want = ("https://yourcompany.com/a.json", listed("https://yourcompany.com/a.json"))
    for url in (
        "HTTPS://YourCompany.com/a.json",
        "https://yourcompany.com:443/a.json",
        " https://yourcompany.com/a.json ",
    ):
        assert (_issued.place(url)[0], Path(_issued.place(url)[1])) == want


@posix
def test_the_record_is_private_and_the_list_is_for_everyone(run, owner, agent):
    give(run, agent)
    assert stat.S_IMODE(os.stat(listed()).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(str(listed()) + _issued.RECORD).st_mode) == 0o600
    published = listed().read_text()
    assert agent.did not in published


def test_the_whole_look_at_the_address(home, monkeypatch):
    monkeypatch.undo()
    from vouch.net import fetch, ssrf

    answers = {
        True: lambda: json.dumps(
            {"type": ["VerifiableCredential", "BitstringStatusListCredential"]}
        ),
        False: lambda: "<html>not found</html>",
    }
    for want, body in answers.items():
        monkeypatch.setattr(fetch, "_ssrf_transport", lambda *a, body=body: body().encode())
        listed = json.loads(body()) if want else None
        assert _issued.published(URL) == _issued.Published(want, listed)

    def failing(text):
        def send(*a):
            raise ssrf.FetchError(text)

        return send

    for want, text in (
        (False, f"HTTP 404 from {URL}"),
        (False, f"HTTP 410 from {URL}"),
        (None, f"HTTP 500 from {URL}"),
        (None, "cannot connect to yourcompany.com: refused"),
        (None, f"HTTP 301 from {URL}: redirects are not followed"),
    ):
        monkeypatch.setattr(fetch, "_ssrf_transport", failing(text))
        moved = "HTTP 301" in text
        assert _issued.published(URL) == _issued.Published(want, moved=moved), text


def test_a_slot_s_number_and_a_command_with_quotes(run, owner, agent):
    _, note = give(run, agent, out="my grant.json")
    command = re.search(r"later: (vouch revoke .*)", note).group(1)
    assert run(*shlex.split(command)[1:])[0] == 0
    assert StatusList(URL).length == 131072 and isinstance(owner, KeyPair)
