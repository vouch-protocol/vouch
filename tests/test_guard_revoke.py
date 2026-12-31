# ruff: noqa: F811
"""Stopping an agent or one grant from code: ``Guard.revoke``, ``Guard.unrevoke``,
``Guard.revoked``, and ``vouch.policy.revoke`` / ``unrevoke`` for a script.

They change the same list as ``vouch revoke``, through the same code, and say
what the terminal says. The Rust core writes the same bytes for every other SDK
(test-vectors/revoked-list-edit). An agent has no way to reach any of it.
"""

import importlib.util
import json
import multiprocessing
import os
import re
import subprocess
import time
import sys
from pathlib import Path

import pytest

import vouch
from _guard_kit import identity

# The fixtures world and run come from test_revoked_list, so the tests here
# name them as arguments.
from test_revoked_list import AGENT, GRANT, LIST, World, run, verdict, world  # noqa: F401
from vouch.exceptions import PolicyError
from vouch.guard import Guard
from vouch.policy import Policy, _revoked, load_policy
from vouch.policy import revoking
from vouch.policy.revoking import IN_MEMORY, RevokeError, RevokeResult
from vouch.replay import MemoryReplayStore

ROOT = Path(__file__).resolve().parents[1]
EDIT = ROOT / "test-vectors" / "revoked-list-edit"
VECTOR = json.loads((EDIT / "vector.json").read_text(encoding="utf-8"))
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
not_root = pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere"
)


def _generator():
    spec = importlib.util.spec_from_file_location("revoked_edit_vector", EDIT / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- the shared vector ------------------------------------------------------------


@posix
@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_python_writes_the_shared_cases(case, monkeypatch):
    monkeypatch.setattr(_revoked, "_SEEN", set())
    assert _generator().run(case) == case["expect"]


@posix
@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_the_core_writes_the_same_bytes(case, tmp_path):
    """What every other SDK calls: the core's own file writer."""
    from vouch._corecall import call

    generator = _generator()
    policy, path = generator.set_up(tmp_path, case)
    request = {
        "fn": "unrevoke" if case["undo"] else "revoke",
        "policy": str(policy),
        "new": case["new"],
        "now": VECTOR["now"],
    }
    if case.get("grantFile"):
        request["grantFile"] = str(tmp_path / case["grantFile"])
    elif case.get("textFile"):
        request["what"] = generator.what_of(tmp_path, case)
    else:
        request["what"] = case["what"]
    try:
        answer = call("revoked_list_file", request)
    finally:
        os.chmod(tmp_path, 0o700)
    expect = case["expect"]
    if expect["error"] is not None:
        assert generator.WORDS[expect["error"]] in answer["error"], answer
    else:
        assert "error" not in answer, answer
        assert answer["changed"] == expect["changed"]
        assert answer["entry"] == case["entry"]
    assert (path.read_text() if path.exists() else None) == expect["list"]
    assert policy.read_text() == expect["policy"]


def test_the_vector_is_up_to_date():
    assert (
        subprocess.run(
            [sys.executable, str(EDIT / "generate.py"), "--check"],
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
        ).returncode
        == 0
    )


# -- the calls --------------------------------------------------------------------


def test_a_guard_stops_an_agent_and_lets_it_in_again(world, run):
    guard = world.guard()
    assert guard.check(world.by_agent(), world.call).allowed
    done = guard.revoke(world.agent)
    assert isinstance(done, RevokeResult)
    assert (done.stopped, done.path, done.changed) == (world.agent, str(world.folder / LIST), True)
    assert done.undo == f'guard.unrevoke("{world.agent}")'
    assert done.message.splitlines()[0] == f"Revoked: {world.agent}"
    assert f"   To take it back: {done.undo}" in done.message
    with pytest.raises(AttributeError):
        done.changed = False  # frozen
    # From the very next call, in this guard and in a new one.
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT
    # The terminal sees the same list.
    code, said, _ = run("revoke")
    assert code == 0 and world.agent in said
    assert [entry["did"] for entry in guard.revoked()] == [world.agent]
    again = guard.revoke(world.agent)
    assert not again.changed and again.message.startswith(f"Already revoked: {world.agent}")
    back = guard.unrevoke(world.agent)
    assert back.changed and back.undo == f'guard.revoke("{world.agent}")'
    assert back.message == (
        f"No longer revoked: {world.agent}\n   Taken off {world.folder / LIST}, from the next call on."
    )
    assert guard.check(world.by_agent(), world.call).allowed
    assert guard.revoked() == ()


def test_the_words_are_the_terminals(world, run):
    """The terminal and the call print the same lines, apart from the call
    that takes it back."""
    code, said, _ = run("revoke", world.helper)
    assert code == 0
    assert run("revoke", "--undo", world.helper)[0] == 0
    done = world.guard().revoke(world.helper)
    assert done.message.splitlines()[:3] == said.splitlines()[:3]


def test_a_grant_object_a_grant_file_and_a_digest(world):
    guard = world.guard()
    done = guard.revoke(world.grant)
    assert done.changed and done.stopped == f"the grant from {world.company} to {world.agent}"
    assert verdict(guard.check(world.by_agent(), world.call)) == GRANT
    digest = done.entry["grant"]
    assert done.undo == f'guard.unrevoke("{digest}")'
    assert guard.unrevoke(digest).changed
    assert guard.check(world.by_agent(), world.call).allowed
    name = world.file("grant.json", world.grant)
    assert guard.revoke(Path(name)).changed
    assert verdict(guard.check(world.by_agent(), world.call)) == GRANT
    assert guard.unrevoke(Path(name)).changed
    # A chain names its last grant.
    from vouch.delegation.grants import grant_chain

    chain = grant_chain(world.grant, world.passed_on)
    assert guard.revoke(chain).stopped == f"the grant from {world.agent} to {world.helper}"


def test_a_script_with_no_guard(world, monkeypatch):
    policy = str(world.policy)
    done = vouch.policy.revoke(world.agent, policy=policy)
    assert done.undo == f'vouch.policy.unrevoke("{world.agent}", policy={json.dumps(policy)})'
    assert verdict(world.guard().check(world.by_agent(), world.call)) == AGENT
    assert [e["did"] for e in vouch.policy.revoked(policy=policy)] == [world.agent]
    # By default the policy of this folder.
    assert vouch.policy.unrevoke(world.agent).changed
    monkeypatch.chdir(world.folder.parent)
    with pytest.raises(PolicyError, match="there is no server policy here"):
        vouch.policy.revoke(world.agent)


def test_a_policy_in_memory_has_no_list(world):
    document = json.loads(world.policy.read_text())
    guard = world.guard(Policy.from_dict(document))
    for call in (lambda: guard.revoke(world.agent), lambda: guard.unrevoke(world.agent)):
        with pytest.raises(PolicyError) as refused:
            call()
        assert str(refused.value) == IN_MEMORY
    with pytest.raises(PolicyError, match="in memory"):
        guard.revoked()
    # One that names its list changes that list.
    (world.folder / "elsewhere.json").write_text('{"version": 1, "revoked": []}')
    os.chmod(world.folder / "elsewhere.json", 0o600)
    named = {**document, "checks": {"revokedList": str(world.folder / "elsewhere.json")}}
    guard = world.guard(Policy.from_dict(named))
    assert guard.revoke(world.agent).path == str(world.folder / "elsewhere.json")
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    assert guard.unrevoke(world.agent).changed


def test_a_grant_that_ended_needs_nothing(world, monkeypatch):
    from datetime import timedelta

    from vouch import timefmt

    ended = World.give(world.company_signer, world.agent, seconds=60)
    later = timefmt.utc_now() + timedelta(days=1)
    monkeypatch.setattr(timefmt, "utc_now", lambda: later)
    done = world.guard().revoke(ended)
    assert not done.changed and done.path is None and done.undo is None
    until = ended["validUntil"]
    assert done.message == (
        f"Nothing to do: that grant ended {until[:10]} {until[11:16]} UTC, so no server accepts "
        "it now."
    )
    assert not (world.folder / LIST).exists()


def test_a_policy_with_no_list_yet_is_made_to_name_it(world):
    done = world.guard().revoke(world.agent)
    assert done.changed and "This made a new revoked list" in done.message
    assert load_policy(str(world.policy)).checks.revoked_list == LIST


# -- what is refused --------------------------------------------------------------


@pytest.mark.parametrize(
    "what, words",
    [
        ("", "not a DID or a domain name"),
        ("   ", "not a DID or a domain name"),
        ("did:key:zNotAKey", "is not a whole did:key"),
        ("did:FOO:x", "cannot go on the revoked list"),
        ("did:web:bad host", "not a DID"),
        ("example.com", "example.com is not a DID"),
        ("grant.json", "If it is a grant's file, give it as a path, not as text"),
        (42, "give an agent's DID, a grant, or the grant's file as a path"),
        (None, "give an agent's DID, a grant, or the grant's file as a path"),
        ({"issuer": "did:key:a"}, "that grant holds no grant"),
    ],
)
def test_what_is_no_agent_or_grant_changes_nothing(world, what, words):
    guard = world.guard()
    with pytest.raises(RevokeError, match=re.escape(words)):
        guard.revoke(what)
    assert not (world.folder / LIST).exists()
    assert "revokedList" not in world.policy.read_text()


def test_a_file_that_holds_no_grant(world):
    guard = world.guard()
    (world.folder / "notes.json").write_text('{"hello": 1}')
    with pytest.raises(RevokeError, match="notes.json holds no grant"):
        guard.revoke(Path("notes.json"))
    (world.folder / "broken.json").write_text("{not json")
    with pytest.raises(RevokeError, match="Error reading broken.json"):
        guard.revoke(Path("broken.json"))
    with pytest.raises(RevokeError, match="Error reading missing.json"):
        guard.revoke(Path("missing.json"))
    call = world.by_agent()
    with pytest.raises(RevokeError, match="holds a signed call"):
        guard.revoke(call)
    assert not (world.folder / LIST).exists()


@posix
def test_a_file_named_like_the_agent_does_not_stand_in_for_it(world, monkeypatch):
    """Someone who may put a file in the server's folder names it like their
    own DID, with another grant in it. Text is always the DID."""
    monkeypatch.chdir(world.folder)
    (world.folder / world.agent).write_text(json.dumps(world.passed_on))
    guard = world.guard()
    for done in (guard.revoke(world.agent), revoking.revoke(world.agent, policy=world.policy)):
        assert done.entry["did"] == world.agent
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    answer = call_core(world, world.agent)
    assert answer["entry"]["did"] == world.agent


def call_core(world, what):
    from vouch._corecall import call

    return call("revoked_list_file", {"fn": "revoke", "policy": str(world.policy), "what": what})


def test_a_grant_that_was_changed_is_not_the_one_to_stop(world):
    changed = json.loads(json.dumps(world.grant))
    changed["credentialSubject"]["intent"]["resource"] = "everything"
    with pytest.raises(RevokeError, match="that grant could not be confirmed as its issuer"):
        world.guard().revoke(changed)
    # The core refuses it in the same words, for every other SDK.
    answer = call_core(world, changed)
    assert "nothing was revoked, because that grant could not be confirmed" in answer["error"]
    assert not (world.folder / LIST).exists()


def test_undo_of_what_is_not_on_the_list(world):
    guard = world.guard()
    guard.revoke(world.helper)
    done = guard.unrevoke(world.agent)
    assert not done.changed
    assert done.message == f"Not on the list: {world.agent} ({world.folder / LIST})"


@posix
def test_a_list_that_is_a_link(world, tmp_path):
    guard = world.guard()
    guard.revoke(world.helper)
    os.remove(LIST)
    os.symlink(tmp_path / "gone.json", LIST)
    with pytest.raises(PolicyError, match="leads nowhere"):
        guard.revoke(world.agent)
    with pytest.raises(PolicyError, match="leads nowhere"):
        guard.unrevoke(world.helper)
    assert not (tmp_path / "gone.json").exists()
    # A link to a list of this user's own is followed, and stays a link.
    os.remove(LIST)
    real = world.folder / "real.json"
    real.write_text('{"version": 1, "revoked": []}')
    os.chmod(real, 0o600)
    os.symlink("real.json", LIST)
    assert guard.revoke(world.agent).changed
    assert os.path.islink(LIST) and world.agent in real.read_text()


@posix
def test_a_list_others_may_change_is_refused(world):
    guard = world.guard()
    guard.revoke(world.helper)
    os.chmod(LIST, 0o666)
    with pytest.raises(PolicyError, match="can be changed by other users"):
        guard.unrevoke(world.helper)
    assert world.helper in (world.folder / LIST).read_text()


@posix
@not_root
def test_a_list_this_user_may_not_change(world):
    """What the terminal says, from the call: an agent's process that is not
    the server's owner cannot let anybody in."""
    guard = world.guard()
    guard.revoke(world.agent)
    before = (world.folder / LIST).read_text()
    os.chmod(world.folder, 0o555)
    try:
        with pytest.raises(PolicyError) as refused:
            guard.unrevoke(world.agent)
    finally:
        os.chmod(world.folder, 0o755)
    assert str(refused.value) == f"cannot change {world.folder}: Permission denied"
    assert (world.folder / LIST).read_text() == before
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    # The core says the same, for every other SDK.
    from vouch._corecall import call

    os.chmod(world.folder, 0o555)
    try:
        answer = call(
            "revoked_list_file",
            {"fn": "unrevoke", "policy": str(world.policy), "what": world.agent},
        )
    finally:
        os.chmod(world.folder, 0o755)
    assert answer["error"] == f"cannot change {world.folder}: Permission denied"


def _revoke_in_another_process(policy, did, start):
    start.wait()
    vouch.policy.revoke(did, policy=policy)


@posix
def test_two_processes_at_once_lose_no_entry(world):
    world.guard().revoke(world.helper)  # the policy names its list from now on
    dids = [identity()[0] for _ in range(8)]
    context = multiprocessing.get_context("spawn")
    start = context.Event()
    workers = [
        context.Process(target=_revoke_in_another_process, args=(str(world.policy), did, start))
        for did in dids
    ]
    for worker in workers:
        worker.start()
    start.set()
    for worker in workers:
        worker.join(60)
        assert worker.exitcode == 0
    listed = {entry["did"] for entry in world.guard().revoked()}
    assert listed == {world.helper, *dids}


@posix
def test_python_and_the_core_at_once_lose_no_entry(world):
    """Python's change() and the core's writer take the same lock."""
    from vouch._corecall import call

    world.guard().revoke(world.helper)
    dids = [identity()[0] for _ in range(6)]
    context = multiprocessing.get_context("spawn")
    start = context.Event()
    workers = [
        context.Process(target=_revoke_in_another_process, args=(str(world.policy), did, start))
        for did in dids[:3]
    ]
    for worker in workers:
        worker.start()
    start.set()
    for did in dids[3:]:
        answer = call(
            "revoked_list_file", {"fn": "revoke", "policy": str(world.policy), "what": did}
        )
        assert answer["changed"], answer
    for worker in workers:
        worker.join(60)
        assert worker.exitcode == 0
    assert {e["did"] for e in world.guard().revoked()} == {world.helper, *dids}


def test_a_stopped_agent_is_refused_in_another_process(world):
    """A guard in a second process, already running, refuses from its next
    call on."""
    world.guard().revoke(world.helper)
    world.guard().unrevoke(world.helper)
    # The second process runs with the real defaults, and this world signs
    # with Ed25519 alone: its policy says it accepts that.
    written = json.loads(Path(world.policy).read_text())
    written.setdefault("credential", {})["requirePostQuantum"] = False
    Path(world.policy).write_text(json.dumps(written))
    script = (
        "import sys, json\n"
        "from vouch.guard import Call, Guard\n"
        "from vouch.policy import load_policy\n"
        "from vouch.replay import MemoryReplayStore\n"
        "guard = Guard(load_policy(sys.argv[1]), replay_store=MemoryReplayStore())\n"
        "for line in sys.stdin:\n"
        "    d = guard.check(json.loads(line), Call('read', 'reports/q3'))\n"
        "    print(d.allowed, d.reason, flush=True)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    server = subprocess.Popen(
        [sys.executable, "-c", script, str(world.policy)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
        cwd=world.folder,
    )
    try:

        def ask():
            server.stdin.write(json.dumps(world.by_agent()) + "\n")
            server.stdin.flush()
            return server.stdout.readline().strip()

        assert ask() == "True None"
        world.guard().revoke(world.agent)
        assert ask() == "False credential revoked"
        world.guard().unrevoke(world.agent)
        assert ask() == "True None"
    finally:
        server.stdin.close()
        server.wait(30)


# -- an agent cannot reach it ------------------------------------------------------

#: Names that change a revoked list. Only the owner's own code calls them.
_CHANGERS = re.compile(
    r"\b(revoking|change_list|use_list|_revoked\.change|[uU]nrevoke|RevokedListFile|"
    r"revoked_list_file|revokedChange)\b|(guard|policy|[gG]uard\w*)\.[rR]evoke\("
)

#: The files that define the owner's calls in a package an agent's server also
#: uses. Each defines the calls only; the test below shows nothing calls them.
_OWNERS_API = {"guard_revoke.go"}

#: Where an agent can reach a server: MCP tools, sidecar routes, remote calls.
_REACHABLE = [
    "vouch/servers",
    "vouch/integrations",
    "packages/vouch-mcp-signer",
    "packages/vouch-mcp-ts/src",
    "packages/sdk-ts/src/sidecar",
    "go-sidecar/signer",
    "go-sidecar/cmd",
]


def test_no_tool_route_or_remote_call_changes_the_list():
    found = []
    for place in _REACHABLE:
        for path in sorted((ROOT / place).rglob("*")):
            test_file = re.search(r"(_test\.go|\.test\.ts|/tests?/)", str(path))
            if path.name in _OWNERS_API:
                continue
            if path.suffix not in (".py", ".ts", ".go") or test_file:
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                if _CHANGERS.search(line) and not line.lstrip().startswith(("#", "//", "*")):
                    found.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    assert found == []


def test_the_mcp_signer_offers_no_tool_that_revokes():
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer

    names = [tool.name for tool in mcp_signer.mcp._tool_manager.list_tools()]
    assert names and not [name for name in names if "revok" in name.lower()]


# -- the lock every language takes ---------------------------------------------------


def _place() -> str:
    """This computer, as it started last, and this namespace, as a lock file
    holds them."""
    from vouch.policy._edit import lock_text

    host, boot, space, *_ = lock_text().rstrip("\n").partition("@")[2].split("/")
    return f"{host}/{boot}/{space}"


def _aged(file, seconds: float) -> None:
    then = time.time() - seconds
    os.utime(file, (then, then))


@posix
def test_a_lock_its_program_left_behind_is_taken_away(world):
    lock = world.folder / ".vouch-revoked.lock"
    lock.write_text(f"2147483646@{_place()}/1/none/0\n")  # a program here that ended
    _aged(lock, 5)
    assert world.guard().revoke(world.agent).changed
    assert not lock.exists()
    # One that names no program counts as left behind only when it is old.
    lock.write_text("")
    _aged(lock, 120)
    assert world.guard().unrevoke(world.agent).changed
    # Only the list and the policy are left, beside the guard's own audit trail.
    left = sorted(p.name for p in world.folder.iterdir() if not p.name.startswith("vouch-audit"))
    assert left == ["vouch-policy.json", LIST]


@posix
def test_a_lock_is_never_taken_away_in_its_first_two_seconds(world):
    lock = world.folder / ".vouch-revoked.lock"
    lock.write_text(f"2147483646@{_place()}/1/none/0\n")
    started = time.monotonic()
    assert world.guard().revoke(world.agent).changed
    assert time.monotonic() - started >= 1.5


@posix
def test_a_lock_nobody_here_can_ask_about_stays_and_its_file_is_named(world, monkeypatch):
    from vouch.policy import _edit

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.3)
    lock = world.folder / ".vouch-revoked.lock"
    host, boot, space = _place().split("/")
    for text in (
        f"7@another-computer/another-boot/{space}/1/none/0\n",
        f"7@{host}/{boot}/1/1/none/0\n",  # a container on a file system without flock
    ):
        lock.write_text(text)
        _aged(lock, 3 * 86_400)
        with pytest.raises(PolicyError, match="another program keeps the folder .* locked") as no:
            world.guard().revoke(world.agent)
        assert f"If the program that made {lock} has ended" in str(no.value)
        assert str(no.value).endswith("delete that file")
        assert lock.read_text() == text
    if sys.platform.startswith("linux") and os.major(world.folder.stat().st_dev):
        # A container with a boot id of its own, on this disk: whoever holds
        # the flock now knows that its program has ended.
        lock.write_text(f"7@another-name/another-boot/{space}/1/flock/0\n")
        _aged(lock, 3)
        assert world.guard().revoke(world.agent).changed
        assert not lock.exists()
        assert world.guard().unrevoke(world.agent).changed
    else:
        lock.unlink()
    assert world.guard().revoke(world.agent).changed


@posix
def test_a_lock_node_made_elsewhere_goes_after_ten_minutes(world, monkeypatch):
    from vouch.policy import _edit

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.3)
    lock = world.folder / ".vouch-revoked.lock"
    lock.write_text("7@another-name/another-boot/1/1/node/0\n")
    _aged(lock, 540)
    with pytest.raises(PolicyError, match="goes away by itself 10 minutes after it was made"):
        world.guard().revoke(world.agent)
    assert lock.exists()
    _aged(lock, 660)
    assert world.guard().revoke(world.agent).changed
    assert not lock.exists()


@posix
def test_a_change_whose_lock_is_another_one_by_now_writes_nothing(world, monkeypatch):
    from vouch.policy import _edit

    guard = world.guard()
    guard.revoke(world.agent)
    before = (world.folder / LIST).read_bytes()
    lock = world.folder / ".vouch-revoked.lock"
    real = os.fsync
    turns = []

    def synced(fd):
        turns.append(fd)
        lock.write_text("another@change\n")
        _aged(lock, 660)
        return real(fd)

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 2.0)
    monkeypatch.setattr(_edit.os, "fsync", synced)
    with pytest.raises(PolicyError) as no:
        guard.unrevoke(world.agent)
    monkeypatch.setattr(_edit.os, "fsync", real)
    assert str(no.value).endswith(
        f"another program took over the lock {lock} before {world.folder / LIST} was changed, "
        "so it was not changed. Try again"
    )
    # It started again for as long as it waits for its turn.
    assert len(turns) > 1
    assert (world.folder / LIST).read_bytes() == before
    assert lock.read_text() == "another@change\n"
    assert not list(world.folder.glob("*.tmp"))


@posix
def test_a_change_that_lost_its_new_file_starts_again(world, monkeypatch):
    from vouch.policy import _edit

    world.guard().revoke("did:web:other.example")
    lock = world.folder / ".vouch-revoked.lock"
    real = os.replace
    turns = []

    def replaced(new, old):
        turns.append(new)
        if len(turns) == 1:
            # Another change came between the look at the lock and this rename.
            os.unlink(lock)
            os.unlink(new)
        return real(new, old)

    monkeypatch.setattr(_edit.os, "replace", replaced)
    assert world.guard().revoke(world.agent).changed
    assert len(turns) == 2
    assert [e["did"] for e in world.guard().revoked()] == ["did:web:other.example", world.agent]


@posix
def test_a_lock_that_cannot_be_written_is_not_left_behind(world, monkeypatch):
    import errno

    from vouch.policy import _edit

    real = os.fdopen

    def full(fd, *args, **kwargs):
        handle = real(fd, *args, **kwargs)

        class Full:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                handle.close()

            def write(self, _text):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

        return Full()

    monkeypatch.setattr(_edit.os, "fdopen", full)
    with pytest.raises(PolicyError, match="No space left on device"):
        world.guard().revoke(world.agent)
    monkeypatch.setattr(_edit.os, "fdopen", real)
    assert not (world.folder / ".vouch-revoked.lock").exists()


def test_access_denied_on_the_lock_file_is_waited_out_and_other_errors_refuse(world, monkeypatch):
    import errno

    from vouch.policy import _edit

    real = os.open

    def failing(code: int, times: int):
        left = [times]

        def opened(path, *args, **kwargs):
            if str(path).endswith(".vouch-revoked.lock") and left[0] > 0:
                left[0] -= 1
                raise OSError(code, os.strerror(code), path)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(_edit.os, "open", opened)

    # As on Windows while a lock file is let go: a few refusals, then it is free.
    for code in (errno.EACCES, errno.EPERM, errno.EBUSY):
        failing(code, 3)
        assert world.guard().revoke(world.agent).changed
        assert world.guard().unrevoke(world.agent).changed
    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.3)
    failing(errno.EACCES, 10**9)
    with pytest.raises(PolicyError, match="another program keeps the folder .* locked"):
        world.guard().revoke(world.agent)
    failing(errno.EIO, 1)
    with pytest.raises(PolicyError, match=f"cannot change {world.folder}: Input/output error"):
        world.guard().revoke(world.agent)
    monkeypatch.setattr(_edit.os, "open", real)
    assert world.guard().revoked() == ()


@posix
def test_a_lock_held_by_a_running_program_is_waited_for(world, monkeypatch):
    from vouch.policy import _edit

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.3)
    lock = world.folder / ".vouch-revoked.lock"
    lock.write_text(_edit.lock_text())  # running, however old the file is
    _aged(lock, 3600)
    guard = world.guard()
    with pytest.raises(PolicyError, match="another program keeps the folder .* locked"):
        guard.revoke(world.agent)
    assert lock.exists() and not (world.folder / LIST).exists()


@posix
def test_every_new_file_of_another_change_goes_and_nothing_else(world):
    guard = world.guard()
    guard.revoke(world.agent)
    left = world.folder / f"{LIST}.0123456789abcdef.tmp"
    other = world.folder / f"{LIST}.notours.tmp"
    link = world.folder / f"{LIST}.fedcba9876543210.tmp"
    inside = world.folder / f"{LIST}.fedcba9876543211.tmp"
    left.write_text("{}")
    other.write_text("{}")
    link.symlink_to(other)
    inside.mkdir()
    guard.unrevoke(world.agent)
    assert not left.exists()
    assert other.read_text() == "{}" and link.is_symlink() and inside.is_dir()


def test_a_list_named_from_the_working_folder_stays_the_guards(world, monkeypatch, tmp_path):
    """A guard built in code with a list named from the working folder changes
    the list it reads, wherever the program is when it calls revoke."""
    monkeypatch.chdir(world.folder)
    document = json.loads(world.policy.read_text())
    named = {**document, "checks": {"revokedList": "here.json"}}
    (world.folder / "here.json").write_text('{"version": 1, "revoked": []}')
    os.chmod(world.folder / "here.json", 0o600)
    guard = world.guard(Policy.from_dict(named))
    monkeypatch.chdir(tmp_path)
    done = guard.revoke(world.agent)
    assert done.path == str(world.folder / "here.json")
    assert verdict(guard.check(world.by_agent(), world.call)) == AGENT
    assert not (tmp_path / "here.json").exists()
