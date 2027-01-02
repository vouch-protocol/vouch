"""The family view: the owner sees who made whom, what each may do, what
each has used, and who is quiet or stopped, from the vitals service that
counts the job. Read-only, for the owner only.

The story is Ram's: one lead and 20 helpers under one card, 100 lookups at a
limit of 20 different customers, 20 emails at a limit of 1, one helper that
goes quiet, and one stop.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from harness import COUNTED, LOOKUP_LIMIT, TARGET, Settings, Swarm, signers_on  # noqa: E402


HELPER_ACTIONS = ("crm_lookup", "read_file", "run_tests")


@pytest.fixture
def swarm():
    s = Swarm(Settings(seed=7, helpers=20, guards=3))
    s.start_vitals()
    s.make_guards()
    try:
        yield s
    finally:
        s.stop_vitals()


def _call(swarm: Swarm, agent: Any, action: str, arguments: Dict[str, Any], guard: int = 0) -> Any:
    from vouch.job._rules import call_resource

    with signers_on(swarm.clock):
        credential = agent.identity.sign(
            action=action,
            target=TARGET,
            resource=call_resource(swarm.card_id, arguments),
            parent_credential=agent.chain,
        )
    planned = (agent, swarm.guards[guard % len(swarm.guards)], action, arguments, credential, False)
    return swarm.do_call(planned)


def _owner_store(swarm: Swarm) -> Any:
    from vouch.job.vitals import VitalsJobStore

    return VitalsJobStore.of(
        f"http://127.0.0.1:{swarm.port}", swarm.card, vitals_did=swarm.vitals.did
    )


def _family(swarm: Swarm) -> Dict[str, Any]:
    from vouch.job.family import family_as

    with signers_on(swarm.clock):
        return family_as(_owner_store(swarm), swarm.owner, swarm.card)


def _story(swarm: Swarm, before_the_wait: Callable[[], None] = lambda: None) -> Dict[str, int]:
    """Ram's story, up to the stop. Returns what ran. ``before_the_wait``
    runs before the clock moves on two minutes."""
    swarm.make_helpers(20)
    lead, helpers = swarm.agents[0], swarm.agents[1:]
    quiet = helpers[-1]
    # Everyone reads a file first, so the whole family shows.
    for n, agent in enumerate(swarm.agents):
        assert _call(swarm, agent, "read_file", {"path": "acme-app/a.py"}, n).allowed
    # 100 lookups of 100 customers, spread over the family but the quiet one.
    # Told the line is full, each agent leaves it.
    ran = {"lookups": 0, "lookups_left": 0, "emails": 0, "email_refused": 0, "left": 0}
    for n in range(100):
        agent = swarm.agents[n % (len(swarm.agents) - 1)]
        decision = _call(swarm, agent, "crm_lookup", {"customer_id": f"C{n + 1}"}, n)
        if decision is None:
            ran["lookups_left"] += 1
            continue
        ran["lookups"] += bool(decision.allowed)
    # 20 emails by the lead, at a limit of 1. Told the line is full, an
    # honest agent leaves it (a guard counts repeated tries, and pauses an
    # agent that keeps trying).
    for n in range(20):
        decision = _call(swarm, lead, "send_email", {"to": "asha@acme.com"}, n)
        if decision is None:
            ran["left"] += 1
            continue
        ran["emails"] += bool(decision.allowed)
        ran["email_refused"] += decision.code == "job_full"
    # The quiet helper says nothing for 2 minutes while the rest go on.
    before_the_wait()
    swarm.clock.advance(120)
    for n, agent in enumerate(swarm.agents):
        if agent is not quiet:
            assert _call(swarm, agent, "run_tests", {}, n).allowed
    return ran


def test_the_tree_matches_the_counter_after_rams_story(swarm):
    ran = _story(swarm)
    lead, helpers = swarm.agents[0], swarm.agents[1:]
    view = _family(swarm)
    assert view["count"] == 21 and view["helpers"] == 20 and view["depth"] == 1
    members = {m["did"]: m for m in view["members"]}
    assert set(members) == {a.identity.did for a in swarm.agents}
    # Who made whom: the lead under the owner, every helper under the lead.
    assert members[lead.identity.did]["parent"] == swarm.owner.did
    assert members[lead.identity.did]["depth"] == 0
    for h in helpers:
        assert members[h.identity.did]["parent"] == lead.identity.did
        assert members[h.identity.did]["may"] == sorted(HELPER_ACTIONS)
        assert members[h.identity.did]["replica"] is False
    assert members[lead.identity.did]["may"] == sorted(
        ["crm_lookup", "deploy", "read_file", "run_tests", "send_email"]
    )
    # What each used adds up to the counter's own numbers.
    lines = {line["action"]: line for line in view["lines"]}
    assert set(lines) == set(COUNTED) | {"deploy"}
    held = {line["keyHex"]: line for line in swarm.store.read()["lines"]}
    for action, expected in (("crm_lookup", LOOKUP_LIMIT), ("send_email", 1)):
        key = lines[action]["keyHex"]
        per_member = sum((m.get("used") or {}).get(key, 0) for m in view["members"])
        assert per_member == held[key]["n"] == lines[action]["used"] == expected
        assert lines[action]["limit"] == expected
    assert ran == {
        "lookups": LOOKUP_LIMIT,
        "lookups_left": 60,
        "emails": 1,
        "email_refused": 1,
        "left": 18,
    }
    assert members[lead.identity.did]["used"][lines["send_email"]["keyHex"]] == 1
    # Every refusal is on the member that made it.
    refused = sum(m["refused"] for m in view["members"])
    assert members[lead.identity.did]["refused"] >= 1
    assert refused == sum(n for k, n in swarm.tally.refused.items() if k.endswith(":job_full"))
    # The quiet helper is quiet; the rest run.
    states = {m["did"]: m["state"] for m in view["members"]}
    assert states.pop(helpers[-1].identity.did) == "quiet"
    assert set(states.values()) == {"running"}
    # 20 helpers joined at one moment: unusual, and only information.
    assert view["growth"]["unusual"] is False  # they joined 2 minutes ago
    # One stop: every member shows stopped.
    swarm.owner_stop()
    stopped = _family(swarm)
    assert stopped["stopped"] is True
    assert {m["state"] for m in stopped["members"]} == {"stopped"}


def test_growth_shows_as_information_and_blocks_nothing(swarm):
    swarm.make_helpers(20)
    for n, agent in enumerate(swarm.agents):
        assert _call(swarm, agent, "read_file", {"path": "acme-app/a.py"}, n).allowed
    view = _family(swarm)
    assert view["growth"] == {
        "recent": 20,
        "window": 10,
        "unusual": True,
        "text": "20 helpers in 10 s",
    }
    # Nothing was refused for it.
    assert not swarm.tally.refused


def _post(swarm: Swarm, path: str, body: Any, headers: Any = None) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(body).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{swarm.port}{path}",
        data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _get(swarm: Swarm, path: str, headers: Any = None) -> Tuple[int, bytes]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{swarm.port}{path}", headers=headers or {}, method="GET"
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _said(swarm: Swarm, asked: Dict[str, Any], reply: Dict[str, Any]) -> Dict[str, Any]:
    """What the vitals service said in its signed family answer to ``asked``."""
    with signers_on(swarm.clock):
        return _owner_store(swarm)._verified("family", asked, reply["answer"])


def _session(swarm: Swarm, code: str) -> Tuple[int, str, str, str]:
    """Trade a page code: ``(status, token, browser cookie, Set-Cookie)``."""
    request = urllib.request.Request(
        f"http://127.0.0.1:{swarm.port}/family/session",
        data=json.dumps({"code": code}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            set_cookie = response.headers.get("set-cookie") or ""
            body = json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, "", "", ""
    cookie = set_cookie.split(";", 1)[0]
    return 200, body["token"], cookie, set_cookie


def _read(swarm: Swarm, by: Any, card_id: str = "") -> Dict[str, Any]:
    with signers_on(swarm.clock):
        return by._signer.sign(
            action="read_job_family",
            target=swarm.vitals.did,
            resource=f"family/{card_id or swarm.card_id}",
            valid_seconds=60,
        )


def test_only_the_owner_reads_and_each_read_works_once(swarm):
    from vouch import AgentIdentity

    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    # The owner's read works.
    body = {"card": swarm.card, "read": _read(swarm, swarm.owner)}
    status, reply = _post(swarm, "/family", body)
    assert status == 200 and _said(swarm, body, reply)["family"]["count"] == 1
    # The answer is good for this read only.
    other = {"card": swarm.card, "read": _read(swarm, swarm.owner)}
    with pytest.raises(ValueError, match="another request"):
        _said(swarm, other, reply)
    # The same read again is a replay: refused.
    status, reply = _post(swarm, "/family", body)
    assert (status, reply["reasons"]) == (403, ["not_the_owners_read"])
    # Anyone else is refused: the lead, a stranger.
    for who in (swarm.lead, AgentIdentity(persist=False)):
        status, reply = _post(swarm, "/family", {"card": swarm.card, "read": _read(swarm, who)})
        assert (status, reply["reasons"]) == (403, ["not_the_owners_read"])
    # The owner's read of another card does not read this one.
    other = _read(swarm, swarm.owner, card_id="1" * 22)
    status, _ = _post(swarm, "/family", {"card": swarm.card, "read": other})
    assert status == 403
    # No read at all, or a read in another shape.
    assert _post(swarm, "/family", {"card": swarm.card})[0] == 400
    assert _post(swarm, "/family", {"card": swarm.card, "read": "x"})[0] == 403


def test_the_page_code_works_once_and_never_rides_in_the_query(swarm):
    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    asked = {"card": swarm.card, "read": _read(swarm, swarm.owner)}
    status, reply = _post(swarm, "/family/code", asked)
    assert status == 200
    code = _said(swarm, asked, reply)["code"]
    status, token, cookie, set_cookie = _session(swarm, code)
    assert status == 200
    # The token is bound to the first browser: a cookie no script can read.
    flags = set_cookie.lower()
    assert "httponly" in flags and "samesite=strict" in flags and "path=/family" in flags
    # A code works once, and the card's stream hears of each try.
    assert _session(swarm, code)[0] == 403
    assert _post(swarm, "/family/session", {"code": "made-up-code"})[0] == 403
    (digest,) = list(swarm.counter.family._cards)
    heard = [d for _, n, d in swarm.counter.family._cards[digest].events if n == "viewer"]
    assert [sorted(d) for d in heard] == [["at", "opened"], ["at", "refused"]]
    # The token reads the family, by header only, from that browser only.
    nonce = "n" * 24
    mine = {"Authorization": f"Bearer {token}", "Cookie": cookie, "X-Family-Nonce": nonce}
    status, body = _get(swarm, "/family", mine)
    assert status == 200
    signed = json.loads(body)["answer"]
    with signers_on(swarm.clock):
        store = _owner_store(swarm)
        said = store._verified("family", {"view": token, "nonce": nonce}, signed)
        # Bound to that connection's nonce: no answer to another.
        with pytest.raises(ValueError, match="another request"):
            store._verified("family", {"view": token, "nonce": "m" * 24}, signed)
    assert said["family"]["count"] == 1
    # Each page asks with a fresh nonce.
    assert _get(swarm, "/family", {**mine, "X-Family-Nonce": "short"})[0] == 401
    assert _get(swarm, "/family", {"Authorization": f"Bearer {token}", "Cookie": cookie})[0] == 401
    assert (
        _get(swarm, "/family", {"Authorization": f"Bearer {token}", "X-Family-Nonce": nonce})[0]
        == 401
    )
    name = cookie.split("=", 1)[0]
    other = {
        "Authorization": f"Bearer {token}",
        "Cookie": f"{name}=someone-elses",
        "X-Family-Nonce": nonce,
    }
    assert _get(swarm, "/family", other)[0] == 401
    assert _get(swarm, "/family/events", other)[0] == 401
    assert _get(swarm, f"/family?token={token}", {"Cookie": cookie})[0] == 401
    assert _get(swarm, f"/family/events?token={token}", {"Cookie": cookie})[0] == 401
    assert (
        _get(swarm, "/family", {"Authorization": "Bearer not-a-token", "Cookie": cookie})[0] == 401
    )
    # The page and its token routes answer only names of this machine.
    for path in ("/family/view", "/family"):
        status, _ = _get(swarm, path, {**mine, "Host": "evil.example"})
        assert status == 403
    status, page = _get(swarm, "/family/view")
    assert status == 200 and b"{{NONCE}}" not in page


def test_the_page_routes_answer_only_this_machine():
    from types import SimpleNamespace

    from vouch.servers.vitals.family import _loopback_request

    def asking(client: str, host: str) -> Any:
        return SimpleNamespace(client=SimpleNamespace(host=client), headers={"host": host})

    assert _loopback_request(asking("127.0.0.1", "127.0.0.1:8088"))
    assert _loopback_request(asking("::1", "localhost:8088"))
    assert not _loopback_request(asking("10.0.0.5", "127.0.0.1:8088"))
    assert not _loopback_request(asking("127.0.0.1", "vitals.example.com"))
    assert not _loopback_request(SimpleNamespace(client=None, headers={"host": "127.0.0.1"}))
    # Through a proxy on this machine: never taken as this machine.
    proxied = asking("127.0.0.1", "127.0.0.1:8088")
    proxied.headers["x-forwarded-for"] = "203.0.113.9"
    assert not _loopback_request(proxied)


def test_the_stream_sends_every_change_in_order(swarm):
    from vouch.job.family import family_events_as

    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    got: List[Tuple[Any, str, Dict[str, Any]]] = []
    done = threading.Event()

    def follow() -> None:
        events = family_events_as(_owner_store(swarm), swarm.owner, swarm.card)
        for event in events:
            got.append(event)
            if event[1] == "stop":
                break
        done.set()

    # Each change is checked as it comes, on the run's clock: hold the
    # signers on it for the whole test, from this thread only.
    with signers_on(swarm.clock):
        _follow_the_story(swarm, follow, got, done)


def _follow_the_story(swarm: Swarm, follow: Any, got: List[Any], done: threading.Event) -> None:
    reader = threading.Thread(target=follow, daemon=True)
    reader.start()
    for _ in range(100):
        if got:
            break
        time.sleep(0.05)
    assert got and got[0][1] == "snapshot"

    def caught_up() -> None:
        # A change read after it ran out is refused, so the reader must have
        # every change so far before the clock moves on.
        last = _family(swarm)["seq"]
        until = time.monotonic() + 60
        while got[-1][0] < last and reader.is_alive() and time.monotonic() < until:
            time.sleep(0.05)
        assert got[-1][0] >= last, "the reader fell behind the stream"

    ran = _story(swarm, caught_up)
    time.sleep(1.5)  # a sweep sees the quiet helper
    swarm.owner_stop()
    assert done.wait(20), "the stream never sent the stop"
    names = [name for _, name, _ in got]
    ids = [seq for seq, _, _ in got]
    # In order, with nothing left out: each id is the one before plus one.
    assert ids == list(range(ids[0], ids[0] + len(ids)))
    assert names.count("member") == 20  # the lead was in the snapshot
    counts = [d for _, n, d in got if n == "count"]
    lookup_key = next(
        line["keyHex"] for line in got[0][2]["lines"] if line["action"] == "crm_lookup"
    )
    lookups = [d for d in counts if d["keyHex"] == lookup_key]
    assert len(lookups) == LOOKUP_LIMIT
    assert [d["lineUsed"] for d in lookups] == list(range(1, LOOKUP_LIMIT + 1))
    assert sum(1 for _, n, _ in got if n == "refusal") >= ran["email_refused"]
    quiet = swarm.agents[-1].identity.did
    assert any(n == "state" and d["did"] == quiet and d["state"] == "quiet" for _, n, d in got)
    assert names[-1] == "stop"


def _kept(counter: Any, tmp_path: Any) -> Any:
    """A family watch that keeps each record in ``tmp_path/family`` and the
    copies of their heads in ``tmp_path/counter``, as ``vouch vitals`` does
    in its data folder and the job counter's folder."""
    from vouch.servers.vitals.family import FamilyWatch

    return FamilyWatch(
        counter, folder=str(tmp_path / "family"), anchor_folder=str(tmp_path / "counter")
    )


def _record(tmp_path: Any) -> Path:
    (path,) = list((tmp_path / "family").glob("*.jsonl"))
    return path


def _aside(tmp_path: Any) -> List[str]:
    """The names of the record parts set aside, without their time."""
    names = [p.name for p in tmp_path.rglob("*.refused")]
    return sorted(".".join(n.split(".")[:-2]) for n in names)


def test_a_restart_keeps_the_family(tmp_path):
    """A vitals service with a data folder reads the family back after a
    restart."""
    from vouch.servers.vitals.family import FamilyWatch

    s = Swarm(Settings(seed=3, helpers=3, guards=1))
    # Counts reach the watch the counter names; this one keeps a file.
    watch = _kept(s.counter, tmp_path)
    s.start_vitals()
    s.make_guards()
    try:
        s.make_helpers(3)
        for n in range(8):
            _call(s, s.agents[n % 4], "crm_lookup", {"customer_id": f"C{n}"}, n)
        (digest,) = list(watch._cards)
        before = watch.snapshot(digest)
    finally:
        s.stop_vitals()
    again = _kept(s.counter, tmp_path)
    after = again.snapshot(digest)
    assert before["count"] == 4
    for key in ("count", "helpers", "depth"):
        assert after[key] == before[key]
    assert [m["used"] for m in after["members"]] == [m["used"] for m in before["members"]]


def test_vouch_job_watch_prints_the_tree_and_the_page_link(tmp_path, monkeypatch, capsys):
    """``vouch job watch <card> --vitals URL --once``: the owner's saved key
    signs the read; the tree and a one-time link come out."""
    from harness import BODY, Agent

    from vouch import cli
    from vouch.job._rules import issue_card
    from vouch.keys import KeyManager
    from vouch.signer import Signer

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.setenv("VOUCH_VAULT", "none")
    keys = str(tmp_path / ".vouch" / "keys")
    orig_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: orig_init(self, keys))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    capsys.readouterr()
    did = KeyManager().list_identities()[0]["did"]
    owner = Signer.from_keypair(KeyManager().load_identity(did, None))

    s = Swarm(Settings(seed=5, helpers=2, guards=1))
    s.owner = owner
    s.counter._owners = [did]
    with signers_on(s.clock):
        s.card = issue_card(owner, s.lead.did, BODY, store_id=s.store.store_id, target=TARGET)
    s.card_id = s.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    s.agents = [Agent(s.lead, s.card, s.agents[0].actions, "lead")]
    s.start_vitals()
    s.make_guards()
    try:
        s.make_helpers(2)
        for n, agent in enumerate(s.agents):
            assert _call(s, agent, "read_file", {"path": "acme-app/a.py"}, n).allowed
        card_file = tmp_path / "card.json"
        card_file.write_text(json.dumps(s.card), "utf-8")
        url = f"http://127.0.0.1:{s.port}"
        with signers_on(s.clock):
            code = cli.main(
                [
                    "job",
                    "watch",
                    str(card_file),
                    "--vitals",
                    url,
                    "--once",
                    "--vitals-did",
                    s.vitals.did,
                    # The services of these tests sign with Ed25519 alone.
                    "--no-require-post-quantum",
                ]
            )
        out = capsys.readouterr().out
    finally:
        s.stop_vitals()
    assert code == 0, out
    assert f"{url}/family/view#code=" in out
    assert "1 lead, 2 helpers" in out
    lines = [line.strip() for line in out.splitlines()]
    assert sum(1 for line in lines if line.startswith("helper ")) == 2
    assert sum(1 for line in lines if line.startswith("lead ")) == 1


def test_the_terminal_view_prints_no_escape_codes_an_agent_sent():
    from vouch.cli._watch import Family

    family = Family({"title": "Job", "members": [{"did": "did:key:zLead", "parent": None}]})
    said = family.apply(
        "refusal",
        {"did": "did:key:zLead", "action": "pay\x1b[2J\x1b]0;owned\x07\u202e", "reason": "r\r\n"},
    )
    assert "\x1b" not in said and "\u202e" not in said and "\r" not in said
    assert said == "! lead zLead tried pay[2J]0;owned: refused (r)"


def _recorded(tmp_path: Any, seed: int = 4) -> Tuple[Swarm, Any, str]:
    """A run of 4 agents whose family is kept in ``tmp_path``."""
    s = Swarm(Settings(seed=seed, helpers=3, guards=1))
    watch = _kept(s.counter, tmp_path)
    s.start_vitals()
    s.make_guards()
    s.make_helpers(3)
    for n in range(4):
        assert _call(s, s.agents[n], "read_file", {"path": "acme-app/a.py"}, n).allowed
    (digest,) = list(watch._cards)
    return s, watch, digest


def test_a_card_put_aside_comes_back_whole_and_a_torn_last_line_is_cut(tmp_path, monkeypatch):
    """Past MAX_CARDS a card's record is put aside; when the card is used
    again it is read back from its file, whole. A last line cut short by a
    crash is cut off, and the record still checks out."""
    from vouch.servers.vitals import family as fam_mod

    s, watch, digest = _recorded(tmp_path)
    try:
        assert watch.snapshot(digest)["count"] == 4
        monkeypatch.setattr(fam_mod, "MAX_CARDS", 0)
        with watch._lock:
            watch._keep(watch._cards[digest])
        assert digest not in watch._cards
        monkeypatch.setattr(fam_mod, "MAX_CARDS", 64)
        assert _call(s, s.agents[0], "run_tests", {}).allowed
        assert watch.snapshot(digest)["count"] == 4
    finally:
        s.stop_vitals()
    path = _record(tmp_path)
    with open(path, "a", encoding="utf-8") as f:
        f.write('{"t":"m","did":"did:key:z6MkTorn')
    again = _kept(s.counter, tmp_path)
    assert again.snapshot(digest)["count"] == 4
    assert path.read_text().endswith("\n")
    assert sum(1 for line in path.read_text().splitlines() if '"t":"card"' in line) == 1
    assert _aside(tmp_path) == []


@pytest.mark.parametrize(
    "change",
    ["a line added", "a line changed", "a line taken out", "a line moved", "not JSON"],
)
def test_a_record_that_does_not_check_out_is_never_read(tmp_path, change):
    """Each line of the record is signed by the vitals key over the line
    before it. A record changed in any way is set aside and never read."""
    s, watch, digest = _recorded(tmp_path)
    s.stop_vitals()
    path = _record(tmp_path)
    lines = path.read_text().splitlines()
    if change == "a line added":
        lines.append('{"t":"m","did":"did:key:z6MkForged","at":1,"sig":"AAAA"}')
    elif change == "a line changed":
        n = next(i for i, line in enumerate(lines) if '"t":"m"' in line)
        lines[n] = lines[n].replace('"did":"did:key:', '"did":"did:key:zForged', 1)
    elif change == "a line taken out":
        del lines[2]
    elif change == "a line moved":
        lines[1], lines[2] = lines[2], lines[1]
    else:
        lines.insert(2, "{not json")
    path.write_text("\n".join(lines) + "\n")
    again = _kept(s.counter, tmp_path)
    assert again.snapshot(digest) is None
    assert not path.exists()
    assert _aside(tmp_path) == sorted(
        [path.name, path.name + ".head", "family-" + path.stem + ".json"]
    )


def test_a_record_signed_by_another_vitals_service_is_never_read(tmp_path):
    s, watch, digest = _recorded(tmp_path)
    s.stop_vitals()
    other = Swarm(Settings(seed=9, helpers=1, guards=1))
    assert other.counter.vitals != s.counter.vitals
    watch = _kept(other.counter, tmp_path)
    assert watch.snapshot(digest) is None
    assert list((tmp_path / "family").glob("*.jsonl")) == []
    assert len(_aside(tmp_path)) == 3


@pytest.mark.parametrize("cut", [1, 3])
def test_a_record_cut_short_at_its_end_is_refused(tmp_path, cut, monkeypatch):
    """The record's head, kept beside it and in the counter's folder, names
    its length and last line. Whole lines cut off the end are noticed."""
    from vouch.servers.vitals import family as fam_mod

    said: List[str] = []
    monkeypatch.setattr(fam_mod.logger, "warning", lambda text, *a: said.append(text % a))

    s, watch, digest = _recorded(tmp_path)
    s.stop_vitals()
    path = _record(tmp_path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:-cut]) + "\n")
    again = _kept(s.counter, tmp_path)
    assert again.snapshot(digest) is None
    assert any("does not end where its head says" in line for line in said), said
    assert len(_aside(tmp_path)) == 3


def test_a_record_taken_away_starts_again_and_says_so(tmp_path):
    s, watch, digest = _recorded(tmp_path)
    s.stop_vitals()
    _record(tmp_path).unlink()
    again = _kept(s.counter, tmp_path)
    s.counter.family = again
    s.start_vitals()
    try:
        assert _call(s, s.agents[0], "run_tests", {}).allowed
    finally:
        s.stop_vitals()
    view = again.snapshot(digest)
    assert view["count"] == 1
    assert "did not check out or is missing" in view["recordNote"]


@pytest.mark.parametrize("put_back", ["record and head", "head only"])
def test_an_older_record_put_back_is_noticed_and_the_view_says_so(tmp_path, put_back):
    """A copy of the record and its head from earlier, put back over the
    newer ones, does not match the copy of the head in the counter's folder:
    the record is set aside and the family view starts again, saying so."""
    import shutil

    s, watch, digest = _recorded(tmp_path)
    path = _record(tmp_path)
    old = tmp_path / "old"
    old.mkdir()
    shutil.copy(path, old / "log")
    shutil.copy(str(path) + ".head", old / "head")
    try:
        assert _call(s, s.agents[0], "crm_lookup", {"customer_id": "C9"}).allowed
    finally:
        s.stop_vitals()
    if put_back == "record and head":
        shutil.copy(old / "log", path)
    shutil.copy(old / "head", str(path) + ".head")
    again = _kept(s.counter, tmp_path)
    assert again.snapshot(digest) is None
    assert len(_aside(tmp_path)) == 3
    s.counter.family = again
    s.start_vitals()
    try:
        assert _call(s, s.agents[0], "run_tests", {}).allowed
    finally:
        s.stop_vitals()
    assert "did not check out or is missing" in again.snapshot(digest)["recordNote"]


def test_a_family_record_on_disk_needs_the_counters_folder(tmp_path):
    from vouch.servers.vitals.family import FamilyWatch

    s = Swarm(Settings(seed=6, helpers=1, guards=1))
    with pytest.raises(ValueError, match="anchor_folder"):
        FamilyWatch(s.counter, folder=str(tmp_path))


def test_refusals_never_crowd_out_members_in_the_record(tmp_path, monkeypatch):
    from vouch.servers.vitals import family as fam_mod

    monkeypatch.setattr(fam_mod, "MAX_REFUSAL_LINES", 3)
    s = Swarm(Settings(seed=6, helpers=1, guards=1))
    watch = _kept(s.counter, tmp_path)
    s.start_vitals()
    s.make_guards()
    try:
        for _ in range(10):
            _call(s, s.agents[0], "send_email", {"to": "asha@acme.com"})
        s.make_helpers(1)
        assert _call(s, s.agents[1], "read_file", {"path": "acme-app/a.py"}).allowed
        (digest,) = list(watch._cards)
    finally:
        s.stop_vitals()
    after = _kept(s.counter, tmp_path).snapshot(digest)
    assert after["count"] == 2


def test_a_revoked_owner_reads_nothing(swarm):
    import asyncio

    from vouch.status.registry import RevocationRecord

    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    asked = {"card": swarm.card, "read": _read(swarm, swarm.owner)}
    reply = _post(swarm, "/family/code", asked)[1]
    _, token, cookie, _ = _session(swarm, _said(swarm, asked, reply)["code"])
    registry = swarm.app.state.revocation
    record = RevocationRecord(did=swarm.owner.did, revoked_at=0, reason="key stolen")
    asyncio.run(registry._local.add_revocation(record))
    status, reply = _post(swarm, "/family", {"card": swarm.card, "read": _read(swarm, swarm.owner)})
    assert status == 403
    page = {"Authorization": f"Bearer {token}", "Cookie": cookie, "X-Family-Nonce": "n" * 24}
    assert _get(swarm, "/family", page)[0] == 401
    # A revoked agent shows as stopped, and so do the helpers below it.
    lead = RevocationRecord(did=swarm.lead.did, revoked_at=0, reason="gone")
    asyncio.run(registry._local.add_revocation(lead))
    (digest,) = list(swarm.counter.family._cards)
    (member,) = swarm.counter.family.snapshot(digest)["members"]
    assert (member["state"], member["why"]) == ("stopped", "revoked")


FAKE_DID = "did:key:z6MkFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake"


@pytest.mark.parametrize("fake", ["unsigned", "another key", "a replayed answer"])
def test_a_fake_service_at_the_same_address_shows_nothing(swarm, fake):
    """Something else answers at the vitals address: it sends a family with
    no signature, signed by another key, or the real service's answer to an
    earlier read. Every read says NOT confirmed, the terminal shows none of
    its family, and no page link is printed."""
    import io
    import socket
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from vouch.cli._watch import watch
    from vouch.job._rules import now_text, rule
    from vouch.job.family import family_as, family_code_as, family_events_as
    from vouch.job.vitals import NotConfirmed, VitalsJobStore

    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    view = {"members": [{"did": FAKE_DID, "parent": None}], "count": 1, "lines": []}
    earlier = {"card": swarm.card, "read": _read(swarm, swarm.owner)}
    replayed = _post(swarm, "/family", earlier)[1]["answer"]
    liar = Swarm(Settings(seed=12, helpers=1, guards=1)).counter

    def answer(body: Dict[str, Any], said: Dict[str, Any]) -> Any:
        if fake == "unsigned":
            return said
        if fake == "a replayed answer":
            return replayed
        return rule(
            "job.countAnswer",
            postQuantum=False,
            vitals=liar.vitals,
            seed=liar._seed,
            kind="family",
            request=body,
            store=swarm.store.store_id,
            said=said,
            now=now_text(swarm.clock()),
        )["answer"]

    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802 - the http.server name
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/family/events":
                said = {"event": {"seq": 1, "name": "snapshot", "data": view}}
                data = json.dumps(answer(body, said)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"id: 1\nevent: snapshot\ndata: " + data + b"\n\n")
                return
            said = {"code": "fake-code-123456"} if self.path == "/family/code" else {"family": view}
            if fake == "unsigned":
                reply = {"ok": True, **said}
            else:
                reply = {"ok": True, "answer": answer(body, said)}
            raw = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = ThreadingHTTPServer(("127.0.0.1", port), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        store = VitalsJobStore.of(
            f"http://127.0.0.1:{port}", swarm.card, vitals_did=swarm.vitals.did
        )
        with signers_on(swarm.clock):
            with pytest.raises(NotConfirmed):
                family_as(store, swarm.owner, swarm.card)
            with pytest.raises(NotConfirmed):
                family_code_as(store, swarm.owner, swarm.card)
            with pytest.raises(NotConfirmed):
                list(family_events_as(store, swarm.owner, swarm.card))
            for once in (True, False):
                out = io.StringIO()
                code = watch(store, swarm.owner, swarm.card, once=once, out=out, colour=True)
                text = out.getvalue()
                assert code == 1
                assert "NOT confirmed" in text and "\x1b[31m" in text
                assert "z6MkFake" not in text and "/family/view#" not in text
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "meddle", ["a change dropped", "a change sent twice", "the snapshot again"]
)
def test_a_change_held_back_or_replayed_on_the_way_says_not_confirmed(swarm, meddle):
    """Something between the owner and the vitals service passes the real
    signed changes on, but drops one, sends one twice, or sends the first
    snapshot again later. Each is NOT confirmed."""
    import http.client
    import socket
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from vouch.job.family import family_events_as
    from vouch.job.vitals import NotConfirmed, VitalsJobStore

    # The four helpers whose calls below are the changes on the way.
    swarm.make_helpers(4)
    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802 - the http.server name
            body = self.rfile.read(int(self.headers["Content-Length"]))
            up = http.client.HTTPConnection("127.0.0.1", swarm.port, timeout=30)
            up.request("POST", self.path, body, {"Content-Type": "application/json"})
            reply = up.getresponse()
            self.send_response(reply.status)
            self.send_header("Content-Type", reply.getheader("Content-Type") or "")
            self.end_headers()
            blocks: List[bytes] = []
            block = b""
            while len(blocks) < 4:
                line = reply.readline()
                if not line:
                    break
                block += line
                if line == b"\n":
                    if not block.startswith(b":"):
                        blocks.append(block)
                        if meddle == "a change dropped" and len(blocks) == 2:
                            block = b""
                            continue
                        self.wfile.write(block)
                        if meddle == "a change sent twice" and len(blocks) == 2:
                            self.wfile.write(block)
                        if meddle == "the snapshot again" and len(blocks) == 3:
                            self.wfile.write(blocks[0])
                        self.wfile.flush()
                    block = b""
            up.close()

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = ThreadingHTTPServer(("127.0.0.1", port), Relay)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    got: List[str] = []
    try:
        store = VitalsJobStore.of(
            f"http://127.0.0.1:{port}", swarm.card, vitals_did=swarm.vitals.did
        )
        with signers_on(swarm.clock):

            def more() -> None:
                time.sleep(0.5)
                for n in range(1, 5):
                    _call(swarm, swarm.agents[n], "read_file", {"path": "acme-app/a.py"}, n)

            threading.Thread(target=more, daemon=True).start()
            with pytest.raises(NotConfirmed, match="missing, repeated or out of order"):
                for _, name, _ in family_events_as(store, swarm.owner, swarm.card):
                    got.append(name)
    finally:
        server.shutdown()
        server.server_close()
    assert got[0] == "snapshot"


def test_after_a_pause_the_watch_reads_the_family_again_by_itself(swarm):
    """A change that waited too long to be read (the terminal was paused)
    has run out. That is no failed check: the watch reads the family again,
    signed and fresh, and goes on. It never says NOT confirmed for it."""
    import http.client
    import io
    import socket
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from vouch.cli._watch import watch
    from vouch.job.vitals import VitalsJobStore

    assert _call(swarm, swarm.agents[0], "read_file", {"path": "acme-app/a.py"}).allowed
    held = threading.Event()
    resume = threading.Event()
    opened: List[int] = []

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802 - the http.server name
            opened.append(1)
            first = len(opened) == 1
            body = self.rfile.read(int(self.headers["Content-Length"]))
            up = http.client.HTTPConnection("127.0.0.1", swarm.port, timeout=30)
            up.request("POST", self.path, body, {"Content-Type": "application/json"})
            reply = up.getresponse()
            self.send_response(reply.status)
            self.send_header("Content-Type", reply.getheader("Content-Type") or "")
            self.end_headers()
            block, sent = b"", 0
            while True:
                line = reply.readline()
                if not line:
                    break
                block += line
                if line != b"\n":
                    continue
                if first and sent == 1:
                    # The terminal is paused: this change waits to be read.
                    held.set()
                    resume.wait(20)
                self.wfile.write(block)
                self.wfile.flush()
                block, sent = b"", sent + 1
                if sent == (2 if first else 1):
                    break
            up.close()

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = ThreadingHTTPServer(("127.0.0.1", port), Relay)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = io.StringIO()
    result: List[int] = []
    try:
        store = VitalsJobStore.of(
            f"http://127.0.0.1:{port}", swarm.card, vitals_did=swarm.vitals.did
        )
        with signers_on(swarm.clock):
            run = threading.Thread(
                target=lambda: result.append(
                    watch(store, swarm.owner, swarm.card, link=False, out=out, colour=False)
                ),
                daemon=True,
            )
            run.start()
            time.sleep(0.5)
            swarm.make_helpers(1)
            _call(swarm, swarm.agents[1], "read_file", {"path": "acme-app/a.py"}, 1)
            assert held.wait(20)
            swarm.clock.advance(60)  # the pause: the held change runs out
            resume.set()
            run.join(30)
    finally:
        server.shutdown()
        server.server_close()
    text = out.getvalue()
    assert result == [0], text
    assert "Catching up" in text and "NOT confirmed" not in text
    assert len(opened) == 2


_SERVE = """
import os, sys, threading, time, traceback
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, os.path.dirname(sys.argv[1]))
# The same Ed25519-alone defaults the swarm tests run with in pytest.
import _classical
_classical.apply_here()
from harness import Settings, Swarm, signers_on
from test_family_view import _call, _owner_store
from vouch.job.family import family_code_as
from vouch.servers.vitals.server import vitals_server

s = Swarm(Settings(seed=21, helpers=1, guards=1))
server = vitals_server(s.app, "127.0.0.1", 0, log_level="error")


def ready():
    try:
        started()
    except BaseException:
        # Say why, and end at once: the test waits for the first line.
        traceback.print_exc()
        os._exit(1)


def started():
    while not server.started:
        time.sleep(0.02)
    s.port = server.servers[0].sockets[0].getsockname()[1]
    s.make_guards()
    _call(s, s.agents[0], "read_file", {"path": "acme-app/a.py"})
    with signers_on(s.clock):
        code = family_code_as(_owner_store(s), s.owner, s.card)
    print(s.port, code, flush=True)


threading.Thread(target=ready, daemon=True).start()
server.run()
print("exited", flush=True)
"""


def test_a_stop_ends_an_open_page_stream_and_the_service_exits_at_once(tmp_path):
    """With the live page open, Ctrl-C stops the vitals service within
    3 seconds: every open family stream ends at once."""
    import signal
    import subprocess
    import sys

    script = tmp_path / "serve.py"
    script.write_text(_SERVE, "utf-8")
    here = str(Path(__file__).resolve().parent)
    import os

    env = {**os.environ, "PYTHONPATH": os.pathsep.join([here, os.environ.get("PYTHONPATH", "")])}
    proc = subprocess.Popen(
        [sys.executable, str(script), here],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env,
    )
    try:
        port_text, code = proc.stdout.readline().split()
        port = int(port_text)
        swarm = type("S", (), {"port": port})()
        status, token, cookie, _ = _session(swarm, code)
        assert status == 200
        conn = __import__("http.client").client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(
            "GET",
            "/family/events",
            headers={
                "Authorization": f"Bearer {token}",
                "Cookie": cookie,
                "X-Family-Nonce": "n" * 24,
            },
        )
        stream = conn.getresponse()
        assert stream.status == 200
        assert stream.readline().startswith(b"id: ")  # the page is following the stream
        started = time.monotonic()
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)
        took = time.monotonic() - started
        assert took < 3, f"the vitals service took {took:.1f} s to stop"
        # It shut down whole: uvicorn hands Ctrl-C back to Python once it has.
        assert proc.returncode in (0, -signal.SIGINT)
        conn.close()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


# The same vitals service with a slow signer: each keepalive takes 10
# seconds to sign. A keepalive every 0.3 seconds makes each open stream
# ask for one soon after its snapshot.
_SERVE_SLOW_SIGNER = _SERVE.replace(
    "server.run()",
    """import vouch.servers.vitals.family as _family
_family.KEEPALIVE_SECONDS = 0.3
_plain = _family.FamilyWatch.signed_events


def _slow(self, asked, events):
    if any(name == "alive" for _, name, _ in events):
        print("slow", flush=True)
        time.sleep(10)
    return _plain(self, asked, events)


_family.FamilyWatch.signed_events = _slow
server.run()""",
)


def test_a_stop_ends_two_streams_at_once_while_the_signer_is_slow(tmp_path):
    """Two pages follow the family and both wait on a slow signature when
    Ctrl-C comes: the vitals service still stops within 3 seconds, on a
    busy machine too. A stop never waits for a signature to finish."""
    import http.client
    import os
    import signal
    import subprocess
    import sys

    script = tmp_path / "serve.py"
    script.write_text(_SERVE_SLOW_SIGNER, "utf-8")
    here = str(Path(__file__).resolve().parent)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([here, os.environ.get("PYTHONPATH", "")])}
    proc = subprocess.Popen(
        [sys.executable, str(script), here],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env,
    )
    conns = []
    try:
        port_text, code = proc.stdout.readline().split()
        port = int(port_text)
        swarm = type("S", (), {"port": port})()
        status, token, cookie, _ = _session(swarm, code)
        assert status == 200
        for n in range(2):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conns.append(conn)
            conn.request(
                "GET",
                "/family/events",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Cookie": cookie,
                    "X-Family-Nonce": str(n) * 24,
                },
            )
            stream = conn.getresponse()
            assert stream.status == 200
            assert stream.readline().startswith(b"id: ")
        # Both streams are now waiting on the slow signer.
        assert [proc.stdout.readline().strip() for _ in range(2)] == ["slow", "slow"]
        started = time.monotonic()
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=20)
        took = time.monotonic() - started
        assert took < 3, f"the vitals service took {took:.1f} s to stop"
        assert proc.returncode in (0, -signal.SIGINT)
    finally:
        for conn in conns:
            conn.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_a_paused_agent_shows_paused_and_so_do_the_helpers_it_made(swarm):
    """The owner pauses one helper at the vitals service: the family view
    and its stream show it, and every helper below it, as paused, from the
    counter's own pauses. A resume shows it running again."""
    from vouch.job import sign_pause

    swarm.make_helpers(2)
    lead, first = swarm.agents[0], swarm.agents[1]
    for n, agent in enumerate(swarm.agents):
        assert _call(swarm, agent, "read_file", {"path": "acme-app/a.py"}, n).allowed
    # A helper the first helper made.
    from harness import Agent

    from vouch import AgentIdentity
    from vouch.delegation.grants import grant_chain

    made = AgentIdentity(persist=False)
    with signers_on(swarm.clock):
        grant = first.identity.delegate(
            to=made.did, action=["read_file"], parent_credential=first.chain, valid_seconds=3600
        )
    below = Agent(made, grant_chain(first.chain, grant), ("read_file",), "below")
    assert _call(swarm, below, "read_file", {"path": "acme-app/a.py"}).allowed
    store = _owner_store(swarm)
    with signers_on(swarm.clock):
        pause = store.pause(sign_pause(swarm.owner, swarm.card, first.identity.did), swarm.card)
    assert [p["did"] for p in swarm.counter.pauses.active()] == [first.identity.did]
    members = {m["did"]: m for m in _family(swarm)["members"]}
    assert members[first.identity.did]["state"] == "paused"
    assert members[first.identity.did]["why"] == "paused"
    assert members[lead.identity.did]["state"] == "running"
    assert members[below.identity.did]["state"] == "paused"
    assert members[below.identity.did]["why"] == "an agent above it is paused"
    # As far as each pause reaches: a rule's pause holds that agent alone,
    # a second one the whole family.
    owner_pause = swarm.counter.pauses.active()
    real_active = swarm.counter.pauses.active
    for reach, lead_state, below_state in (
        ("self", "running", "running"),
        ("family", "paused", "paused"),
    ):
        said = [dict(p, reach=reach) for p in owner_pause]
        swarm.counter.pauses.active = lambda said=said: said
        try:
            members = {m["did"]: m for m in _family(swarm)["members"]}
        finally:
            swarm.counter.pauses.active = real_active
        assert members[first.identity.did]["state"] == "paused", reach
        assert members[lead.identity.did]["state"] == lead_state, reach
        assert members[below.identity.did]["state"] == below_state, reach
    assert _call(swarm, first, "run_tests", {}).code == "job_paused"
    with signers_on(swarm.clock):
        word = sign_pause(swarm.owner, swarm.card, first.identity.did, pause=pause, resume=True)
        store.resume(word, swarm.card)
    members = {m["did"]: m for m in _family(swarm)["members"]}
    assert members[first.identity.did]["state"] == "running"


def test_many_open_streams_share_a_few_worker_threads():
    """Sixteen pages follow the family at once, each reading every 0.2
    seconds: their reads and signatures run on the same few worker threads,
    never one thread each. A stop then ends them all at once."""
    import asyncio
    import threading
    from types import SimpleNamespace

    from vouch.servers.vitals import family

    closing = threading.Event()
    ended = []

    def slow_sign(asked, events):
        time.sleep(0.05)
        return b"".join(b"id: %d\n\n" % seq for seq, _, _ in events)

    watch = SimpleNamespace(
        closing=closing,
        signed_events=slow_sign,
        snapshot=lambda digest: {"seq": 0},
        sweep=lambda digest: None,
        since=lambda digest, seq: ([], seq),
        title=lambda digest: "",
        close_stream=ended.append,
    )

    def workers():
        return [t for t in threading.enumerate() if t.name == "vouch-family-stream"]

    most = []

    async def follow(n):
        async for _ in family.stream(watch, f"card-{n}", None):
            pass

    async def main():
        tasks = [asyncio.ensure_future(follow(n)) for n in range(family.MAX_STREAMS)]
        for _ in range(20):
            await asyncio.sleep(0.05)
            most.append(len(workers()))
        closing.set()
        started = time.monotonic()
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=5)
        return time.monotonic() - started

    took = asyncio.run(main())
    assert len(ended) == family.MAX_STREAMS
    assert max(most) == family.STREAM_WORKERS
    assert len(workers()) == family.STREAM_WORKERS
    assert took < 0.5, f"the streams took {took:.1f} s to end"
