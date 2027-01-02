"""Attack: the job pass freeze, its file and the owner's word that lifts it.

Once two holders of an agent's key are seen, the vitals service gives the
agent no job pass, and the counter refuses those it gave before. The freeze
is written to a file so it outlives a restart, and only the owner's signed
word (``POST /job-unfreeze``) lifts it. An attacker tries to lift it some
other way; an honest agent must not be frozen by its own restarts.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from _attack_world import Served, identity, resign_doc  # noqa: E402
from test_session_key_attacks import (  # noqa: E402
    PassWorld,
    _allowed,
    _ask,
    _copy,
    _lead_pass,
    _lead_session,
)


@pytest.fixture(autouse=True)
def _no_wait_on_the_disk(monkeypatch: Any) -> None:
    """The vitals service flushes each freeze line, head and anchor to disk
    (fsync) before it answers. These tests check what the log holds and what
    a restart in the same process makes of it, which reads the same bytes
    with or without the flush. On a test machine busy with other work, one
    flush can take seconds, and a few of them outlast the test's 5 second
    wait for the answer. So during these tests every Python disk flush
    (os.fsync) in this process, the test's and the served vitals service's
    alike, does nothing; the Rust core's own flushes still run.
    test_signed_log checks that each part is flushed, in order."""
    monkeypatch.setattr(os, "fsync", lambda fd: None)


def _anchor(path: str) -> str:
    """The job counter's folder for a freeze log at ``path``: the vitals
    service keeps a signed copy of the log's head there."""
    return path + ".counter"


def _freeze(w: PassWorld, path: Optional[str] = None) -> None:
    """Two copies follow the lead's live session: job passes freeze."""
    from vouch.heartbeat.job_freezes import JobFreezes

    if path is not None and not isinstance(w.coordinator.job_freezes, JobFreezes):
        w.coordinator.job_freezes = JobFreezes(
            path, signer=w.vitals._signer, anchor_folder=_anchor(path)
        )
    if w.lead not in w.started:
        w.beat(w.lead)
        # The lead works under its card here first: its owner may lift it.
        held = _lead_pass(w)
        assert held is not None
        assert _allowed(w, held, _lead_session(w).job_session()[1], n=1) == 1
    lead = _lead_session(w)
    _copy(w, follow=lead.session_id)
    _copy(w, follow=lead.session_id)
    assert w.coordinator.job_frozen(w.lead.did)


def _restarted(w: PassWorld, path: str) -> Any:
    """The vitals service started again on the same data directory. Its
    session store lives in memory, as `vouch vitals` keeps it; the freeze
    file is what it reads back."""
    from vouch.heartbeat.job_freezes import JobFreezes
    from vouch.heartbeat.vitals import HeartbeatVitals

    return HeartbeatVitals(
        key_resolver=w.coordinator.key_resolver,
        vitals_did=w.vitals.did,
        job_freezes=JobFreezes(path, signer=w.vitals._signer, anchor_folder=_anchor(path)),
    )


def _frozen_by(w: PassWorld) -> str:
    """The resource an unfreeze word names for the lead's freeze now."""
    from vouch.heartbeat.job_freezes import proof_digest

    proof = w.coordinator.job_freezes.proof(w.lead.did)
    assert proof is not None
    return f"agents/{w.lead.did}/{proof_digest(proof)}"


def _word(w: PassWorld, by: Any, **change: Any) -> Dict[str, Any]:
    from vouch.heartbeat.job_freezes import UNFREEZE_ACTION

    return by.sign(
        action=UNFREEZE_ACTION,
        target=change.get("target", w.vitals.did),
        resource=change.get("resource") or _frozen_by(w),
    )


def _unfreeze(
    url: str, w: PassWorld, word: Any, card: Optional[Dict[str, Any]] = None
) -> Tuple[int, Dict[str, Any]]:
    import httpx

    body = {"did": w.lead.did, "card": card or w.card, "word": word}
    answer = httpx.post(f"{url}/job-unfreeze", json=body, timeout=20)
    return answer.status_code, answer.json()


def _restart_lead(w: PassWorld) -> None:
    w.lead.stop_heartbeats()
    w.started.remove(w.lead)
    w.beat(w.lead)


# -- the freeze itself ---------------------------------------------------------


def test_a_pass_given_before_the_freeze_counts_nothing_after_it():
    with PassWorld() as w:
        w.beat(w.lead)
        held = _lead_pass(w)
        seed = _lead_session(w).job_session()[1]
        assert held is not None and _allowed(w, held, seed, n=1) == 1
        _freeze(w)
        assert _allowed(w, held, seed) == 0
        assert w.counts() == 1


def test_a_freeze_outlives_a_restart_when_its_file_is_kept(tmp_path: Any):
    path = str(tmp_path / "freezes.jsonl")
    with PassWorld() as w:
        _freeze(w, path)
        again = _restarted(w, path)
        assert again.job_frozen(w.lead.did)
        assert again.job_session(w.lead.did, "any")[1] == "job_session_key_conflict"


@pytest.mark.parametrize("line", ["not json", '{"did": "did:key:z6Mk", "frozen": false}'])
def test_a_freeze_file_with_a_line_vitals_did_not_write_stops_the_start(tmp_path: Any, line: str):
    from vouch.heartbeat.job_freezes import JobFreezes

    path = tmp_path / "freezes.jsonl"
    path.write_text(line + "\n")
    (tmp_path / "freezes.jsonl.head").write_text("{}")
    with pytest.raises(ValueError, match="line 1|head"):
        JobFreezes(str(path), signer=identity()._signer, anchor_folder=_anchor(str(path)))


@pytest.mark.parametrize("how", ["deleted", "emptied", "an unfreeze line added"])
def test_a_freeze_file_changed_by_hand_does_not_lift_the_freeze(tmp_path: Any, how: str):
    """After a restart the agent is still frozen, or the vitals service
    refuses to start. It never quietly gives job passes again."""
    path = str(tmp_path / "freezes.jsonl")
    with PassWorld() as w:
        _freeze(w, path)
        if how == "deleted":
            os.remove(path)
        elif how == "emptied":
            open(path, "w").close()
        else:
            with open(path, "a") as f:
                line = {"did": w.lead.did, "at": "2026-12-29T00:00:00Z", "unfrozenBy": "x"}
                f.write(json.dumps(line) + "\n")
        try:
            again = _restarted(w, path)
        except ValueError:
            return
        assert again.job_frozen(w.lead.did)


# -- the owner's word ----------------------------------------------------------


def _tampered(word: Dict[str, Any]) -> Dict[str, Any]:
    out = json.loads(json.dumps(word))
    out["credentialSubject"]["intent"]["resource"] += "0"
    return out


def test_only_the_owners_own_word_for_this_agent_and_this_vitals_lifts_it():
    with PassWorld() as w:
        _freeze(w)
        under = w.lead.sign(
            action="crm_lookup",
            target="acme-dev",
            resource=w.card["credentialSubject"]["intent"]["resource"],
            parent_credential=[w.card],
        )

        def widen(doc: Dict[str, Any]) -> None:
            from vouch.heartbeat.job_freezes import UNFREEZE_ACTION

            intent = doc["credentialSubject"]["intent"]
            intent.update(action=UNFREEZE_ACTION, resource=_frozen_by(w), target=w.vitals.did)

        good = _word(w, w.owner)
        forged = json.loads(json.dumps(good))
        forged["proof"]["proofValue"] = "z" + "1" * 86
        refused = {
            "a stranger's word": _word(w, identity()),
            "the frozen agent's own word": _word(w, w.lead),
            "the agent's word under its card": resign_doc(under, w.lead, widen),
            "the owner's word with a forged signature": forged,
            "the owner's word changed after signing": _tampered(good),
            "the owner's word for another agent": _word(
                w, w.owner, resource="agents/did:key:z6MkSomeoneElse/" + "0" * 64
            ),
            "the owner's word for another freeze": _word(
                w, w.owner, resource=_frozen_by(w)[:-64] + "0" * 64
            ),
            "the owner's word for another vitals service": _word(w, w.owner, target=identity().did),
            "not a credential": "please",
        }
        for name, word in refused.items():
            status, reply = _unfreeze(w.url, w, word)
            assert status in (400, 403) and reply["ok"] is False, (name, status, reply)
            assert w.coordinator.job_frozen(w.lead.did), name
        status, reply = _unfreeze(w.url, w, good)
        said = reply["answer"]["credentialSubject"]
        assert status == 200 and (said["answer"], said["lifted"]) == ("unfrozen", True)
        assert not w.coordinator.job_frozen(w.lead.did)
        assert _lead_pass(w) is not None


def test_the_owners_word_lifts_one_freeze_once():
    with PassWorld() as w:
        _freeze(w)
        word = _word(w, w.owner)
        assert _unfreeze(w.url, w, word)[0] == 200
        # Not frozen now: refused as such.
        assert _unfreeze(w.url, w, word)[0] in (403, 409)
        _freeze(w)
        assert _unfreeze(w.url, w, word)[0] == 403
        assert w.coordinator.job_frozen(w.lead.did)


def test_another_owner_on_the_same_counter_cannot_lift_the_freeze():
    with PassWorld() as w:
        other = identity()
        w.counter._owners = list(w.counter._owners) + [other.did]
        _freeze(w)
        status, reply = _unfreeze(w.url, w, _word(w, other))
        assert status == 403 and reply["ok"] is False, reply
        assert w.coordinator.job_frozen(w.lead.did)


def test_the_owners_word_does_not_lift_a_later_freeze_after_a_restart():
    from vouch.servers.vitals.server import create_vitals_app

    with PassWorld() as w:
        _freeze(w)
        word = _word(w, w.owner)
        assert _unfreeze(w.url, w, word)[0] == 200
        _freeze(w)
        again = Served(
            create_vitals_app(coordinator=w.coordinator, signer=w.vitals._signer, counter=w.counter)
        ).start()
        try:
            status, reply = _unfreeze(again.url, w, word)
        finally:
            again.stop()
        assert status == 403, reply
        assert w.coordinator.job_frozen(w.lead.did)


# -- false alarms --------------------------------------------------------------


def test_an_opening_sent_again_by_a_network_retry_freezes_nothing():
    import httpx

    from vouch.heartbeat.session import HeartbeatSession

    with PassWorld() as w:
        session = HeartbeatSession(w.lead, audience=w.vitals.did, job_key=True)
        opening = session.build_request().to_dict()
        for _ in range(3):
            httpx.post(f"{w.url}/heartbeat", json=opening)
        assert not w.coordinator.job_frozen(w.lead.did)
        status, _, got = _ask(w, session)
        assert status == 200 and got is not None


def test_one_honest_restart_keeps_job_passes():
    with PassWorld() as w:
        w.beat(w.lead)
        _restart_lead(w)
        assert _lead_pass(w) is not None
        assert not w.coordinator.job_frozen(w.lead.did)


def test_honest_restarts_one_after_another_keep_job_passes():
    with PassWorld() as w:
        w.beat(w.lead)
        for n in range(4):
            _restart_lead(w)
            assert _lead_pass(w) is not None, f"restart {n + 1}"
        assert not w.coordinator.job_frozen(w.lead.did)


# -- the restart secret --------------------------------------------------------


def test_each_restart_makes_a_new_restart_secret_and_a_shown_one_proves_nothing():
    from vouch.heartbeat import _beats

    with PassWorld() as w:
        w.beat(w.lead)
        first = _lead_session(w).session_id
        w.lead.stop_heartbeats()
        w.started.remove(w.lead)
        shown = _beats._ended_secret[w.lead.did][1]
        w.beat(w.lead)
        second = _lead_session(w).session_id
        assert _lead_pass(w) is not None
        assert _lead_session(w).restart_secret() != shown
        # The secret went out in the second session's opening. A copy that
        # shows it again, after either session, gets no pass.
        for follow in (first, second):
            copy = _copy(w, follow=follow, reveal=shown)
            status, reasons, got = _ask(w, copy)
            assert got is None, (follow, status, reasons)


# -- the signed last heartbeat (sessionEnd) -------------------------------------


def _post(w: PassWorld, request: Any) -> int:
    import httpx

    body = request if isinstance(request, dict) else request.to_dict()
    return httpx.post(f"{w.url}/heartbeat", json=body).status_code


def _copys_beat(w: PassWorld, base: Any, end: bool, reveal: Optional[str] = None) -> Any:
    """A heartbeat for the lead's session, signed with a copy of the lead's
    DID key. Without the session's canary secret it can only make one up
    (or take one off a heartbeat on its way)."""
    from vouch.heartbeat.canary import _encode
    from vouch.heartbeat.session import HeartbeatRequest

    body = base.to_dict()
    body.pop("proof", None)
    request = HeartbeatRequest.from_dict(body)
    if reveal is None:
        request.interval_index += 1
    request.session_end = end
    request.canary_reveal = reveal if reveal is not None else _encode(os.urandom(32))
    request.canary_commitment = _encode(os.urandom(32))
    request.sign(w.lead._signer)
    return request


def _no_takeover(w: PassWorld) -> None:
    """A copy that opens a session now gets no job pass that counts."""
    copy = _copy(w)
    status, reasons, got = _ask(w, copy)
    assert got is None or _allowed(w, got, copy.job_session()[1]) == 0, (status, reasons)


def test_an_end_beat_signed_by_another_key_is_refused_and_ends_nothing():
    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        beat = lead.build_request()
        assert _post(w, beat) == 200
        forged = _copys_beat(w, beat, end=True)
        forged.sign(identity()._signer)
        assert _post(w, forged) in (400, 401, 403, 422)
        assert _lead_pass(w) is not None
        _no_takeover(w)


def test_a_replayed_end_beat_harms_neither_session():
    from vouch.heartbeat.session import HeartbeatSession

    with PassWorld() as w:
        first = HeartbeatSession(w.lead, audience=w.vitals.did, job_key=True)
        assert _post(w, first.build_request()) == 200
        assert _post(w, first.build_request()) == 200
        end = first.build_request(end=True)
        assert _post(w, end) == 200
        second = HeartbeatSession(w.lead, audience=w.vitals.did, job_key=True)
        second.follow(first.session_id)
        second.predecessor_reveal = first.restart_secret()
        assert _post(w, second.build_request()) == 200
        status, _, got = _ask(w, second)
        assert status == 200 and got is not None
        assert _post(w, end) >= 400
        assert not w.coordinator.job_frozen(w.lead.did)
        status, _, got = _ask(w, second)
        assert status == 200 and got is not None


@pytest.mark.parametrize("end", [False, True], ids=["a plain beat", "an end beat"])
def test_a_copys_beat_with_a_made_up_secret_does_not_hand_it_the_job(end: bool):
    """The copy's beat breaks the lead's canary chain. That shows two holders
    of the key: it must not leave the way open for the copy's own session."""
    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        beat = lead.build_request()
        assert _post(w, beat) == 200
        _post(w, _copys_beat(w, beat, end=end))
        _no_takeover(w)


def test_an_end_beat_built_from_the_leads_heartbeat_on_the_way_does_not_hand_over_the_job():
    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        on_the_way = lead.build_request()
        _post(w, _copys_beat(w, on_the_way, end=True, reveal=on_the_way.canary_reveal))
        copy = _copy(w)
        _, _, got = _ask(w, copy)
        _post(w, on_the_way)
        _post(w, lead.build_request())
        assert got is None or _allowed(w, got, copy.job_session()[1]) == 0


# -- the freeze log, the card and the family ------------------------------------


@pytest.mark.parametrize("how", ["an older signed copy put back", "both files deleted"])
def test_the_freeze_log_cannot_be_rolled_back(tmp_path: Any, how: str):
    from vouch.heartbeat.job_freezes import JobFreezes

    path = str(tmp_path / "freezes.jsonl")
    with PassWorld() as w:
        w.coordinator.job_freezes = JobFreezes(
            path, signer=w.vitals._signer, anchor_folder=_anchor(path)
        )
        w.coordinator.job_freezes.add("did:key:z6MkAnotherAgentFrozenEarlier", {"kind": "test"})
        older = {p: open(p).read() for p in (path, path + ".head")}
        _freeze(w, path)
        for p, text in older.items():
            if how == "both files deleted":
                os.remove(p)
            else:
                with open(p, "w") as f:
                    f.write(text)
        # The counter's folder still holds the newer head: the start stops.
        with pytest.raises(ValueError, match="put back|no head|gone"):
            _restarted(w, path)


def _card_of(w: PassWorld, owner: Any) -> Dict[str, Any]:
    from _attack_world import TARGET, vitals_body
    from vouch.job._rules import issue_card, new_ids

    return issue_card(
        owner, w.lead.did, vitals_body(w.vitals.did), store_id=new_ids()["storeId"], target=TARGET
    )


def test_a_card_swap_in_the_unfreeze_is_refused():
    with PassWorld() as w:
        other = identity()
        w.counter._owners = list(w.counter._owners) + [other.did]
        theirs = _card_of(w, other)
        _freeze(w)
        for who, card in ((other, theirs), (other, w.card), (w.owner, theirs)):
            status, reply = _unfreeze(w.url, w, _word(w, who), card=card)
            assert status == 403 and reply["ok"] is False, (status, reply)
        assert w.coordinator.job_frozen(w.lead.did)


def test_a_family_line_written_by_hand_does_not_let_another_owner_lift_it(tmp_path: Any):
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.server import create_vitals_app

    with PassWorld() as w:
        other = identity()
        owners = [w.owner.did, other.did]
        theirs = _card_of(w, other)
        _freeze(w)
        digest, _ = VitalsCounter(w.store, signer=w.vitals._signer, owners=owners)._card_here(
            theirs
        )
        from vouch.job import FileJobStore

        # The counter keeps its counts in a folder, as `vouch vitals --counter`.
        folder = FileJobStore(w.store.store_id, str(tmp_path / "store"), create=True)
        families = tmp_path / "families.jsonl"
        families.write_text(json.dumps({"card": digest, "did": w.lead.did}) + "\n")
        with pytest.raises(ValueError, match="families.jsonl"):
            VitalsCounter(
                folder, signer=w.vitals._signer, owners=owners, families_file=str(families)
            )
        # A start without it gives the other owner nothing either.
        counter = VitalsCounter(folder, signer=w.vitals._signer, owners=owners)
        again = Served(
            create_vitals_app(coordinator=w.coordinator, signer=w.vitals._signer, counter=counter)
        ).start()
        try:
            status, reply = _unfreeze(again.url, w, _word(w, other), card=theirs)
        finally:
            again.stop()
        assert status == 403, reply
        assert w.coordinator.job_frozen(w.lead.did)


# -- crash, then the owner's word -----------------------------------------------


def test_lifting_a_freeze_a_copy_caused_gives_the_copy_nothing():
    """A copy opens beside the live lead, which looks like a crash restart.
    The owner lifts the freeze: the lead works again, the copy does not, and
    the copy cannot work by beating on."""
    with PassWorld() as w:
        w.beat(w.lead)
        held = _lead_pass(w)
        assert held is not None
        assert _allowed(w, held, _lead_session(w).job_session()[1], n=1) == 1
        copy = _copy(w)  # a root session beside the live lead
        assert w.coordinator.job_frozen(w.lead.did)
        assert _unfreeze(w.url, w, _word(w, w.owner))[0] == 200
        assert _lead_pass(w) is not None
        for _ in range(2):
            status, reasons, got = _ask(w, copy)
            assert got is None, (status, reasons)
            _post(w, copy.build_request())
        fresh = _copy(w)
        status, reasons, got = _ask(w, fresh)
        assert got is None, (status, reasons)
