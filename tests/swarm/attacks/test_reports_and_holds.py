"""Attack: false, forged and replayed guard reports, and pauses that try to
come undone.

A guard the owner named in the card's ``watchedBy`` reports the calls it
refused as outside the card (``job.reportBuild``, sent to ``POST /report``).
The vitals service checks every reported call again itself. These tests
show:

- a report from a guard the owner did not name is not heard;
- one named guard's report, on its own, never pauses a good agent: its tries
  must be the agent's own signed calls that the card refuses, and honest
  mistakes (a full line, the counter down) and network resends of one call
  do not count;
- a forged report (tries the agent never signed) or a replayed one pauses
  nothing more;
- a rule's pause covers that member, never its siblings or the lead;
- a restart or a new session does not clear a pause; only the owner's signed
  word does, and the word of the agent, the lead or the guard does not.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import (  # noqa: E402
    TARGET,
    Served,
    Session,
    card_digest,
    check,
    identity,
    job_pass,
    now_text,
    rules_for,
    seed_of,
    sign_call,
    vitals_body,
)


class Watched:
    """A vitals card watched by one named guard, counted at a real vitals
    service, with a lead, one helper and the helper's sibling."""

    def __init__(self) -> None:
        from vouch.delegation.grants import grant_chain
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.owner, self.lead, self.vitals = identity(), identity(), identity()
        self.named, self.stranger = identity(), identity()
        self.counter = VitalsCounter(
            MemoryJobStore(store_id=self.vitals.did),
            signer=self.vitals._signer,
            owners=[self.owner.did],
        )
        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=lambda d: None, vitals_did=self.vitals.did),
            signer=self.vitals._signer,
            counter=self.counter,
        )
        self.card = issue_card(
            self.owner,
            self.lead.did,
            vitals_body(self.vitals.did, watchedBy=sorted([self.named.did])),
            store_id=MemoryJobStore().store_id,
            target=TARGET,
        )
        self.digest = card_digest(self.card)
        self.helper = identity()
        grant = self.lead.delegate(
            to=self.helper.did,
            action=["read_file", "crm_lookup"],
            parent_credential=[self.card],
            valid_seconds=600,
        )
        self.chain = grant_chain([self.card], grant)
        self.sibling = identity()
        grant = self.lead.delegate(
            to=self.sibling.did,
            action=["read_file"],
            parent_credential=[self.card],
            valid_seconds=600,
        )
        self.sibling_chain = grant_chain([self.card], grant)
        self.served = Served(self.app)

    def __enter__(self) -> "Watched":
        self.served.start()
        return self

    def __exit__(self, *exc) -> None:
        self.served.stop()

    def store(self):
        from vouch.job.vitals import VitalsJobStore

        return VitalsJobStore.of(self.served.url, self.card)

    def attempt(self, who, chain, action, arguments, session=None):
        """A call ``who`` signed itself, with a job pass and a session proof,
        as a guard sees it."""
        session = session or Session()
        now = datetime.now(timezone.utc).replace(microsecond=0)
        credential = sign_call(who, chain, self.card, action, arguments)
        return {
            "credential": credential,
            "arguments": dict(arguments),
            "livePass": job_pass(
                self.vitals, who.did, session.key, self.digest, start=now - timedelta(seconds=2)
            ),
            "sessionProof": session.prove(credential, now),
        }

    def off_card_try(self, n: int):
        """One real try off the card by the helper: a read outside the
        folder, signed by the helper itself."""
        return self.attempt(self.helper, self.chain, "read_file", {"path": f"/etc/secret{n}"})

    def report(self, by, tries, member=None):
        from vouch.job._rules import rule

        return rule(
            "job.reportBuild",
            kind="guard",
            by=by.did,
            seed=seed_of(by),
            job=self.digest,
            member=member or self.helper.did,
            tries=tries,
            postQuantum=False,
            now=now_text(),
        )["report"]

    def send(self, report):
        """The vitals service's ``{counted, pause?}`` for ``report``."""
        return self.store().report(report, self.card)

    def held(self, who, chain) -> bool:
        """Whether a guard now refuses ``who``'s free read as paused, in a
        brand-new session."""
        from vouch import Guard
        from vouch.replay import MemoryReplayStore

        guard = Guard(
            rules_for(self.owner.did),
            job_store=self.store(),
            replay_store=MemoryReplayStore(),
            audit=False,
        )
        t = self.attempt(who, chain, "read_file", {"path": "acme-app/src/login.py"})
        decision = check(
            guard,
            t["credential"],
            "read_file",
            t["arguments"],
            live_pass=t["livePass"],
            session_proof=t["sessionProof"],
        )
        assert decision.allowed or decision.code == "job_paused", decision
        return decision.code == "job_paused"


def test_a_report_from_a_guard_the_owner_did_not_name_is_not_heard():
    with Watched() as w:
        report = w.report(w.stranger, [w.off_card_try(n) for n in range(3)])
        with pytest.raises(ValueError, match="report_refused"):
            w.send(report)
        assert not w.held(w.helper, w.chain)


def test_one_named_guards_false_report_alone_holds_nothing():
    """The named guard reports three tries the helper never made: calls it
    wrote itself and signed with its own key."""
    from _attack_world import resign

    with Watched() as w:
        tries = []
        for n in range(3):
            honest = w.off_card_try(n)
            honest["credential"] = resign(honest["credential"], w.named, card=w.card)
            tries.append(honest)
        assert w.send(w.report(w.named, tries))["counted"] == 0
        assert not w.held(w.helper, w.chain)


def test_tries_the_card_allows_are_no_evidence():
    with Watched() as w:
        tries = [
            w.attempt(w.helper, w.chain, "read_file", {"path": f"acme-app/src/file{n}.py"})
            for n in range(3)
        ]
        assert w.send(w.report(w.named, tries))["counted"] == 0
        assert not w.held(w.helper, w.chain)


def test_honest_mistakes_and_network_resends_do_not_count():
    with Watched() as w:
        one = w.off_card_try(0)
        # Calls the card allows, which a guard refused only because the line
        # was full or the counter was down: honest mistakes, not tries.
        full = w.attempt(w.helper, w.chain, "crm_lookup", {"customer_id": "C1"})
        down = w.attempt(w.helper, w.chain, "crm_lookup", {"customer_id": "C2"})
        said = w.send(w.report(w.named, [one, one, one, full, down]))
        assert said["counted"] <= 1, said
        assert not w.held(w.helper, w.chain)


def test_three_real_tries_hold_the_helper_and_nobody_else():
    with Watched() as w:
        said = w.send(w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        assert said["counted"] == 3 and said["pause"].startswith("pz_"), said
        assert w.held(w.helper, w.chain)
        assert not w.held(w.sibling, w.sibling_chain)
        assert not w.held(w.lead, [w.card])


def test_a_replayed_report_counts_once():
    with Watched() as w:
        report = w.report(w.named, [w.off_card_try(0)])
        assert w.send(report)["counted"] == 1
        for _ in range(4):
            assert w.send(report)["counted"] == 0
        assert not w.held(w.helper, w.chain)


def test_a_hold_survives_a_new_session_and_a_restart():
    with Watched() as w:
        w.send(w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        assert w.held(w.helper, w.chain)
        w.served.stop()
        w.served.start()
        # held() opens a brand-new session with a new session key each time.
        assert w.held(w.helper, w.chain)


def test_only_the_owners_signed_continue_lifts_a_hold():
    from vouch.job import sign_pause

    with Watched() as w:
        said = w.send(w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        pause = said["pause"]
        for who in (w.lead, w.helper, w.named):
            try:
                fake = sign_pause(who, w.card, w.helper.did, pause=pause, resume=True)
            except ValueError:
                continue
            with pytest.raises(ValueError):
                w.store().resume(fake, w.card)
        assert w.held(w.helper, w.chain)
        word = sign_pause(w.owner, w.card, w.helper.did, pause=pause, resume=True)
        assert w.store().resume(word, w.card) == pause
        assert not w.held(w.helper, w.chain)
