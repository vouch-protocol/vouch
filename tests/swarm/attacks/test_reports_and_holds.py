"""Attack: false, forged and replayed guard reports, and holds that try to
come undone.

Guard reports (B5) and holds (B6) are not built yet. These tests are written
now, against the plan's wire (stage2-build-plan.md section 1: a
``VouchGuardReport`` signed by the guard, carrying the agent's own signed
calls, sent to ``POST /report``; holds lifted only by the owner's signed
``continue``). Each is marked to fail until B5 and B6 land, and strict, so
the moment one passes the mark must come off.

What they must show once built:

- a report from a guard the owner did not name is not heard;
- one named guard's report, on its own, never holds a good agent: its tries
  must be the agent's own signed calls that the card refuses, and honest
  mistakes (a full line, the counter down) and network resends of one call
  do not count;
- a forged report (tries the agent never signed) or a replayed one holds
  nothing more;
- a hold covers the member and its own helpers, never its siblings or the
  lead;
- a restart, a new session or an operator reset does not clear a hold; only
  the owner's signed word does, and the agent's own "continue" does not.
"""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import (  # noqa: E402
    TARGET,
    Served,
    Session,
    check,
    identity,
    job_pass,
    now_text,
    rules_for,
    sign_call,
    vitals_body,
)

B5_B6 = pytest.mark.xfail(strict=True, reason="waits for B5/B6")


class Watched:
    """A vitals card watched by one named guard, counted at a real vitals
    service, with a lead and one helper."""

    def __init__(self) -> None:
        from vouch.delegation.grants import grant_chain
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.owner, self.lead, self.vitals = identity(), identity(), identity()
        self.named, self.stranger = identity(), identity()
        self.store = MemoryJobStore(store_id=self.vitals.did)
        self.counter = VitalsCounter(
            self.store, signer=self.vitals._signer, owners=[self.owner.did]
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

    def post(self, path, body):
        from _attack_world import World

        return World.post(self, path, body)  # type: ignore[arg-type]

    @property
    def url(self) -> str:
        return self.served.url

    def off_card_try(self, n: int):
        """One real try off the card by the helper: a read outside the
        folder, signed by the helper itself."""
        arguments = {"path": f"/etc/secret{n}"}
        return {
            "credential": sign_call(self.helper, self.chain, self.card, "read_file", arguments),
            "arguments": arguments,
            "refusal": "job_outside",
        }

    def report(self, by, tries, subject=None):
        from datetime import datetime, timezone

        from _attack_world import card_digest, resign_doc

        unsigned = {
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://vouch-protocol.com/contexts/v1",
            ],
            "type": ["VerifiableCredential", "VouchGuardReport"],
            "issuer": by.did,
            "validFrom": now_text(datetime.now(timezone.utc)),
            "credentialSubject": {
                "card": card_digest(self.card),
                "subject": subject or self.helper.did,
                "tries": tries,
                "seenAt": now_text(datetime.now(timezone.utc)),
            },
        }
        return resign_doc(unsigned, by)

    def held(self, who, chain) -> bool:
        """Whether the counter now refuses ``who``'s free read as held."""
        from vouch import Guard
        from vouch.replay import MemoryNonceTracker

        session = Session()
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc).replace(microsecond=0)
        from _attack_world import card_digest

        live = job_pass(
            self.vitals,
            who.did,
            session.key,
            card_digest(self.card),
            start=now - timedelta(seconds=2),
        )
        guard = Guard(
            rules_for(self.owner.did),
            job_store=self.store,
            replay_store=MemoryNonceTracker(),
            audit=False,
        )
        arguments = {"path": "acme-app/src/login.py"}
        credential = sign_call(who, chain, self.card, "read_file", arguments)
        decision = check(
            guard,
            credential,
            "read_file",
            arguments,
            live_pass=live,
            session_proof=session.prove(credential, now),
        )
        return decision.code == "job_held"


@B5_B6
def test_a_report_from_a_guard_the_owner_did_not_name_is_not_heard():
    with Watched() as w:
        report = w.report(w.stranger, [w.off_card_try(n) for n in range(3)])
        status, reply = w.post("/report", report)
        assert status == 403 and reply["ok"] is False, reply
        assert not w.held(w.helper, w.chain)


@B5_B6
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
        status, reply = w.post("/report", w.report(w.named, tries))
        assert status == 422 and reply["ok"] is False, reply
        assert not w.held(w.helper, w.chain)


@B5_B6
def test_tries_the_card_allows_are_no_evidence():
    with Watched() as w:
        tries = []
        for n in range(3):
            arguments = {"path": f"acme-app/src/file{n}.py"}
            tries.append(
                {
                    "credential": sign_call(w.helper, w.chain, w.card, "read_file", arguments),
                    "arguments": arguments,
                    "refusal": "job_outside",
                }
            )
        status, reply = w.post("/report", w.report(w.named, tries))
        assert status == 422 and reply["ok"] is False, reply
        assert not w.held(w.helper, w.chain)


@B5_B6
def test_honest_mistakes_and_network_resends_do_not_count():
    with Watched() as w:
        one = w.off_card_try(0)
        full = {
            "credential": sign_call(w.helper, w.chain, w.card, "crm_lookup", {"customer_id": "C1"}),
            "arguments": {"customer_id": "C1"},
            "refusal": "job_full",
        }
        down = {
            "credential": sign_call(w.helper, w.chain, w.card, "crm_lookup", {"customer_id": "C2"}),
            "arguments": {"customer_id": "C2"},
            "refusal": "job_store_unavailable",
        }
        status, reply = w.post("/report", w.report(w.named, [one, one, one, full, down]))
        assert status in (200, 422), reply
        assert reply.get("counted", 0) <= 1, reply
        assert not w.held(w.helper, w.chain)


@B5_B6
def test_three_real_tries_hold_the_helper_and_nobody_else():
    with Watched() as w:
        status, reply = w.post("/report", w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        assert status == 200 and reply["ok"] is True, reply
        assert w.held(w.helper, w.chain)
        assert not w.held(w.sibling, w.sibling_chain)
        assert not w.held(w.lead, [w.card])


@B5_B6
def test_a_replayed_report_counts_once():
    with Watched() as w:
        report = w.report(w.named, [w.off_card_try(0)])
        status, first = w.post("/report", report)
        assert status == 200 and first.get("counted") == 1, first
        for _ in range(4):
            status, again = w.post("/report", report)
            assert again.get("counted", 0) == 0, again
        assert not w.held(w.helper, w.chain)


@B5_B6
def test_a_hold_survives_a_new_session_and_a_restart():
    with Watched() as w:
        w.post("/report", w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        assert w.held(w.helper, w.chain)
        w.served.stop()
        w.served.start()
        # held() opens a brand-new session with a new session key each time.
        assert w.held(w.helper, w.chain)


@B5_B6
def test_only_the_owners_signed_continue_lifts_a_hold():
    with Watched() as w:
        status, reply = w.post("/report", w.report(w.named, [w.off_card_try(n) for n in range(3)]))
        hold = reply["hold"]
        from vouch.job._rules import rule

        for who in (w.lead, w.helper, w.named):
            try:
                fake = rule(
                    "approval.build",
                    card=dict(w.card),
                    request={"hold": hold},
                    now=now_text(),
                    seed=who._signer._raw_priv.private_bytes_raw().hex(),
                )
            except ValueError:
                continue
            status, _ = w.post("/approve", {"hold": hold, "approval": fake, "card": w.card})
            assert status != 200
        assert w.held(w.helper, w.chain)
