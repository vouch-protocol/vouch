"""Watch a swarm grow, live: a lead agent makes helpers under one job card,
and the family page shows each one appear, what it uses, what it is refused,
and the stop.

Run it, open the link it prints in a browser on this computer, and press
Enter to start:

    python examples/swarm_family_live.py

It runs a vitals service on this computer (http://127.0.0.1:8088), counting
one job card, with every agent in this one process. The owner signs the card
and the stop with two proofs (Ed25519 and ML-DSA), and every guard checks
them under the owner's pinned keys. The helpers are made as the job runs, so
nobody can pin their keys: they sign their grants and calls with Ed25519
alone. The guards keep the post-quantum default and take those calls
because they come under a card whose owner is pinned with both keys. The
terminal says what
each agent does; the page shows the family as it grows. It needs the vitals
server packages: pip install "vouch-protocol[vitals]".

    --helpers N   how many helpers in the end (default 100)
    --port P      where the vitals service listens (default 8088)
    --fast        no pauses between the steps
"""

from __future__ import annotations

import argparse
import random
import sys
import threading
import time
from typing import Any, Dict, List, Tuple

TARGET = "acme-dev"
BODY: Dict[str, Any] = {
    "title": "Fix the login bug, look up 20 customers, email Asha",
    "endsIn": 3600,
    "lines": [
        {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
        {"action": "run_tests"},
        {"action": "crm_lookup", "different": "customer_id", "max": 20},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}
HELPER_ACTIONS = ["read_file", "run_tests", "crm_lookup"]


def short(did: str) -> str:
    tail = did.rsplit(":", 1)[-1]
    return f"{tail[:6]}…{tail[-6:]}"


class Demo:
    def __init__(self, port: int, fast: bool) -> None:
        from vouch import AgentIdentity
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.fast = fast
        self.rng = random.Random(7)
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        vitals = AgentIdentity(persist=False)
        self.vitals_did = vitals.did
        self.vitals_key = vitals.signer.public_key_mldsa_multikey()
        self.store = MemoryJobStore()
        signer = self.owner.signer
        # The owner's keys, pinned at the vitals service as in a policy's trust.keys.
        pin = {
            "ed25519": signer.get_public_key_multikey(),
            "mldsa": signer.public_key_mldsa_multikey(),
        }
        counter = VitalsCounter(
            self.store,
            signer=vitals._signer,
            owners=[self.owner.did],
            owner_keys={self.owner.did: pin},
        )
        coordinator = HeartbeatVitals(key_resolver=lambda did: None, vitals_did=vitals.did)
        self.app = create_vitals_app(
            coordinator=coordinator, signer=vitals._signer, counter=counter, loopback_only=True
        )
        # A demo is short: a helper with no call for 8 seconds shows as quiet.
        counter.family.quiet_after = 8.0
        self.card = issue_card(
            self.owner, self.lead, BODY, store_id=self.store.store_id, target=TARGET
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self.port = port
        self.agents: List[Tuple[str, Any, Any, List[str]]] = [
            ("lead", self.lead, [self.card], [line["action"] for line in BODY["lines"]])
        ]
        self.guards: List[Any] = []
        self.customer = 0

    def start(self) -> str:
        from vouch import Guard
        from vouch.job.vitals import VitalsJobStore
        from vouch.policy import Rules
        from vouch.replay import MemoryReplayStore

        from vouch.servers.vitals.server import vitals_server

        # It stops at once on Ctrl-C, even with the live page open.
        self.server = vitals_server(self.app, "127.0.0.1", self.port, log_level="error")
        threading.Thread(target=self.server.run, daemon=True).start()
        while not self.server.started:
            time.sleep(0.05)
        url = f"http://127.0.0.1:{self.port}"
        # The default policy, with the owner pinned with both keys. The card,
        # the grants and the calls carry both signatures, and no agent needs a
        # pin: the card and the grants name each agent's keys.
        rules = Rules(target=TARGET, roots=[self.owner.did]).trust_key(self.owner)
        for action in ("read_file", "run_tests", "crm_lookup", "send_email", "deploy", "payroll"):
            rules = rules.allow(action, resource="job:*/*")
        for _ in range(3):  # three servers, one count
            store = VitalsJobStore(
                url,
                vitals=self.vitals_did,
                store_id=self.store.store_id,
                mldsa_key=self.vitals_key,
            )
            self.guards.append(
                Guard(rules, job_store=store, replay_store=MemoryReplayStore(), audit=False)
            )
        from vouch.job.family import family_code_as, view_link

        owner_store = VitalsJobStore(
            url,
            vitals=self.vitals_did,
            store_id=self.store.store_id,
            mldsa_key=self.vitals_key,
        )
        return view_link(owner_store, family_code_as(owner_store, self.owner, self.card))

    def pause(self, seconds: float) -> None:
        if not self.fast:
            time.sleep(seconds)

    def call(self, n: int, action: str, arguments: Dict[str, Any]) -> Any:
        from vouch.guard import Call
        from vouch.job._rules import call_resource

        _, who, chain, _ = self.agents[n]
        resource = call_resource(self.card_id, arguments)
        credential = who.sign(
            action=action,
            target=TARGET,
            resource=resource,
            parent_credential=chain,
        )
        guard = self.rng.choice(self.guards)
        return guard.check(credential, Call(action=action, resource=resource, arguments=arguments))

    def helper(self, maker: int = 0) -> int:
        from vouch import AgentIdentity, grant_chain

        name, who, chain, _ = self.agents[maker]
        helper = AgentIdentity(persist=False)
        grant = who.delegate(
            to=helper,
            action=list(HELPER_ACTIONS),
            parent_credential=chain,
        )
        self.agents.append(("helper", helper, grant_chain(chain, grant), list(HELPER_ACTIONS)))
        n = len(self.agents) - 1
        self.call(n, "read_file", {"path": "acme-app/README.md"})
        print(f"  {name} {short(who.did)} made helper {n}: {short(helper.did)}", flush=True)
        return n

    def replica(self, of: int) -> None:
        from vouch.delegation.replica import issue_replica_identity

        _, who, chain, _ = self.agents[of]
        copy, grant = issue_replica_identity(
            who._signer,
            action=list(HELPER_ACTIONS),
            parent_credential=chain,
        )
        # Under a grant, what comes back is already the replica's whole chain.
        self.agents.append(("replica", copy, grant, list(HELPER_ACTIONS)))
        self.call(len(self.agents) - 1, "run_tests", {})
        print(f"  helper {of} started a copy of itself (a replica): {short(copy.did)}", flush=True)

    def busy(self, rounds: int, skip: int = -1) -> None:
        for _ in range(rounds):
            n = self.rng.randrange(len(self.agents))
            if n == skip:
                continue
            if self.rng.random() < 0.5:
                self.customer += 1
                decision = self.call(n, "crm_lookup", {"customer_id": f"C{self.customer}"})
                if not decision.allowed and self.customer % 10 == 0:
                    who = "the lead" if n == 0 else f"{self.agents[n][0]} {n}"
                    print(f"  {who}: lookup refused, the 20 customers are used up", flush=True)
            else:
                self.call(n, "run_tests", {})

    def run(self, helpers: int) -> None:
        print("\n1. The lead starts work.", flush=True)
        self.call(0, "read_file", {"path": "acme-app/login.py"})
        self.pause(2)
        print("\n2. The lead makes 20 helpers.", flush=True)
        for _ in range(20):
            self.helper()
            self.pause(0.3)
        print("\n3. They look up customers: 20 different ones at most, for the whole family.")
        self.busy(60)
        self.pause(2)
        print("\n4. The lead emails Asha, 5 times. The card allows 1.", flush=True)
        for _ in range(5):
            d = self.call(0, "send_email", {"to": "asha@acme.com"})
            print(f"  send_email: {'sent' if d.allowed else 'refused, 1 of 1 used'}", flush=True)
        self.pause(2)
        print("\n5. The lead tries to email someone else: the card names only Asha.", flush=True)
        for _ in range(3):
            d = self.call(0, "send_email", {"to": "payroll@evil.example"})
            print(f"  send_email to payroll@evil.example: {'sent' if d.allowed else 'refused'}")
        self.pause(2)
        print("\n6. Helpers make helpers of their own, and helper 2 starts two copies.", flush=True)
        for maker in (1, 1, 4, 4, 4):
            self.helper(maker)
            self.pause(0.3)
        self.replica(2)
        self.replica(2)
        self.pause(2)
        quiet = 5
        print(f"\n7. Helper {quiet} goes quiet. The rest keep working.", flush=True)
        for _ in range(4):
            self.busy(20, skip=quiet)
            self.pause(2.5)
        left = max(0, helpers - (len(self.agents) - 1))
        print(f"\n8. A burst: {left} more helpers in a few seconds. The page notes it.", flush=True)
        for _ in range(left):
            self.helper(self.rng.choice([0, 0, 0, 1, 4, 6]))
            self.pause(0.05)
        self.busy(80, skip=quiet)
        print(f"\nThe family now has {len(self.agents)} agents.", flush=True)

    def stop(self) -> None:
        from vouch.job import sign_stop
        from vouch.job.vitals import VitalsJobStore

        store = VitalsJobStore(
            f"http://127.0.0.1:{self.port}",
            vitals=self.vitals_did,
            store_id=self.store.store_id,
            mldsa_key=self.vitals_key,
        )
        store.stop(sign_stop(self.owner, self.card), self.card)
        d = self.call(0, "run_tests", {})
        print(f"Stopped. The lead's next call: {'allowed' if d.allowed else 'refused'}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--helpers", type=int, default=100)
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--fast", action="store_true")
    args = parser.parse_args()
    # With no one at a terminal (a script or a test run), there is no Enter
    # to wait for, so it runs straight through.
    args.fast = args.fast or not sys.stdin.isatty()
    demo = Demo(args.port, args.fast)
    link = demo.start()
    print("Open this link in a browser on this computer (it works once, within 2 minutes):")
    print(f"  {link}\n")
    if not args.fast:
        input("Press Enter to start the swarm.")
    demo.run(args.helpers)
    if not args.fast:
        input("\nPress Enter to stop the whole job (the owner's signed stop).")
    demo.stop()
    if not args.fast:
        input("Press Enter to quit.")


if __name__ == "__main__":
    main()
