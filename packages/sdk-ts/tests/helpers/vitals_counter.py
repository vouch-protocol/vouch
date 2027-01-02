"""A Python vitals service counting one store, for the TypeScript tests.

Run it with the owner's DID; it prints one JSON line, ``{url, vitals,
storeId, mldsa}``, then answers one JSON command per line on stdin. It signs and asks
for Ed25519 alone, as the tests that start it do. With ``--both-signatures``
after the owner's agent line (``DID=KEY``) it signs and asks for both, and a
card names its agent's keys when ``agent`` is an agent line.

- ``{"op": "check", "credential", "action", "arguments"}``: the call at a
  Python guard that counts at this vitals service: ``{allowed, code}``;
- ``{"op": "stop", "stop", "card"}``: the owner's signed stop, sent to
  ``POST /stop``: ``{ok}`` or ``{ok: false, error}``;
- ``{"op": "pause" | "resume", "word", "card"}``: the owner's signed word,
  sent to ``POST /pause`` or ``POST /resume``: ``{ok, pause}`` or ``{ok:
  false, error}``;
- ``{"op": "counts"}``: the store's lines: ``{lines}``;
- ``{"op": "vitalsCard", "agent", "watchedBy"?}``: a second vitals service,
  whose counter counts cards that name it (``countedAt.vitals``), and a card
  for ``agent`` counted there, signed by an owner of its own, naming the
  guards in ``watchedBy`` when given (and a ``read_file`` line for
  files in ``acme-app/``): ``{card, url, vitals, storeId, owner}``. Calls under it need a job pass;
- ``{"op": "stopVitalsCard"}``: that owner's signed stop of that card, sent
  to the second service: ``{ok}``;
- ``{"op": "watchedTries", "guard", "n"?}``: ``n`` real tries outside a
  card there that names ``guard`` in ``watchedBy``, by a Python agent with
  a job pass: ``{card, url, vitals, storeId, owner, agent, tries: [{credential,
  arguments, livePass, sessionProof}]}``;
- ``{"op": "watchedPaused"}``: the agents paused at the second service:
  ``{paused}``;
- ``{"op": "watchedReportTimes"}``: the ``validFrom`` of each report the
  second service was sent, in order: ``{times}``;
- ``{"op": "down"}`` and ``{"op": "up"}``: stop the service, or start it
  again on the same port.

It keeps nothing on disk: the store is in memory and HOME is not read.
"""

import json
import sys
import threading
import time
from typing import Any, Dict, List, Optional

TARGET = "acme-dev"
ACTIONS = ("run_tests", "crm_lookup", "send_email", "deploy", "read_file")


class Service:
    def __init__(self, owner: str, identity: Any = None) -> None:
        from vouch import AgentIdentity
        from vouch.delegation.grants import read_agent_line
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.policy._edit import pin_entry
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.owner, keys = read_agent_line(owner)
        self.pins = {self.owner: pin_entry(self.owner, keys)} if keys else {}
        self.identity = identity or AgentIdentity(persist=False)
        # A service made for cards that name it counts under its own DID.
        self.store = MemoryJobStore(store_id=self.identity.did) if identity else MemoryJobStore()
        counter = VitalsCounter(
            self.store, signer=self.identity._signer, owners=[self.owner], owner_keys=self.pins
        )
        self.counter = counter

        def resolve(did: str) -> Optional[str]:
            # The second service takes heartbeats from did:key agents.
            if identity is not None and did.startswith("did:key:"):
                return did.split(":", 2)[2]
            return None

        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=resolve, vitals_did=self.identity.did),
            signer=self.identity._signer,
            counter=counter,
        )
        self.port = 0
        self._server: Any = None
        self._thread: Optional[threading.Thread] = None
        self._guard: Any = None
        self._second: Any = None
        self._watched: Any = None
        self._report_times: List[Any] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def up(self) -> None:
        import uvicorn

        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        for _ in range(400):
            if self._server.started:
                break
            time.sleep(0.025)
        if not self._server.started:
            raise RuntimeError("the vitals service did not start")
        self.port = self._server.servers[0].sockets[0].getsockname()[1]

    def down(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
            assert self._thread is not None
            self._thread.join(10)

    def store_at_vitals(self) -> Any:
        from vouch.job.vitals import VitalsJobStore

        return VitalsJobStore(
            self.url,
            vitals=self.identity.did,
            store_id=self.store.store_id,
            mldsa_key=self.mldsa(),
        )

    def mldsa(self) -> Optional[str]:
        """The service's ML-DSA key, when it signs with both keys."""
        return self.identity._signer.public_key_mldsa_multikey() if self.pins else None

    def check(self, command: Dict[str, Any]) -> Dict[str, Any]:
        from vouch.guard import Call, Guard
        from vouch.policy import Rules
        from vouch.replay import MemoryReplayStore

        if self._guard is None:
            rules = Rules(target=TARGET, roots=[self.owner])
            for did, pin in self.pins.items():
                rules = rules.trust_key(did, pin["ed25519"], pin["mldsa"])
            for action in ACTIONS:
                rules = rules.allow(action, resource="job:*/*")
            self._guard = Guard(
                rules,
                job_store=self.store_at_vitals(),
                replay_store=MemoryReplayStore(),
                audit=False,
            )
        credential = command["credential"]
        resource = credential["credentialSubject"]["intent"]["resource"]
        decision = self._guard.check(
            credential,
            Call(
                action=command["action"],
                resource=resource,
                arguments=command.get("arguments") or {},
            ),
        )
        return {"allowed": decision.allowed, "code": decision.code}

    def stop(self, command: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.store_at_vitals().stop(command["stop"], command["card"])
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True}

    def word(self, command: Dict[str, Any]) -> Dict[str, Any]:
        store = self.store_at_vitals()
        send = store.pause if command["op"] == "pause" else store.resume
        try:
            return {"ok": True, "pause": send(command["word"], command["card"])}
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    def vitals_card(self, command: Dict[str, Any]) -> Dict[str, Any]:
        from vouch import AgentIdentity
        from vouch.job._rules import issue_card, new_ids

        owner = AgentIdentity(persist=False)
        other = Service(owner.agent_line, identity=AgentIdentity(persist=False))
        other.up()
        body = {
            "title": "Fix the login bug",
            "endsIn": 3600,
            "vitals": other.identity.did,
            "lines": [{"action": "run_tests"}],
        }
        if command.get("watchedBy"):
            # Watched: a line to try outside of, a file outside the app.
            body["watchedBy"] = sorted(command["watchedBy"])
            body["lines"].append(
                {"action": "read_file", "where": {"path": {"within": "acme-app/"}}}
            )
        card = issue_card(
            owner, command["agent"], body, store_id=new_ids()["storeId"], target=TARGET
        )
        self._second = (other, owner, card)
        return {
            "card": card,
            "url": other.url,
            "vitals": other.identity.did,
            "storeId": other.store.store_id,
            "owner": owner.agent_line,
        }

    def watched_tries(self, command: Dict[str, Any]) -> Dict[str, Any]:
        """``n`` real tries outside a card that names ``guard`` in
        ``watchedBy``: each signed by a Python agent with its job pass and
        session proof, for the guard under test to refuse and report."""
        from vouch import AgentIdentity
        from vouch.job._rules import call_resource

        if self._watched is None:
            agent = AgentIdentity(persist=False)
            made = self.vitals_card({"agent": agent.agent_line, "watchedBy": [command["guard"]]})
            other, _, card = self._second
            agent.start_heartbeats(other.url, every=20, card=card)
            for _ in range(200):
                if agent.job_pass is not None:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("no job pass from the vitals service")
            self._watched = (agent, made)
            # Note when each report says it was made, before it is read.
            read = other.counter._report

            def noted(body: Dict[str, Any]) -> Any:
                report = body.get("report") if isinstance(body, dict) else None
                if isinstance(report, dict):
                    self._report_times.append(report.get("validFrom"))
                return read(body)

            other.counter._report = noted
        agent, made = self._watched
        card = made["card"]
        card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        tries = []
        for n in range(int(command.get("n", 1))):
            arguments = {"path": f"/srv/payroll/{n}-{time.time_ns()}.csv"}
            credential = agent.sign(
                action="read_file",
                target=TARGET,
                resource=call_resource(card_id, arguments),
                parent_credential=[card],
            )
            tries.append(
                {
                    "credential": credential,
                    "arguments": arguments,
                    "livePass": agent.job_pass,
                    "sessionProof": agent.session_proof(credential),
                }
            )
        return dict(made, agent=agent.agent_line, tries=tries)

    def watched_report_times(self) -> Dict[str, Any]:
        return {"times": list(self._report_times)}

    def watched_paused(self) -> Dict[str, Any]:
        other, _, _ = self._second
        return {"paused": sorted(p["did"] for p in other.counter.pauses.active())}

    def stop_vitals_card(self) -> Dict[str, Any]:
        from vouch.job import sign_stop

        other, owner, card = self._second
        other.store_at_vitals().stop(sign_stop(owner, card), card)
        return {"ok": True}

    def answer(self, command: Dict[str, Any]) -> Dict[str, Any]:
        op = command.get("op")
        if op == "vitalsCard":
            return self.vitals_card(command)
        if op == "stopVitalsCard":
            return self.stop_vitals_card()
        if op == "watchedTries":
            return self.watched_tries(command)
        if op == "watchedReportTimes":
            return self.watched_report_times()
        if op == "watchedPaused":
            return self.watched_paused()
        if op in ("pause", "resume"):
            return self.word(command)
        if op == "check":
            return self.check(command)
        if op == "stop":
            return self.stop(command)
        if op == "counts":
            return {"lines": self.store.read()["lines"]}
        if op == "down":
            self.down()
            return {"ok": True}
        if op == "up":
            self.up()
            return {"ok": True}
        return {"ok": False, "error": f"no such op: {op!r}"}


def main() -> int:
    if "--both-signatures" not in sys.argv[2:]:
        # The tests run with the opt-out, so this service does too.
        import classical_defaults

        classical_defaults.apply()
    service = Service(sys.argv[1])
    service.up()
    print(
        json.dumps(
            {
                "url": service.url,
                "vitals": service.identity.did,
                "storeId": service.store.store_id,
                "mldsa": service.mldsa(),
            }
        ),
        flush=True,
    )
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            reply = service.answer(json.loads(line))
        except Exception as e:  # noqa: BLE001 - the test reads what went wrong
            reply = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        print(json.dumps(reply), flush=True)
    service.down()
    if service._second is not None:
        service._second[0].down()
    return 0


if __name__ == "__main__":
    sys.exit(main())
