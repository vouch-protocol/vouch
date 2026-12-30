"""Write test-vectors/job/counter.json: the job counter, played step by step.

A lead and two helpers make calls under one job card. Each step holds what
the core's job check said about the call (``check``), the call's arguments,
what a memory counter answers (``taken``, without the random request id),
and the guard's final words (``job.answer``). The file ends with what the
counter holds: the counts, the requests and the family.

Every language plays the steps on its own memory counter, which calls the
core's ``job.takeStep``, and must get the same answers, so one family shares
one set of limits whatever language its guard is written in.

Run from the repository root, with a throwaway HOME:

    HOME=$(mktemp -d) python scripts/gen_job_counter_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import AgentIdentity  # noqa: E402
from vouch.crypto import data_integrity_hybrid, multikey  # noqa: E402
from vouch.keys import MLDSA_KEY_ID, KeyPair, StoredKey  # noqa: E402
from vouch.delegation.grants import grant_chain  # noqa: E402
from vouch.job import MemoryJobStore  # noqa: E402
from vouch.job._rules import call_resource, issue_card, rule  # noqa: E402

TARGET = "acme-dev"
NOW = "2026-12-28T12:05:00Z"
BODY = {
    "title": "Look up customers and email Asha",
    "endsIn": 3600,
    "lines": [
        {"action": "crm_lookup", "different": "customer_id", "max": 20},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}


LATER = "2026-12-28T12:07:00Z"
OUT = ROOT / "test-vectors" / "job" / "counter.json"


def _kept_mldsa() -> Tuple[bytes, bytes]:
    """The owner's ML-DSA-44 key pair (public, secret) the written vector
    holds, or a new one. ML-DSA keys are not made from a seed, so the key
    already written is kept."""
    try:
        owner = json.loads(OUT.read_text(encoding="utf-8"))["owner"]
        return (
            base64.b64decode(owner["mldsaPublicKey"]),
            base64.b64decode(owner["mldsaSecretKey"]),
        )
    except (OSError, ValueError, KeyError):
        return data_integrity_hybrid.generate_mldsa_keypair(44)


def _owner() -> AgentIdentity:
    """The owner: a did:key from a fixed seed, with an ML-DSA-44 key too, so
    the card names the owner's ML-DSA key and each yes carries both proofs."""
    priv = Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(b"vouch-job-counter-vector:owner").digest()
    )
    raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    public, secret = _kept_mldsa()
    keypair = KeyPair(
        private_key_jwk=jwk.JWK.from_pyca(priv).export_private(),
        public_key_jwk=jwk.JWK.from_pyca(priv.public_key()).export_public(),
        did="did:key:" + multikey.encode_ed25519_public(raw_pub),
        additional_keys=[
            StoredKey(
                id=MLDSA_KEY_ID,
                alg="ML-DSA-44",
                public_key=multikey.encode_mldsa_public(public),
                private_key=secret,
            )
        ],
    )
    return AgentIdentity.from_keypair(keypair)


def _taken(answer: Dict[str, Any]) -> Dict[str, Any]:
    """The store's answer as every language must give it (the request id is
    random, so it is left out)."""
    return {k: v for k, v in answer.items() if k != "usedApproval"}


def main() -> None:
    owner = _owner()
    lead = AgentIdentity(persist=False)
    helper = AgentIdentity(persist=False)
    grandchild = AgentIdentity(persist=False)
    deployer = AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = issue_card(owner, lead.did, BODY, store_id=store.store_id, target=TARGET)
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    to_helper = lead.delegate(to=helper.did, action=["crm_lookup"], parent_credential=[card])
    helper_chain = grant_chain([card], to_helper)
    to_grandchild = helper.delegate(
        to=grandchild.did, action=["crm_lookup"], parent_credential=helper_chain
    )
    grandchild_chain = grant_chain(helper_chain, to_grandchild)
    to_deployer = lead.delegate(to=deployer.did, action=["deploy"], parent_credential=[card])
    deployer_chain = grant_chain([card], to_deployer)
    chains = {
        "lead": [card],
        "helper": helper_chain,
        "grandchild": grandchild_chain,
        "deployer": deployer_chain,
    }
    agents = {"lead": lead, "helper": helper, "grandchild": grandchild, "deployer": deployer}
    seed = owner._signer._raw_priv.private_bytes_raw().hex()
    mldsa_public, mldsa_secret = (
        base64.b64encode(owner._signer.public_key_mldsa()).decode(),
        base64.b64encode(owner._signer._mldsa_secret).decode(),
    )

    steps: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []
    signed: List[Dict[str, Any]] = []

    def call(
        who: str,
        action: str,
        arguments: Dict[str, Any],
        what: str,
        again: int = -1,
        now: str = NOW,
    ) -> None:
        if again >= 0:
            credential = signed[again]
        else:
            credential = agents[who].sign(
                action=action,
                target=TARGET,
                resource=call_resource(card_id, arguments),
                parent_credential=chains[who],
            )
        signed.append(credential)
        resource = credential["credentialSubject"]["intent"]["resource"]
        checked = rule(
            "job.check",
            credential=credential,
            call={"action": action, "target": TARGET, "resource": resource, "arguments": arguments},
            storeId=store.store_id,
        )
        if checked["kind"] == "free":
            taken = store.free(checked)
        else:
            taken = store.take(checked, arguments, now)
        steps.append(
            {
                "what": what,
                "now": now,
                "check": checked,
                "arguments": arguments,
                "taken": _taken(taken),
                "answer": rule("job.answer", check=checked, taken=taken),
            }
        )

    def approve(n: int, seconds: int) -> None:
        request = store.read()["requests"][n - 1]
        approval = rule(
            "approval.build",
            card=card,
            request=request,
            now=NOW,
            seconds=seconds,
            seed=seed,
            mldsaSecretKey=mldsa_secret,
        )["approval"]
        store.approve(n, approval, card, now=NOW)
        events.append(
            {
                "after": len(steps),
                "kind": "approve",
                "n": n,
                "seed": seed,
                "mldsaSecretKey": mldsa_secret,
                "seconds": seconds,
                "now": NOW,
            }
        )

    for i in range(1, 20):
        call("lead", "crm_lookup", {"customer_id": f"C{i}"}, f"customer {i} of 20")
    call("helper", "crm_lookup", {"customer_id": "c1"}, "a helper: c1 is not C1, the 20th")
    call("grandchild", "crm_lookup", {"customer_id": "C20"}, "the 21st customer: full")
    call("lead", "crm_lookup", {"customer_id": "C5"}, "C5 again takes no slot")
    call("grandchild", "crm_lookup", {"customer_id": "C20"}, "C20 again: the same open request")
    call("lead", "crm_lookup", {"customer_id": "C21"}, "another new customer: a new request")
    call("lead", "crm_lookup", {"customer_id": "C5"}, "one signed call shown twice", again=21)
    call("lead", "send_email", {"to": "asha@acme.com"}, "the one email")
    call("lead", "send_email", {"to": "asha@acme.com"}, "a second email: full")
    call("lead", "deploy", {"env": "prod"}, "deploy waits for the owner")
    deploy = next(r for r in store.read()["requests"] if r["action"] == "deploy")
    approve(deploy["n"], 300)
    call(
        "deployer",
        "deploy",
        {"env": "prod"},
        "another helper asks for the same deploy: the lead's yes is not its own",
    )
    call("lead", "deploy", {"env": "prod"}, "the owner said yes: deploy goes once")
    call("lead", "deploy", {"env": "prod"}, "a second deploy asks again")
    again = store.read()["requests"][-1]
    approve(again["n"], 60)
    call(
        "lead",
        "deploy",
        {"env": "prod"},
        "a yes that ran out is no yes when it is used: asked again",
        now=LATER,
    )
    store.stop()
    events.append({"after": len(steps), "kind": "stop"})
    call("lead", "crm_lookup", {"customer_id": "C1"}, "stopped: even a counted customer")

    held = store.read()
    end = {
        "lines": held["lines"],
        "requests": [{k: v for k, v in r.items() if k != "requestId"} for r in held["requests"]],
        "members": held["members"],
        "family": rule("job.family", members=held["members"]),
    }
    out = {
        "about": [
            "The job counter, played step by step. One card, a lead, a helper, the helper's "
            "own helper and a second helper that may deploy.",
            "Each step: the time, the core's job check of the call, its arguments, what a "
            "memory counter answers at that time (taken; the random request id left out), "
            "and job.answer.",
            "events: after that many steps, 'approve' has the owner sign a yes to request n "
            "with approval.build (the test owner's seed, at 'now', lasting 'seconds'; the "
            "request id is each counter's own) and the counter keeps it; 'stop' stops the job.",
            "A yes counts only for the agent that asked, and only while it lasts: the counter "
            "checks it again each time it would use it.",
            "end: what the counter holds at the end (request ids left out), and job.family "
            "of its members.",
        ],
        "storeId": store.store_id,
        "owner": {
            "seed": seed,
            "mldsaPublicKey": mldsa_public,
            "mldsaSecretKey": mldsa_secret,
            "now": NOW,
        },
        "card": card,
        "steps": steps,
        "events": events,
        "end": end,
    }
    path = OUT
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(steps)} steps)")


if __name__ == "__main__":
    main()
