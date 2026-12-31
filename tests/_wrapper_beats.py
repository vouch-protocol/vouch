"""Shared people, grants and guards for the agent framework wrapper tests.

Each framework test runs the same beats through the real framework:

- identity: a signed call is accepted by a guard, a tampered one refused;
- delegation: a helper signing under a grant chain from a trusted root is
  accepted;
- attenuation: a call outside the grant, over its amount, or under an
  expired grant is refused, and the tool does not run.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard, call_resource
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore

REFUSED = "Refused by Vouch Protocol, so the tool did not run"


def party() -> Signer:
    """A fresh did:key identity."""
    return Signer.from_keypair(generate_identity())


def guard(trust: Dict[str, Any], target: str) -> Guard:
    """A guard for ``target`` that allows any action on any resource from
    the parties ``trust`` names."""
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": target,
                "trust": trust,
                "network": {"didResolution": False},
                "checks": {"revocation": False},
                "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )


def trusting(signer: Signer, target: str) -> Guard:
    """A guard that trusts ``signer``'s key directly."""
    return guard({"keys": {signer.did: signer.get_public_key_multikey()}}, target)


def rooted_at(root: Signer, target: str) -> Guard:
    """A guard that trusts any delegate whose grant chain starts at ``root``."""
    return guard({"roots": [root.did]}, target)


def check(g: Guard, credential: Dict[str, Any], target: str) -> Any:
    """The guard's decision on a credential, for the call it names."""
    intent = credential["credentialSubject"]["intent"]
    return g.check(credential, Call(intent["action"], intent["resource"], target=target))


def tampered(credential: Dict[str, Any]) -> Dict[str, Any]:
    """The credential with its resource swapped after signing."""
    out = copy.deepcopy(credential)
    out["credentialSubject"]["intent"]["resource"] = "calendar:mallory/mon"
    return out


def args_resource(arguments: Dict[str, Any]) -> str:
    return call_resource(arguments)


def calendar_grant(root: Signer, agent: Signer, action: str = "read_day") -> Dict[str, Any]:
    """``root`` lets ``agent`` read Alice's calendar."""
    return vouch.delegate(
        action=action,
        target="calendar",
        resource="calendar:alice",
        to=agent.did,
        signer=root,
    )


def helper_chain(
    root: Signer, agent: Signer, helper: Signer, action: str = "read_day"
) -> List[Any]:
    """``root`` grants ``agent``, which passes the grant on to ``helper``:
    the grant chain the helper signs under."""
    grant = calendar_grant(root, agent, action)
    sub = vouch.delegate(
        action=action,
        target="calendar",
        resource="calendar:alice",
        to=helper.did,
        signer=agent,
        parent_credential=grant,
    )
    return vouch.grant_chain(grant, sub)


def spend_grant(root: Signer, agent: Signer, cap: int = 100, action: str = "pay") -> Dict[str, Any]:
    """``root`` lets ``agent`` pay invoices up to ``cap`` each."""
    return vouch.delegate(
        action=action,
        target="bank",
        resource="invoices",
        to=agent.did,
        signer=root,
        max_spend=cap,
    )


def expired_grant(root: Signer, agent: Signer, action: str = "read_day") -> Dict[str, Any]:
    """A calendar grant that ended ten minutes ago."""
    past = datetime.now(timezone.utc) - timedelta(minutes=20)
    return root.sign(
        {
            "action": action,
            "target": "calendar",
            "resource": "calendar:alice",
            "delegatee": agent.did,
        },
        valid_seconds=600,
        valid_from=past,
    )
