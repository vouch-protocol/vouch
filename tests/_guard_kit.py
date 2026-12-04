"""Shared setup for the guard tests: identities, policies, a revocable grant.

Every identity is a did:key (it resolves offline), or a did:web whose key is
pinned in ``trust.keys``, so no test touches the network.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, Optional

from vouch import Signer
from vouch.delegation.grants import chain_links
from vouch.guard import Guard
from vouch.keys import generate_identity
from vouch.replay import MemoryNonceTracker
from vouch.policy import Policy
from vouch.status.list import StatusList, build_status_list_entry

TARGET = "calendar"
STATUS_URL = "https://company.example/status/agents"


def identity(domain: Optional[str] = None):
    """``(did, signer)`` for a fresh did:key (or did:web with ``domain``)."""
    ident = generate_identity(domain) if domain else generate_identity()
    return ident.did, Signer(private_key=ident.private_key_jwk, did=ident.did)


def policy(
    trust: Dict[str, Any],
    rules: Iterable[Dict[str, Any]],
    *,
    target: Optional[str] = TARGET,
    **sections: Any,
) -> Policy:
    document: Dict[str, Any] = {"version": 1, "trust": trust, "rules": list(rules)}
    if target is not None:
        document["target"] = target
    document.update(sections)
    return Policy.from_dict(document, env={})


def allow_all(did: str = "*", **entry: Any) -> Dict[str, Any]:
    rule = {"action": "*", "target": "*", "resource": "**"}
    rule.update(entry)
    return {"did": did, "allow": [rule]}


def guard(
    trust: Dict[str, Any],
    rules: Iterable[Dict[str, Any]] = (allow_all(),),
    *,
    store: Any = None,
    status_fetch: Any = None,
    target: Optional[str] = TARGET,
    **sections: Any,
) -> Guard:
    sections.setdefault("checks", {"revocation": False})
    return Guard(
        policy(trust, rules, target=target, **sections),
        replay_store=store if store is not None else MemoryNonceTracker(),
        status_fetch=status_fetch,
    )


class World:
    """A company (the trusted root), an agent, and a revocable grant from the
    company to the agent for ``read_events`` on ``calendar/work``."""

    def __init__(self, grant_action: str = "read_events") -> None:
        self.company_did, self.company = identity()
        self.agent_did, self.agent = identity()
        self.status = StatusList(status_list_id=STATUS_URL)
        self.index = self.status.allocate_index()
        self.grant = self.company.sign(
            {
                "action": grant_action,
                "target": TARGET,
                "resource": "calendar/work",
                "delegatee": self.agent_did,
            },
            valid_seconds=3600,
            credential_status=build_status_list_entry(
                status_list_credential=STATUS_URL, status_list_index=self.index
            ),
        )
        self.published = self.company.sign_status_list(self.status)
        self.fetch_error: Optional[BaseException] = None
        self.fetches = 0

    def fetch(self, url: str) -> Dict[str, Any]:
        self.fetches += 1
        if self.fetch_error is not None:
            raise self.fetch_error
        return self.published

    def revoke(self) -> None:
        self.status.revoke(self.index)
        self.published = self.company.sign_status_list(self.status)

    def call(self, tool: str, calendar: str, chain: bool = True, valid_seconds: int = 60) -> str:
        intent = {"action": tool, "target": TARGET, "resource": f"calendar/{calendar}"}
        if chain:
            credential = self.agent.sign(
                intent,
                delegation_chain=chain_links([self.grant], intent),
                valid_seconds=valid_seconds,
            )
        else:
            credential = self.agent.sign(intent, valid_seconds=valid_seconds)
        return json.dumps(credential)

    def guard(self, *, revocation: bool = True, store: Any = None, **trust: Any) -> Guard:
        trust_section = {"issuers": [self.agent_did], "roots": [self.company_did]}
        trust_section.update(trust)
        entries = [
            {"action": t, "target": TARGET, "resource": "**"} for t in ("read_events", "add_event")
        ]
        return Guard(
            policy(
                trust_section,
                [
                    {"did": self.agent_did, "allow": entries},
                    {"did": self.company_did, "allow": entries},
                ],
                checks={"revocation": revocation},
            ),
            replay_store=store if store is not None else MemoryNonceTracker(),
            status_fetch=self.fetch,
        )


def own_call(credential: Any) -> Any:
    """The call a credential names (for tests about identity, not the call)."""
    from vouch.guard import Call

    parsed = json.loads(credential) if isinstance(credential, str) else credential
    intent = (
        ((parsed or {}).get("credentialSubject") or {}).get("intent") or {}
        if isinstance(parsed, dict)
        else {}
    )
    return Call(
        intent.get("action") if isinstance(intent.get("action"), str) else "-",
        intent.get("resource") if isinstance(intent.get("resource"), str) else "",
        target=intent.get("target") if isinstance(intent.get("target"), str) else "-",
    )


def check_own_call(trust: Dict[str, Any], credential: Any, **sections: Any) -> Any:
    """A guard with ``trust`` (and allow-all rules) checking the call the
    credential itself names: the old "gate" question, is this a good
    credential from someone we trust."""
    status_fetch = sections.pop("status_fetch", None)
    store = sections.pop("store", None)
    sections.setdefault("checks", {"revocation": False})
    return guard(trust, store=store, status_fetch=status_fetch, target=None, **sections).check(
        credential, own_call(credential)
    )
