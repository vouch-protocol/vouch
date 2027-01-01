"""Which callers a policy names one by one.

What a policy says of one DID holds for that one agent. So wherever a policy
decides, the core has to know its names: every guard, ``vouch.verify`` and
``vouch verify`` ask here. The rule itself is the core's (``callersByName``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence


def names_document(policy: Any) -> Dict[str, Any]:
    """What the core reads of a policy to say whom it names, as a policy
    document writes it."""
    trust, credential = policy.trust, policy.credential
    return {
        "trust": {
            "issuers": list(trust.issuers),
            "keys": {did: None for did in trust.keys},
            "roots": list(trust.roots),
        },
        "credential": {
            "requirePostQuantum": credential.require_post_quantum,
            "requireSuites": list(credential.require_suites),
        },
        "heartbeat": {"vitals": list(policy.heartbeat.trusted_vitals)},
        "rules": [{"did": did} for did in policy.rules.by_did],
    }


def callers_by_name(document: Mapping[str, Any], also: Sequence[str] = ()) -> List[str]:
    """The callers :func:`names_document` names, with the ones in ``also``."""
    from vouch import _corecall

    request = {"fn": "callersByName", "document": document, "also": list(also)}
    return _corecall.call("policy_rules", request)["dids"]
