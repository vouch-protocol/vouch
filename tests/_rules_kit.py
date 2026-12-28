"""A short way to write a policy document with rules in a test.

``Rules(target="crm", issuers=[did]).allow("read", resource="customers/**")``
is the policy dict a ``vouch-policy.json`` file holds: ``vouch.verify``, a
``Guard`` and the MCP signer take it as they take any policy dict.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional

from vouch.policy import Policy


class Rules(dict):
    """A policy document with a ``rules`` section (empty until ``allow``)."""

    def __init__(
        self,
        *,
        target: Optional[str] = None,
        roots: Any = None,
        issuers: Any = None,
        **sections: Any,
    ) -> None:
        document: Dict[str, Any] = {"version": sections.pop("version", 1)}
        if target is not None:
            document["target"] = target
        document.update(copy.deepcopy(sections))
        trust = dict(document.get("trust") or {})
        if roots is not None:
            trust["roots"] = list(roots)
        if issuers is not None:
            trust["issuers"] = list(issuers)
        if trust or "trust" in document:
            document["trust"] = trust
        document.setdefault("rules", [])
        super().__init__(document)

    def allow(
        self,
        action: str,
        *,
        resource: Optional[str] = None,
        target: Optional[str] = None,
        did: str = "*",
        tier: Optional[str] = None,
        **more: Any,
    ) -> "Rules":
        """A copy that also allows ``action`` on ``resource`` for ``did``."""
        entry: Dict[str, Any] = {"action": action}
        for key, value in (("target", target), ("resource", resource), ("tier", tier)):
            if value is not None:
                entry[key] = value
        entry.update(copy.deepcopy(more))
        made = Rules.__new__(Rules)
        dict.__init__(made, copy.deepcopy(dict(self)))
        blocks: List[Dict[str, Any]] = made["rules"]
        if not blocks or blocks[-1]["did"] != did:
            blocks.append({"did": did, "allow": []})
        blocks[-1]["allow"].append(entry)
        return made

    def to_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(dict(self))

    def policy(self, env: Any = None) -> Policy:
        return Policy.from_dict(self.to_dict(), env={})
