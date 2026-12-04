"""The errors Vouch Protocol raises on purpose.

``PolicyError`` means a policy (or a guard built from one) cannot protect
anything as written, so the component refuses to start. ``Refused`` is what a
guarded plain function raises when its call is refused; it carries the
guard's :class:`vouch.guard.Decision`.
"""

from __future__ import annotations

from typing import Any, Optional

__all__ = ["VouchError", "PolicyError", "Refused"]


class VouchError(Exception):
    """The base of the errors Vouch Protocol raises on purpose."""


class PolicyError(VouchError, ValueError):
    """A policy cannot be used: a component refuses to start on it.

    It is a ``ValueError`` too, so code that caught the configuration errors
    of the older guards keeps working.
    """


class Refused(VouchError, PermissionError):
    """A guarded call was refused. ``decision`` says why, in the fixed
    refusal vocabulary (``decision.reason`` and ``decision.detail``)."""

    def __init__(self, decision: Any, name: Optional[str] = None) -> None:
        self.decision = decision
        self.name = name
        reason = getattr(decision, "reason", None) or "refused"
        detail = getattr(decision, "detail", None)
        super().__init__(f"{reason} ({detail})" if detail else reason)
