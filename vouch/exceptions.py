"""The errors Vouch Protocol raises on purpose.

``PolicyError`` means a policy (or a guard built from one) cannot protect
anything as written, so the component refuses to start. ``Refused`` is what a
guarded plain function raises when its call is refused; it carries the
guard's :class:`vouch.guard.Decision`.
"""

from __future__ import annotations

from typing import Any, Optional

__all__ = ["VouchError", "PolicyError", "Refused", "CallNotSent"]


class VouchError(Exception):
    """The base of the errors Vouch Protocol raises on purpose.

    Example:
      ```python
      from vouch import Policy, VouchError

      try:
          Policy.from_dict({"version": 2})
      except VouchError as err:  # every error Vouch Protocol raises on purpose
          print(type(err).__name__)  # PolicyError
      ```
    """


class PolicyError(VouchError, ValueError):
    """A policy cannot be used: a component refuses to start on it.

    It is a ``ValueError`` too, so code that caught the configuration errors
    of the older guards keeps working.

    Example:
      ```python
      from vouch import Policy, PolicyError

      try:
          Policy.from_dict({"version": 1, "credential": {"maxLifetime": 3600}})
      except PolicyError as err:
          print(err)  # <memory>: /credential/maxLifetime: must be a duration like "90s", "5m", "1h" or "30d"
      ```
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


class CallNotSent(VouchError, PermissionError):
    """A call to a guarded MCP server was not sent, so the server never saw it.

    :meth:`vouch.AgentIdentity.call` raises it when it cannot sign the call for exactly
    what the call does: the server says nothing clear about what to sign for
    the tool, the arguments do not fit what it says, or the call is outside the
    grant the agent holds. The message says why, and what to do.

    It is a ``PermissionError`` too, as :class:`vouch.autosign.SigningRefusedError` is.

    Example:
      ```python
      from vouch.exceptions import CallNotSent, VouchError

      error = CallNotSent("read_customer was not sent: say which server this is, with target=")
      print(isinstance(error, VouchError), isinstance(error, PermissionError))  # True True
      ```
    """
