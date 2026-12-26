"""The errors Vouch Protocol raises on purpose.

``PolicyError`` means a policy (or a guard built from one) cannot protect
anything as written, so the component refuses to start. ``Refused`` is what a
guarded plain function raises when its call is refused; it carries the
guard's :class:`vouch.guard.Decision`.

Each of them has ``help``: what to do next, in one or two plain sentences
from the help table, or None when the table has nothing for it. The message
itself stays as it was.
"""

from __future__ import annotations

from typing import Any, Optional

__all__ = ["VouchError", "PolicyError", "Refused", "CallNotSent"]


class VouchError(Exception):
    """The base of the errors Vouch Protocol raises on purpose.

    ``help`` says what to do next, in one or two plain sentences (None when
    the help table has nothing for this error). It is fixed text, so it never
    repeats anything from the message.

    Example:
      ```python
      from vouch import Policy, VouchError

      try:
          Policy.from_dict({"version": 2})
      except VouchError as err:  # every error Vouch Protocol raises on purpose
          print(type(err).__name__)  # PolicyError
      ```
    """

    @property
    def help(self) -> Optional[str]:
        """What to do next, in one or two plain sentences, or None."""
        return self._help()

    def _help(self) -> Optional[str]:
        from vouch._help import help_for

        return help_for(str(self))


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
          print(err.help)  # The policy file has a setting that is missing, ...
      ```
    """

    def _help(self) -> Optional[str]:
        from vouch._help import help_for_group, help_for_message

        found = help_for_message(str(self))
        if found != help_for_group("unexpected-error"):
            return found
        # Whatever else it says, the policy is what has to change.
        return help_for_group("policy-invalid")


class Refused(VouchError, PermissionError):
    """A guarded call was refused. ``decision`` says why, in the fixed
    refusal vocabulary (``decision.reason`` and ``decision.detail``), and
    ``help`` says what the caller can do next. ``code`` is one fixed word for a
    refused chain of grants or a credential used again, or None. It is the code
    of the message, so it can go wherever the message goes. The exact one, for
    this program and its log, is ``decision.code``."""

    def __init__(self, decision: Any, name: Optional[str] = None) -> None:
        self.decision = decision
        self.name = name
        reason = getattr(decision, "reason", None) or "refused"
        detail = getattr(decision, "detail", None)
        super().__init__(f"{reason} ({detail})" if detail else reason)

    @property
    def code(self) -> Optional[str]:
        """The fixed code of the message, or None when it has none. It says
        nothing more than the message does. ``decision.code`` can: keep that
        one in this program and its log."""
        from vouch._help import code_for

        return code_for(
            getattr(self.decision, "reason", None), getattr(self.decision, "detail", None)
        )

    def _help(self) -> Optional[str]:
        found = getattr(self.decision, "help", None)
        if isinstance(found, str):
            return found
        from vouch._help import help_for

        return help_for(
            getattr(self.decision, "reason", None), getattr(self.decision, "detail", None)
        )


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
