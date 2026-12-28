"""The fixed codes of refusals, and the help for them.

A refused chain of grants, or a credential used again, has one fixed code,
such as ``scope_exceeds_parent`` or ``nonce_replay``. It is spelled the same in
every language of Vouch Protocol, so a program can match on it. The result
types carry it already (``VerifyOutcome.code``, ``Decision.code``,
``FleetResult.code``). Use :func:`code_for` when all you have is a reason, for
example from a log line or a server's answer.

Example:
  ```python
  from vouch.refusals import REFUSAL_CODES, code_for

  print(code_for("credential already used"))  # nonce_replay
  print(code_for("no credential"))  # None
  print(len(REFUSAL_CODES))  # 12
  ```
"""

from vouch._help import REFUSAL_CODES, code_for, help_for

__all__ = ["REFUSAL_CODES", "code_for", "help_for"]
