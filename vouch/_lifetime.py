"""The one lifetime rule every Vouch Protocol signer applies.

A signed object (credential, grant, status list, live_pass, lease) carries a
lifetime in whole seconds. A lifetime of zero or less would sign something
that is already expired, and a fraction or a bool is a caller mistake, so
every builder refuses them before it signs anything.
"""

from typing import Any

#: The refusal for a lifetime that is not a whole number of seconds above zero.
INVALID_VALID_SECONDS = "valid_seconds must be a whole number of seconds greater than zero"


def check_valid_seconds(valid_seconds: Any) -> None:
    """Refuse a lifetime that is not a whole number of seconds above zero.

    None is allowed: it means "use the default" or "no end date", whichever
    the caller documents.

    Args:
      valid_seconds: The requested lifetime in seconds, or None.

    Raises:
      ValueError: ``valid_seconds`` is a bool, not an int, or zero or less.
    """
    if valid_seconds is None:
        return
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0:
        raise ValueError(INVALID_VALID_SECONDS)
