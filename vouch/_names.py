"""One name for one thing.

Some options have two spellings: the name every Vouch Protocol SDK shares,
and the earlier Python name, which keeps working and means the same.
:func:`one_of` reads such an option. A caller gives it under one name. Both
names in one call is refused, so the two can never disagree.
"""

from typing import Any

#: The refusal when the trusted root is given under both names.
BOTH_TRUSTED_ROOTS = "name the trusted root once, as trusted_root or trusted_roots, not both"


def both_given(new_name: str, old_name: str) -> str:
    """The refusal text for an option given under both of its names."""
    if new_name == "trusted_root" and old_name == "trusted_roots":
        return BOTH_TRUSTED_ROOTS
    return f"give this once, as {new_name} or {old_name}, not both"


def one_of(new_name: str, new: Any, old_name: str, old: Any) -> Any:
    """The value of an option that has two names.

    Given means not None: an empty list or map counts as given.

    Args:
      new_name: The shared name, for example ``trusted_root``.
      new: What the caller gave under the shared name, or None.
      old_name: The earlier name, for example ``trusted_roots``.
      old: What the caller gave under the earlier name, or None.

    Returns:
      The value that was given, or None when neither was.

    Raises:
      TypeError: both were given.
    """
    if new is not None and old is not None:
        raise TypeError(both_given(new_name, old_name))
    return old if new is None else new


def switch_of(new_name: str, new: Any, old_name: str, old: Any) -> bool:
    """The value of a yes or no option that has two names.

    The earlier name defaults to False, so False there reads as left out.
    The shared name defaults to None.

    Args:
      new_name: The shared name, for example ``post_quantum``.
      new: What the caller gave under the shared name, or None.
      old_name: The earlier name, for example ``hybrid``.
      old: What the caller gave under the earlier name (False when left out).

    Returns:
      True when either name asked for it.

    Raises:
      TypeError: the earlier name is true and the shared name is given too.
    """
    if old and new is not None:
        raise TypeError(both_given(new_name, old_name))
    return bool(old) if new is None else bool(new)
