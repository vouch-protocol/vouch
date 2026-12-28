"""
A nesting check for parsed JSON values, and the rule for a whole number.

Canonicalizing a document (JCS) walks it recursively, so a document nested a
few thousand levels deep makes Python raise RecursionError. Verify helpers
call :func:`too_deep` first and refuse such a document cleanly. The walk here
is iterative, so it cannot hit the recursion limit itself.
"""

from typing import Any, List, Tuple

__all__ = ["MAX_NESTING", "is_count", "is_whole", "too_deep"]

# Far deeper than any signed object Vouch Protocol produces, and far below the
# depth at which canonicalizing would exhaust Python's recursion limit.
MAX_NESTING = 128


def too_deep(value: Any, limit: int = MAX_NESTING) -> bool:
    """True when objects and arrays in ``value`` nest more than ``limit`` levels."""
    stack: List[Tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        if depth > limit:
            return True
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))
    return False


def is_whole(value: Any) -> bool:
    """True for a whole number. True and False are not numbers here."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_count(value: Any) -> bool:
    """True for a whole number of zero or more, such as a size or an index."""
    return is_whole(value) and value >= 0
