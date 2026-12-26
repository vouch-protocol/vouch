"""Reading the one header a request carries its credential in."""

from __future__ import annotations

from typing import Any, Optional, Sequence

__all__ = ["joined_value"]


def joined_value(values: Sequence[Any]) -> Optional[Any]:
    """Every line of a header, joined with ``", "`` as web servers join them,
    or None when the request does not send it.

    A request that sends the header on more than one line gets its lines as
    one text, as web servers and the Fetch ``Request`` join them (WSGI does this before this code sees them). Every reader then
    takes the same text. Two credentials joined are no JSON, so a request that
    sends two credentials is refused as a credential the guard cannot read.
    """
    if len(values) > 1:
        return ", ".join(map(str, values))
    return values[0] if values else None
