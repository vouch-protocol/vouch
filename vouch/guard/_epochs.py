"""Grant epochs: a grant ends when its delegate's authority epoch moves on.

A grant may record the authority epoch its delegate held when it was issued,
as ``intent.delegateeEpoch``: a whole number from 0 to 2^53 - 1. A guard that
knows each delegate's current epoch (an epoch source, such as
:class:`vouch.status.authority.AuthorityEpochs`) accepts a delegated call only
when

- the grant that delegates to the caller (the last in the chain) records an
  epoch, and it equals the epoch the guard knows for the caller, and
- every earlier grant that records an epoch equals the epoch the guard knows
  for that grant's delegate.

The comparison is strict equality. A grant behind the known epoch was issued
before the authority moved on (a cancel), so it has ended. A grant ahead of
it names an epoch this guard has not seen, so it is refused until the guard
learns it: an issuer publishes a new epoch to every guard before it issues
grants under it. A missing or malformed epoch, a delegate whose epoch the
guard does not know, and a source that cannot answer are refused too. A
refusal comes before the credential is marked used, so a call refused here
uses nothing.

The guard reads the epochs from the verified delegation chain, never from its
own reading of the credential text.
"""

from __future__ import annotations

from typing import Any, Callable, Optional, Sequence, Tuple

#: Where a grant records its delegate's authority epoch: ``intent.<this>``.
GRANT_EPOCH_KEY = "delegateeEpoch"
#: The largest epoch, held exactly by every JSON reader and binding.
MAX_GRANT_EPOCH = 2**53 - 1

NOTE_MISSING = "grant_epoch_missing"
NOTE_MALFORMED = "grant_epoch_malformed"
NOTE_UNKNOWN = "authority_epoch_unknown"
NOTE_SOURCE_FAILED = "epoch_source_failed"
NOTE_STALE = "grant_epoch_stale"
NOTE_AHEAD = "grant_epoch_ahead"


def epoch_value(value: Any) -> Optional[int]:
    """``value`` as an epoch, or None when it is not one. A whole number from
    0 to 2^53 - 1; ``3.0`` reads as 3, since a JSON reader in another
    language cannot tell the two apart."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_GRANT_EPOCH else None
    if isinstance(value, float) and value.is_integer() and 0 <= value <= MAX_GRANT_EPOCH:
        return int(value)
    return None


def _note(code: str, *parts: str) -> str:
    return f"{code}:{','.join(parts)}" if parts else code


def grant_epoch_refusal(
    links: Sequence[Tuple[Any, Any]], epoch_of: Callable[[str], Any]
) -> Optional[str]:
    """None when every grant's recorded epoch holds, else the refusal note.

    ``links`` are the verified chain's ``(delegate DID, grant intent)`` pairs,
    root first. ``epoch_of(did)`` is the epoch the guard knows for ``did``:
    a whole number, None when it knows none, or it raises when it cannot
    answer. The last grant is checked first and must record an epoch; an
    earlier grant is checked when it records one. A note for an earlier grant
    names it (``link=<index>``).
    """
    last = len(links) - 1
    for index in range(last, -1, -1):
        subject, intent = links[index]
        where = () if index == last else (f"link={index}",)
        intent = intent if isinstance(intent, dict) else {}
        if GRANT_EPOCH_KEY not in intent:
            if index == last:
                return NOTE_MISSING
            continue
        recorded = epoch_value(intent[GRANT_EPOCH_KEY])
        if recorded is None:
            return _note(NOTE_MALFORMED, *where)
        if not isinstance(subject, str) or not subject:
            return _note(NOTE_UNKNOWN, *where)
        try:
            known = epoch_of(subject)
        except Exception as exc:  # noqa: BLE001 - a source that cannot answer refuses
            return _note(NOTE_SOURCE_FAILED, *where, type(exc).__name__)
        current = epoch_value(known)
        if current is None:
            return _note(NOTE_UNKNOWN, *where)
        if recorded < current:
            return _note(NOTE_STALE, *where, f"grant={recorded}", f"current={current}")
        if recorded > current:
            return _note(NOTE_AHEAD, *where, f"grant={recorded}", f"current={current}")
    return None


class SourceEpochs:
    """The epochs an authority source knows: ``epoch(did)`` asks the source
    about ``did`` with no live pass and reads ``last_seen_epoch``. A guard uses
    it when its authority source has no ``epoch`` method of its own."""

    def __init__(self, source: Callable[[str, Any], Any]) -> None:
        self._source = source

    def epoch(self, did: str) -> Any:
        facts = self._source(did, None)
        close = getattr(facts, "close", None)
        if callable(close) and not hasattr(facts, "last_seen_epoch"):
            close()  # a coroutine: this guard answers synchronously
            raise TypeError("the authority source answered asynchronously")
        return getattr(facts, "last_seen_epoch", None)

    def without_revoked(self, is_revoked: Callable[[str], bool]) -> "SourceEpochs":
        """The same, for a source that can leave out what an authority said."""
        without = getattr(self._source, "without_revoked", None)
        return SourceEpochs(without(is_revoked)) if callable(without) else self
