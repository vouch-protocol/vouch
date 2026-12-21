"""The grant an agent signs under when its code names none: ``VOUCH_GRANT``.

An operator sets ``VOUCH_GRANT`` to the path of the grant (or grant chain) an
agent was handed. Every call the agent signs is then signed under that grant,
by the same rules as ``parent=`` in code. A call outside the grant is refused
and does not run.

* The file is read again for each call, so a new grant needs no restart. While
  the variable is set and the file cannot be used, every call is refused.
* It counts for the process's own identity (the one ``VOUCH_DID`` or
  ``VOUCH_KEY`` names, or the only one saved), under whatever DID it signs, and
  for the agent the grant names. Another signer in the same process does not
  use it, and one log line says so. That takes a grant that names somebody
  else: until one was read, every signer is refused. When the process has no
  identity of its own, every signer uses it.
* No refusal names the file, because the reader can be the model. The log does.
* ``parent=`` in code comes first.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    List,
    NamedTuple,
    NoReturn,
    Optional,
    Set,
    Tuple,
    Union,
)

from vouch import timefmt
from vouch._readfile import read_regular_file
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.agent import Agent

logger = logging.getLogger("vouch.autosign")

GRANT_ENV = "VOUCH_GRANT"

#: A grant or a grant chain is a small JSON document; a larger file is not one.
MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024

#: What a log line already said, and how many of them are kept.
_TOLD: Set[str] = set()
_TOLD_MAX = 1000

#: Whom the grant was for when ``VOUCH_GRANT`` (the key) was last readable.
_LAST_NAMED: Dict[str, Optional[str]] = {}


class OperatorGrantError(ValueError):
    """``VOUCH_GRANT`` is set and names no usable grant, so nothing is signed.

    ``path`` is the file, which the message leaves out."""

    def __init__(self, message: str, path: Optional[str] = None) -> None:
        super().__init__(message)
        self.path = path


class Under(NamedTuple):
    """What a call is signed under.

    Attributes:
      parent: the grant or grant chain, or None.
      words: for a refusal: ``""``, ``" under the grant"`` or ``" under the
        grant VOUCH_GRANT names"``.
      path: the file ``VOUCH_GRANT`` names, when the grant is that one.
    """

    parent: Optional[ParentCredential]
    words: str
    path: Optional[str] = None

    def refuse(self, error: ValueError) -> NoReturn:
        """Raise ``error`` again, naming the grant when the code did not give it."""
        if self.path is None:
            raise error
        _tell_once(f"The grant {GRANT_ENV} names is {self.path}")
        raise ValueError(f"{error}. The grant is the one {GRANT_ENV} names") from error

    def sign(self, signer: Signer, intent: Dict[str, Any], **options: Any) -> Dict[str, Any]:
        """Sign the call ``intent`` describes."""
        self.check(intent)
        try:
            return signer.sign(intent, parent_credential=self.parent, **options)
        except ValueError as e:
            self.refuse(e)

    def check(self, intent: Dict[str, Any]) -> None:
        """Refuse to sign a grant as if it were a call, under ``VOUCH_GRANT``:
        what comes back would not hold the grant above it, and the helper that
        gets it could not use it."""
        from vouch.delegation.grants import is_grant_intent

        if self.path is not None and is_grant_intent(intent):
            raise ValueError(
                "this names a delegatee, so it is a grant. Use delegate(), which gives back "
                f"the whole chain to hand on, with the grant {GRANT_ENV} names in it"
            )

    def grant(
        self, signer: Signer, intent: Dict[str, Any], **options: Any
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Sign the grant ``intent`` describes. Under ``VOUCH_GRANT`` the caller
        never held the grant above it, so the whole chain comes back."""
        from vouch.delegation.grants import grant_chain, is_grant_intent

        if self.path is not None and not is_grant_intent(intent):
            raise ValueError("a grant needs to=, the DID of the agent it is for")
        try:
            made = signer.sign(intent, parent_credential=self.parent, **options)
            return made if self.path is None else grant_chain(self.parent, made)
        except ValueError as e:
            self.refuse(e)


#: Signed under no grant.
NO_GRANT = Under(None, "")


def parse_grant_text(text: str) -> Union[Dict[str, Any], List[Any]]:
    """A grant (a JSON object) or a grant chain (a JSON list) from its text.

    Raises:
      ValueError: it is neither, or too large to be one.
    """
    if len(text) > MAX_GRANT_FILE_BYTES:
        raise ValueError("the file is too large to be a grant or a grant chain")
    try:
        value = json.loads(text[1:] if text.startswith("\ufeff") else text)
    except (ValueError, RecursionError) as e:
        raise ValueError(f"it is not JSON ({e})") from None
    if not isinstance(value, (dict, list)) or not value:
        raise ValueError("it is not a grant (a JSON object) or a grant chain (a JSON list)")
    return value


def read_operator_grant(source: str) -> Tuple[str, Union[Dict[str, Any], List[Any]]]:
    """``(the full path, the grant)`` that ``VOUCH_GRANT`` (``source``) names.

    Raises:
      OperatorGrantError: it names no usable grant.
    """
    if not source.strip():
        raise OperatorGrantError(f"{GRANT_ENV} is set but empty: give it the path of the grant")
    if source.lstrip().startswith(("{", "[")):
        raise OperatorGrantError(f"{GRANT_ENV} takes the path of the grant file, not the grant")
    path = os.path.abspath(os.path.expanduser(source))
    try:
        raw = read_regular_file(path, MAX_GRANT_FILE_BYTES)
        return path, parse_grant_text(raw.decode("utf-8"))
    except UnicodeDecodeError:
        why = "it is not UTF-8 text"
    except OSError as e:
        why = e.strerror or type(e).__name__
    except ValueError as e:
        why = str(e)
    raise OperatorGrantError(f"the grant {GRANT_ENV} names cannot be used: {why}", path)


def _same(one: str, other: str) -> bool:
    """Whether two DIDs could name one agent. Letter case is ignored, so a
    did:web written two ways is one agent; signing makes the exact check. (One
    key of an agent, ``did:web:a#key-1``, is no agent.)"""
    return one.lower() == other.lower()


def _own_did(key: Optional[str]) -> Optional[str]:
    """The DID of the process's own identity, or None when it has none, or
    when that identity holds ``key`` (a public Multikey): then the signer who
    asks is the process itself, under another DID."""
    from vouch.autosign import resolve_signer

    signer = resolve_signer()
    if signer is not None and key is not None and signer.get_public_key_multikey() == key:
        return None
    named = os.environ.get("VOUCH_DID")
    return named or (None if signer is None else signer.get_did())


def _delegatee(grant: Any) -> Optional[str]:
    from vouch.autosign import _parent_intent

    did = _parent_intent(grant).get("delegatee")
    return did if isinstance(did, str) else None


def _tell_once(text: str) -> None:
    if text not in _TOLD and len(_TOLD) < _TOLD_MAX:
        _TOLD.add(text)
        logger.warning("%s", text)


def grant_for(
    did: Optional[str],
    parent: Optional[ParentCredential] = None,
    *,
    own: bool = False,
    key: Optional[str] = None,
    tell: Optional[Callable[[str], Any]] = None,
) -> Under:
    """What the agent ``did`` signs a call under: ``parent`` when it is given,
    else the grant ``VOUCH_GRANT`` names when that one is for this agent.

    Args:
      did: who signs, or None when no identity was found.
      own: True when the caller knows ``did`` is the process's own identity.
      key: the signer's public key, as a Multikey: the process's own identity
        may sign under more than one DID.
      tell: receives the line that says another signer does not use the grant
        (default: the log, once for each signer).

    Raises:
      OperatorGrantError: ``VOUCH_GRANT`` is set and names no usable grant.
    """
    if parent is not None:
        return Under(parent, " under the grant")
    source = os.environ.get(GRANT_ENV)
    if source is None:
        return NO_GRANT
    path, grant, problem = source, None, None
    try:
        path, grant = read_operator_grant(source)
        _LAST_NAMED[source] = _delegatee(grant)
    except OperatorGrantError as e:
        problem = e
    # A file that cannot be used says nothing about whose grant it holds.
    named = _LAST_NAMED.get(source)
    from vouch.verifier import shown_did

    if did is not None and not own and named is not None and not _same(named, did):
        process = _own_did(key)
        if process is not None and not _same(process, did):
            text = (
                f"{GRANT_ENV} is for {shown_did(named)}, so {shown_did(did)} does not sign under it. "
                "To sign under a grant of its own, give it as the parent"
            )
            (tell or _tell_once)(text)
            return NO_GRANT
    if problem is not None:
        _tell_once(f"{problem}: {problem.path or source}")
        raise problem
    if did is not None and named is not None and not _same(named, did):
        _tell_once(f"The grant {GRANT_ENV} names is {path}")
        raise OperatorGrantError(
            f"the grant {GRANT_ENV} names is for {shown_did(named)}, and this signs as {shown_did(did)}",
            path,
        )
    return Under(grant, f" under the grant {GRANT_ENV} names", path)


def grant_at_start(source: str, did: Optional[str]) -> str:
    """The full path of the grant that ``VOUCH_GRANT`` (``source``) names,
    after what an operator can be told early: that it can be used, by ``did``,
    now. Signing makes the exact check, for each call.

    Raises:
      OperatorGrantError: no call can be signed under it now.
    """
    from vouch.verifier import shown_did

    path, grant = read_operator_grant(source)
    named = _delegatee(grant)
    if did is not None and named is not None and not _same(named, did):
        raise OperatorGrantError(
            f"the grant {GRANT_ENV} names is for {shown_did(named)}, and this signs as {shown_did(did)}",
            path,
        )
    now = datetime.now(timezone.utc)
    for one in grant if isinstance(grant, list) else [grant]:
        dates = [one.get(n) if isinstance(one, dict) else None for n in ("validFrom", "validUntil")]
        try:
            state = timefmt.window_state(now, dates[0], dates[1])
        except (TypeError, ValueError):
            continue
        if state == "expired":
            raise OperatorGrantError(
                f"the grant {GRANT_ENV} names ended at {dates[1]}. Put a new one in its place", path
            )
        if state == "not_yet_valid":
            raise OperatorGrantError(f"the grant {GRANT_ENV} names starts at {dates[0]}", path)
    return path


def ends_at(source: str) -> str:
    """When the grant that ``VOUCH_GRANT`` (``source``) names ends, such as
    ``2027-01-20 17:00 UTC``: with a grant chain, the first one that does.
    ``""`` when it does not say."""
    try:
        grant = read_operator_grant(source)[1]
        ends = [
            timefmt.parse_protocol_time(one["validUntil"])
            for one in (grant if isinstance(grant, list) else [grant])
        ]
        return timefmt.format_protocol_time(min(ends))[:16].replace("T", " ") + " UTC"
    except (KeyError, TypeError, ValueError):
        return ""


def signer_grant(
    signer: Union[Signer, Agent, None], parent: Optional[ParentCredential] = None
) -> Under:
    """:func:`grant_for` for a call that ``signer`` (default: the process's
    own identity) signs. Reads no identity when there is nothing to decide."""
    # An Agent signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    if parent is not None or GRANT_ENV not in os.environ:
        return grant_for(None, parent)
    if signer is not None:
        return grant_for(signer.get_did(), key=signer.get_public_key_multikey())
    from vouch.autosign import resolve_signer

    found = resolve_signer()
    return grant_for(None if found is None else found.get_did(), own=True)
