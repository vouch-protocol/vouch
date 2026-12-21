"""The grant an agent signs under when its code names none: ``VOUCH_GRANT``.

An operator sets ``VOUCH_GRANT`` to the path of the grant (or grant chain) an
agent was handed, and the agent's program needs no change: every call it signs
is signed under that grant, by the same rules as ``parent=`` in code. A call
outside the grant is refused and does not run.

* The file is read again for each call, so a new grant needs no restart. While
  the variable is set and the file cannot be used, every call is refused.
* It counts for the process's own identity (the one ``VOUCH_DID`` or
  ``VOUCH_KEY`` names, or the only one saved) and for the agent the grant names.
  Another signer in the same process does not use it, and one log line says so.
  When the process has no identity of its own, every signer uses it.
* ``parent=`` in code comes first.
"""

from __future__ import annotations

import json
import logging
import os
import stat
from typing import Any, Callable, Dict, List, NamedTuple, NoReturn, Optional, Set, Tuple, Union

from vouch.signer import ParentCredential, Signer

logger = logging.getLogger("vouch.autosign")

GRANT_ENV = "VOUCH_GRANT"

#: A grant or a grant chain is a small JSON document; a larger file is not one.
MAX_GRANT_FILE_BYTES = 1024 * 1024 + 64 * 1024

#: The (path, DID) pairs a log line already told about.
_TOLD: Set[Tuple[str, str]] = set()


class OperatorGrantError(ValueError):
    """``VOUCH_GRANT`` is set and names no usable grant, so nothing is signed."""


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
        raise ValueError(f"{error}. The grant is the one {GRANT_ENV} names: {self.path}") from error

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


def _read(source: str) -> Tuple[str, Union[Dict[str, Any], List[Any]]]:
    """``(the full path, the grant)`` that ``VOUCH_GRANT`` names."""
    if not source.strip():
        raise OperatorGrantError(f"{GRANT_ENV} is set but empty: give it the path of the grant")
    if source.lstrip().startswith(("{", "[")):
        raise OperatorGrantError(f"{GRANT_ENV} takes the path of the grant file, not the grant")
    path = os.path.abspath(os.path.expanduser(source))
    try:
        # A pipe would be empty the second time, and could keep a call waiting.
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise ValueError("it is not a file")
        with open(path, "r", encoding="utf-8") as f:
            return path, parse_grant_text(f.read(MAX_GRANT_FILE_BYTES + 1))
    except UnicodeDecodeError:
        why = "it is not UTF-8 text"
    except OSError as e:
        why = e.strerror or type(e).__name__
    except ValueError as e:
        why = str(e)
    raise OperatorGrantError(f"the grant {GRANT_ENV} names cannot be used: {path}: {why}")


def _same(one: str, other: str) -> bool:
    """Whether two DIDs could name one agent. Letter case is ignored, so a
    did:web written two ways is one agent; signing makes the exact check."""
    return one.split("#")[0].lower() == other.split("#")[0].lower()


def _own_did() -> Optional[str]:
    """The DID of the process's own identity, or None when it has none."""
    named = os.environ.get("VOUCH_DID")
    if named:
        return named
    from vouch.autosign import resolve_signer

    signer = resolve_signer()
    return None if signer is None else signer.get_did()


def _delegatee(grant: Any) -> Optional[str]:
    from vouch.autosign import _parent_intent

    did = _parent_intent(grant).get("delegatee")
    return did if isinstance(did, str) else None


def _tell_once(text: str, path: str, did: str) -> None:
    if (path, did) not in _TOLD:
        _TOLD.add((path, did))
        logger.warning("%s", text)


def grant_for(
    did: Optional[str],
    parent: Optional[ParentCredential] = None,
    *,
    own: bool = False,
    tell: Optional[Callable[[str], Any]] = None,
) -> Under:
    """What the agent ``did`` signs a call under: ``parent`` when it is given,
    else the grant ``VOUCH_GRANT`` names when that one is for this agent.

    Args:
      did: who signs, or None when no identity was found.
      own: True when the caller knows ``did`` is the process's own identity.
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
        path, grant = _read(source)
    except OperatorGrantError as e:
        problem = e
    named = _delegatee(grant)
    if did is not None and not own and not (named and _same(named, did)):
        process = _own_did()
        if process is not None and not _same(process, did):
            text = (
                f"{GRANT_ENV} is for {named or process}, so {did} does not sign under it. "
                "To sign under a grant of its own, give it as the parent"
            )
            if tell is not None:
                tell(text)
            else:
                _tell_once(text, path, did)
            return NO_GRANT
    if problem is not None:
        raise problem
    if did is not None and named is not None and not _same(named, did):
        raise OperatorGrantError(
            f"the grant {GRANT_ENV} names is for {named}, and this signs as {did}: {path}"
        )
    return Under(grant, f" under the grant {GRANT_ENV} names", path)


def signer_grant(signer: Optional[Signer], parent: Optional[ParentCredential] = None) -> Under:
    """:func:`grant_for` for a call that ``signer`` (default: the process's
    own identity) signs. Reads no identity when there is nothing to decide."""
    if parent is not None or GRANT_ENV not in os.environ:
        return grant_for(None, parent)
    if signer is not None:
        return grant_for(signer.get_did())
    from vouch.autosign import resolve_signer

    found = resolve_signer()
    return grant_for(None if found is None else found.get_did(), own=True)
