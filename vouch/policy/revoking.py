"""Stopping an agent, or one grant, at this server, and letting it in again.

``vouch revoke`` in the terminal and the calls in code come here, so they
change the same list in the same way and say the same things:

```python
from vouch import Guard

guard = Guard("vouch-policy.json")
guard.revoke("did:key:z6Mk...")    # stop this agent, and everything under it
guard.revoke(grant)                # stop one grant (the object, or its file as a Path)
guard.unrevoke("did:key:z6Mk...")  # let it in again
guard.revoked()                    # what is stopped now
```

For a script with no guard: ``vouch.policy.revoke(what, policy=...)`` and
``vouch.policy.unrevoke(what, policy=...)``.

The list is the server's own file (``vouch-revoked.json`` next to its
policy, or what ``checks.revokedList`` names). Every guard reads it again
for each call, so a change counts from the next call on, in every process.
Only the server's owner can change it: no agent, MCP tool or sidecar route
reaches these calls.

Status-list slots, which the computer that gave a grant publishes, stay with
the terminal command ``vouch revoke`` on that computer. These calls change
this server's list only.
"""

from __future__ import annotations

import os
import re
import types
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vouch.exceptions import PolicyError

#: What a guard whose policy was given in code says.
IN_MEMORY = (
    "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, "
    "or name a list with checks.revokedList."
)

#: ``uEi`` and 44 base64url characters: the digest of a grant.
_DIGEST = re.compile(r"uEi[A-Za-z0-9_-]{44}")


class RevokeError(PolicyError):
    """A request to revoke, or to let in again, that cannot be done.

    Attributes:
      lines: what the terminal prints, word for word.
    """

    def __init__(self, *lines: str) -> None:
        self.lines: Tuple[str, ...] = lines
        first = lines[0][len("Error: ") :] if lines[0].startswith("Error: ") else lines[0]
        super().__init__("\n".join((first, *lines[1:])))


@dataclass(frozen=True)
class Calls:
    """How a call that redoes or undoes a change is written: a terminal
    command, or a call in code. Each takes the DID or the grant's digest."""

    redo: Callable[[str], str]
    undo: Callable[[str], str]


def calls_in_code(prefix: str, more: str = "") -> Calls:
    """``guard.revoke("did:...")`` and ``guard.unrevoke("did:...")`` for
    ``prefix="guard."``. ``more`` comes after the value."""
    import json

    return Calls(
        redo=lambda value: f"{prefix}revoke({json.dumps(value)}{more})",
        undo=lambda value: f"{prefix}unrevoke({json.dumps(value)}{more})",
    )


@dataclass(frozen=True)
class RevokeResult:
    """What a call to revoke, or to let in again, came to.

    Attributes:
      stopped: the agent's DID, or the grant (``the grant from A to B``).
      path: the revoked list, None when nothing had to be done.
      changed: the list now differs.
      undo: the call that undoes this one, None when nothing was done.
      message: what the terminal says.
      entry: the list's entry for it.
    """

    stopped: str
    path: Optional[str]
    changed: bool
    undo: Optional[str]
    message: str
    entry: Mapping[str, str] = field(default_factory=dict)

    def __str__(self) -> str:
        return self.message


# -- what to put on the list -------------------------------------------------------


#: What gives, for a grant, lookups of keys by DID, by suite (``ed25519``,
#: ``mldsa``, ``slhdsa128``; a lookup may be None).
SavedKeys = Callable[[Dict[str, Any]], Mapping[str, Any]]


def entry_for(
    what: Any,
    *,
    undo: bool,
    policy: Any,
    broken: List[str],
    calls: Calls,
    saved_keys: Optional[SavedKeys] = None,
    terminal: bool = False,
) -> Tuple[Dict[str, str], List[Any], Optional[str]]:
    """The list entry for ``what`` (an agent's DID, a domain, a grant, or the
    path of a file with a grant), its slots in the lists this computer
    publishes (``broken`` takes those that cannot be read), and the giver of
    the grant when this server takes none from them.

    Text is always a DID, a web address or a grant's digest, never a file:
    a file named like an agent's DID must not stop a grant in its place. A
    file is given as a path (``os.PathLike``, such as ``pathlib.Path``);
    the terminal command turns what a person typed into one.

    A grant must hold its issuer's signature (:func:`signed_problem`, with
    ``saved_keys`` when given). ``terminal`` words
    the refusals for a person at the terminal.

    Raises:
      RevokeError: what it is cannot be put on the list.
    """
    from vouch.delegation.grants import _rule
    from vouch.policy._edit import typed_root
    from vouch.status._issued import slot_named_by, slots_for
    from vouch.timefmt import format_protocol_time, utc_now
    from vouch.trusted_roots import TrustedRootError
    from vouch.verifier import showable_did

    now = {"at": format_protocol_time(utc_now())}
    give = "the file its grant is in" if terminal else "the grant's file as a path"
    file: Optional[str] = None
    if isinstance(what, (dict, list)):
        held: Any = what
    elif isinstance(what, os.PathLike):
        file = os.fspath(what)
        held = _read_grant_file(file)
    elif isinstance(what, str):
        what = what.strip()
        if undo and _DIGEST.fullmatch(what):
            return {"grant": what}, slots_for(broken, grant=what), None
        try:
            did = typed_root(what)
        except TrustedRootError as e:
            extra = "a grant, " if not terminal else ""
            raise RevokeError(f"Error: {e}", f"   Give an agent's DID, {extra}or {give}") from None
        if not re.match(r"did:|https://", what, re.IGNORECASE):
            # A file name reads like a domain, and the grant in the file would
            # go on working.
            command = (calls.undo if undo else calls.redo)(did)
            if terminal:
                raise RevokeError(
                    f"Error: there is no file {_plain(what)}",
                    f"   If you mean the agent at that domain: {command}",
                )
            raise RevokeError(
                f"Error: {_plain(what)} is not a DID",
                f"   If you mean the agent at that domain: {command}",
                "   If it is a grant's file, give it as a path, not as text",
            )
        entry = {"did": did, **now}
        _check_entry(entry, did)
        return entry, slots_for(broken, did=did), None
    else:
        raise RevokeError(f"Error: give an agent's DID, a grant, or {give}")
    shown = "that grant" if file is None else file
    grant = held[-1] if isinstance(held, list) and held else held
    subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    if not isinstance(intent, dict):
        raise RevokeError(f"Error: {shown} holds no grant")
    delegatee, issuer = intent.get("delegatee"), issuer_name(grant)
    if not isinstance(delegatee, str):
        raise RevokeError(
            f"Error: {shown} holds a signed call, which works for a few minutes at most. To "
            "stop the agent that signed it: "
            + calls.redo(issuer if showable_did(issuer) else "did:...")
        )
    digest = _rule("contentDigest", grant=grant)
    slots, stranger = slots_for(broken, grant=digest), None
    if not undo and not slots:
        # A copy that someone changed is another grant to the server, and
        # revoking it would leave the real one working. One with a slot here
        # is, word for word, what this computer signed.
        above = held[:-1] if isinstance(held, list) else []
        problem = signed_problem(grant, policy, saved_keys=saved_keys, above=above)
        if problem is not None:
            which = "that grant" if file is None else f"the grant in {file}"
            lines = [
                f"Error: nothing was revoked, because {which} could not be confirmed as its "
                f"issuer signed it ({problem})"
            ]
            if showable_did(delegatee):
                lines.append(f"   To stop the agent it names: {calls.redo(delegatee)}")
            raise RevokeError(*lines)
    slots = slots or slot_named_by(grant, digest)
    if not undo:
        stranger = _from_a_stranger(held[0] if isinstance(held, list) else grant, policy)
    facts = {"issuer": issuer, "delegatee": delegatee, "until": grant.get("validUntil")}
    entry = {
        "grant": digest,
        **{name: fact for name, fact in facts.items() if isinstance(fact, str)},
        **now,
    }
    _check_entry(entry, shown)
    return entry, slots, stranger


def _check_entry(entry: Dict[str, str], shown: str) -> None:
    """Refuse an entry that would make the list unusable, which would then
    refuse every call."""
    import json

    from vouch.delegation.grants import _rule

    try:
        _rule("readRevokedList", text=json.dumps({"version": 1, "revoked": [entry]}))
    except ValueError as e:
        raise RevokeError(f"Error: {_plain(shown)} cannot go on the revoked list ({e})") from None


def _read_grant_file(path: str) -> Union[Dict[str, Any], List[Any]]:
    from vouch._operator_grant import MAX_GRANT_FILE_BYTES, parse_grant_text

    try:
        with open(path, "r", encoding="utf-8") as f:
            return parse_grant_text(f.read(MAX_GRANT_FILE_BYTES + 1))
    except (OSError, ValueError) as e:
        raise RevokeError(f"Error reading {path}: {e}") from None


def issuer_name(credential: Dict[str, Any]) -> Optional[str]:
    """The issuer's DID, written as a string or as ``{"id": ...}``."""
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) else None


def _from_a_stranger(first: Any, policy: Any) -> Optional[str]:
    """The giver of ``first`` when the policy says whose grants count, and
    theirs do not. Where any caller may call, a grant still counts only from a
    root. A grant that was passed on names the one it came from by its content
    alone, so nothing is said about it."""
    from vouch.policy._revoked import _same

    subject = first.get("credentialSubject") if isinstance(first, dict) else None
    if policy is None or not isinstance(subject, dict):
        return None
    giver = issuer_name(first)
    trusted = policy.trust.chain_roots()
    if giver is None or "parentGrantDigest" in subject or subject.get("delegationChain"):
        return None
    if not trusted and not policy.trust.allow_any_issuer:
        return None
    known = any(_same({"did": did}, {"did": giver}) for did in trusted)
    return None if known else giver


def name_of(entry: Dict[str, str]) -> str:
    """How a person reads an entry: the agent's DID, or the grant."""
    from vouch.verifier import showable_did

    name = entry.get("did") or f"the grant {entry['grant']}"
    if entry.get("delegatee"):
        giver = f"from {entry['issuer']} " if showable_did(entry.get("issuer")) else ""
        name = f"the grant {giver}to {entry['delegatee']}"
    return name


def is_digest(text: str) -> bool:
    """Whether ``text`` is a grant's digest, as the revoked list holds it."""
    return _DIGEST.fullmatch(text) is not None


def ended_note(entry: Dict[str, str], undo: bool) -> Optional[str]:
    """What to say of a grant that ended, so that there is nothing to stop.
    A server may take a grant for two minutes more (credential.clockSkew)."""
    from vouch.timefmt import parse_protocol_time, utc_now

    ended = entry.get("until") if not undo else None
    if ended is not None and parse_protocol_time(ended) < utc_now() - timedelta(minutes=2):
        return f"Nothing to do: that grant ended {day(ended)}, so no server accepts it now."
    return None


def day(moment: str) -> str:
    """``2026-12-26 15:04 UTC``."""
    return moment[:16].replace("T", " ") + " UTC"


# -- what to say -------------------------------------------------------------------


def revoked_lines(
    name: str, entry: Dict[str, str], done: Any, undo: str, calls: Calls
) -> List[str]:
    """What the terminal says when ``entry`` was put on the list. ``undo`` is
    the call that takes it back."""
    from vouch.verifier import showable_did

    grant = "grant" in entry
    lines = [f"{'Revoked' if done.changed else 'Already revoked'}: {name}"]
    if grant:
        what = "every call under it, and under any grant made from it"
    else:
        what = "every call it signs, and every call under a grant it gave or was given"
    lines.append(f"   Saved in {done.path}. A server that reads that file refuses, from the")
    lines.append(f"   next call on, {what}.")
    if grant:
        new = "A new grant to the same agent works"
        if showable_did(entry.get("delegatee")):
            new += f". To stop the agent: {calls.redo(entry['delegatee'])}"
        lines.append(f"   {new}")
    lines.append(f"   To take it back: {undo}")
    return lines


def taken_back_lines(name: str, done: Any) -> Tuple[List[str], List[str]]:
    """``(what the terminal prints, what it prints as an error)`` when an
    entry was to be taken off the list. Nothing on the second means done."""
    if not done.changed:
        errors = [f"Not on the list: {name} ({done.path})"]
        if done.also is None:
            return [], errors
        return [f"   Taken off {done.also}, which this server does not read."], errors
    lines = [f"No longer revoked: {name}", f"   Taken off {done.path}, from the next call on."]
    if done.also is not None:
        lines.append(f"   Taken off {done.also} too, which this server does not read any more.")
    return lines, []


def by_hand_lines(done: Any) -> List[str]:
    """What to say when the policy could not be made to name its list."""
    if done.by_hand is None:
        return []
    return [
        f"Note: {done.by_hand}",
        "   Until the policy names the list, a server that starts when the list is missing "
        "lets everyone on it in again",
    ]


# -- the calls ---------------------------------------------------------------------


def revoke(
    what: Any,
    *,
    policy: Union[str, "os.PathLike[str]", None] = None,
    _named: Optional[str] = None,
    _calls: Optional[Calls] = None,
) -> RevokeResult:
    """Stop an agent, or one grant, at the server of ``policy``, from its next
    call on. The terminal does the same: ``vouch revoke WHAT``.

    Args:
      what: the agent's DID (it stops the agent, and everything under it), a
        grant (the object, or its file as a path such as ``Path("grant.json")``:
        it stops that grant and every grant made from it), or a domain written
        ``https://...``. Text is always a DID or a web address, never a file.
      policy: the server's policy file. By default ``VOUCH_POLICY``, else
        ``./vouch-policy.json``.

    Returns:
      What was stopped, the list, whether it changed, the call that undoes
      it, and what the terminal says.

    Raises:
      RevokeError: ``what`` cannot be put on the list.
      PolicyError: the policy or the list cannot be read or changed. The
        list is left as it was.
    """
    return _change(what, False, policy, _named, _calls)


def unrevoke(
    what: Any,
    *,
    policy: Union[str, "os.PathLike[str]", None] = None,
    _named: Optional[str] = None,
    _calls: Optional[Calls] = None,
) -> RevokeResult:
    """Take an agent or a grant off the revoked list of the server of
    ``policy``: it is let in again from its next call on. ``what`` is what
    was given to :func:`revoke`, or the grant's digest the list shows. The
    terminal does the same: ``vouch revoke --undo WHAT``.

    Something that is not on the list is no error: the result's ``changed``
    is False.

    Raises:
      RevokeError: ``what`` names nothing that can be on the list.
      PolicyError: the policy or the list cannot be read or changed. The
        list is left as it was.
    """
    return _change(what, True, policy, _named, _calls)


def revoked(
    *, policy: Union[str, "os.PathLike[str]", None] = None, _named: Optional[str] = None
) -> Tuple[Mapping[str, str], ...]:
    """What the server of ``policy`` has revoked: one entry for each agent
    (``did``) or grant (``grant``, with ``issuer``, ``delegatee`` and
    ``until`` when the grant says them), each with the time it was added
    (``at``). The terminal shows the same: ``vouch revoke``.

    Raises:
      PolicyError: the policy or the list cannot be read.
    """
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedList

    if policy is None and _named is not None:
        held: Optional[RevokedList] = RevokedList(None, _named)
    else:
        held = RevokedList.of(load_policy(_policy_file(policy), env={}))
    if held is None:
        raise PolicyError(IN_MEMORY)
    return tuple(types.MappingProxyType(dict(entry)) for entry in held.entries())


def _policy_file(policy: Union[str, "os.PathLike[str]", None]) -> str:
    from vouch._paths import path_as_found
    from vouch.policy._file import find_policy_file

    if policy is not None:
        return path_as_found(os.fspath(policy))
    found = find_policy_file(None, os.environ)
    if found is None:
        raise PolicyError(
            'there is no server policy here. Name the file: policy="/path/to/vouch-policy.json"'
        )
    return path_as_found(found)


def _change(
    what: Any,
    undo: bool,
    policy: Union[str, "os.PathLike[str]", None],
    named: Optional[str],
    calls: Optional[Calls],
) -> RevokeResult:
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedListGone, change

    file = None if policy is None and named is not None else _policy_file(policy)
    if calls is None:
        more = "" if file is None else f", policy={_quoted(file)}"
        calls = calls_in_code("vouch.policy.", more)
    loaded = None if file is None else load_policy(file, env={})
    entry, _, _ = entry_for(what, undo=undo, policy=loaded, broken=[], calls=calls)
    name = name_of(entry)
    ended = ended_note(entry, undo)
    if ended is not None:
        return RevokeResult(name, None, False, None, ended, types.MappingProxyType(entry))
    value = entry.get("did") or entry["grant"]
    try:
        done = change(file, entry, undo=undo, named=named)
    except RevokedListGone as e:
        if os.path.lexists(e.path):
            raise PolicyError(
                f"{e.path} is a link that leads nowhere. Put back the file it leads to: it says "
                "who is stopped"
            ) from None
        raise
    except OSError as e:
        raise PolicyError(f"cannot change {e.filename or file}: {e.strerror or e}") from None
    if undo:
        shown = _plain(name)
        lines, errors = taken_back_lines(shown, done)
        message = "\n".join(errors + lines)
        return RevokeResult(
            name, done.path, done.changed, calls.redo(value), message, types.MappingProxyType(entry)
        )
    lines = revoked_lines(_plain(name), entry, done, calls.undo(value), calls)
    if done.first:
        lines.append(f"   This made a new revoked list, {done.path}, with only this entry in it.")
    lines += by_hand_lines(done)
    return RevokeResult(
        name,
        done.path,
        done.changed,
        calls.undo(value),
        "\n".join(lines),
        types.MappingProxyType(entry),
    )


def _quoted(text: str) -> str:
    import json

    return json.dumps(text)


def _plain(text: Any) -> str:
    """Text read from a file, on one line and without control characters."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(text))


def signed_problem(
    grant: Dict[str, Any],
    policy: Any,
    *,
    saved_keys: Optional[SavedKeys] = None,
    above: Sequence[Any] = (),
) -> Optional[str]:
    """Why a grant's signature does not hold, or cannot be checked, or None.
    Its dates do not matter here: it is checked at the time it starts. Keys
    come from the policy's pinned keys, then from ``saved_keys(grant)`` (the
    terminal's lookup of the keys saved on this computer), then from the
    grants ``above`` it, root first, which name the keys of the agent each is
    for, then from the DID itself. The core makes the decision, the same one
    ``revoked_list_file`` makes for every other SDK.
    """
    from vouch.delegation.grants import note_named_keys
    from vouch.policy._names import callers_by_name, names_document

    by_name = [] if policy is None else callers_by_name(names_document(policy))
    roots = [] if policy is None else policy.trust.chain_roots()
    named: Dict[str, Dict[str, str]] = {}
    walked: List[Any] = []
    for held in above:
        if not isinstance(held, dict) or walked and walked[-1] != issuer_name(held):
            break
        subject = held.get("credentialSubject")
        intent = subject.get("intent") if isinstance(subject, dict) else None
        delegatee = intent.get("delegatee") if isinstance(intent, dict) else None
        walked = walked or [issuer_name(held)]
        # An agent that comes twice ends the walk: no real chain has one.
        if not isinstance(delegatee, str) or delegatee in walked:
            break
        # What the policy says of one DID holds for that agent alone, so its
        # key comes from the owner, or from a trusted root's own grant.
        roots_word = len(walked) == 1 and walked[0] in roots
        walked.append(delegatee)
        # A grant names keys only when its post-quantum proof holds, under a
        # key that it does not name itself.
        if not _problem(held, policy, saved_keys, named, names_keys=True):
            noted = note_named_keys(
                named,
                held,
                require_post_quantum=True,
                by_name=delegatee in by_name and not roots_word,
            )
            named = noted if isinstance(noted, dict) else named
    return _problem(grant, policy, saved_keys, named)


def _problem(
    grant: Dict[str, Any],
    policy: Any,
    saved_keys: Optional[SavedKeys],
    named: Mapping[str, Mapping[str, str]],
    *,
    names_keys: bool = False,
) -> Optional[str]:
    """:func:`signed_problem` for one grant, with the keys ``named`` by the
    grants above it. ``names_keys``: its post-quantum proof must hold too,
    under a key from elsewhere than a job card itself."""
    from vouch.timefmt import parse_protocol_time
    from vouch.verifier import Verifier

    try:
        moment = parse_protocol_time(grant.get("validFrom"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "it has no start date"
    from vouch.job._rules import job_of

    pins = {} if policy is None else policy.trust.keys
    # The grant is checked as the policy's guard checks it: a policy that
    # takes a classical proof alone takes it here too. With no policy, the
    # verifier's default holds.
    options: Dict[str, Any] = {}
    if names_keys:
        options["require_post_quantum"] = True
    elif policy is not None:
        options["require_post_quantum"] = policy.credential.require_post_quantum
    saved = {} if saved_keys is None else saved_keys(grant)
    # A job card names its owner's ML-DSA key under the Ed25519 proof, and
    # that key checks the card's second proof when nothing else gives one,
    # as at every guard.
    subject = grant.get("credentialSubject") or {}
    root = not subject.get("parentGrantDigest") and not subject.get("delegationChain")
    card_key = (job_of(grant) or {}).get("mldsaPublicKey") if root and not names_keys else None
    owner = issuer_name(grant)

    def finder(suite: str) -> Callable[[str], Any]:
        def find(did: str) -> Any:
            key = getattr(pins[did], suite) if did in pins else None
            found = saved.get(suite)
            if key is None and found is not None:
                key = found(did)
            if key is None:
                key = named.get(did, {}).get(suite)
            if key is None and suite == "mldsa" and did == owner:
                return card_key
            return key

        return find

    outcome = Verifier.verify(
        grant,
        as_grant=True,
        check_status=False,
        allow_did_resolution=True,
        key_resolver=finder("ed25519"),
        mldsa_key_resolver=finder("mldsa"),
        slhdsa128_key_resolver=finder("slhdsa128"),
        require_pinned_did_key=False,
        replay_store=False,
        now=moment,
        **options,
    )
    return None if outcome.valid else str(outcome.reason)


__all__ = [
    "IN_MEMORY",
    "RevokeError",
    "RevokeResult",
    "revoke",
    "revoked",
    "unrevoke",
]
