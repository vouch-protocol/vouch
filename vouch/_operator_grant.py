"""The grant an agent signs under when its code names none: ``VOUCH_GRANT``.

An operator sets ``VOUCH_GRANT`` to the path of the grant (or grant chain) an
agent was handed. Every call the agent signs is then signed under that grant,
by the same rules as ``parent_credential=`` in code. A call outside the grant is refused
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
* ``parent_credential=`` in code comes first, and so does the grant an
  ``AgentIdentity`` holds, such as a helper's.
"""

from __future__ import annotations

import collections
import copy
import functools
import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Deque,
    Dict,
    List,
    NamedTuple,
    NoReturn,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from vouch import timefmt
from vouch._paths import path_as_found
from vouch._readfile import read_regular_file
from vouch.crypto import data_integrity
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.agent import AgentIdentity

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


#: What a signer that gave back something other than a credential is told.
NO_CREDENTIAL = "the signer gave back no credential"
#: What a signer that gave back a credential for another call is told.
OTHER_CALL = "the signer gave back a credential for another call"
#: What a signer that gave back a credential it gave before is told.
GIVEN_BEFORE = "the signer gave back a credential it gave before"
#: What a signer that gave back a copy of the credential an AgentIdentity made for
#: this call is told: the helper above takes the very object back, nothing else.
COPY_GIVEN = (
    "the signer gave back a copy of the credential its AgentIdentity made: hand back the very "
    "object AgentIdentity.sign returned"
)
#: What a signer that gave back a credential its own key did not sign is told.
NOT_SIGNED = "the signer gave back a credential it did not sign"
#: What a signer that gave back a credential that has run out, or starts later, is told.
NOT_NOW = "the signer gave back a credential that is not valid now"
#: What a signer is told when more credentials are still valid than a process
#: keeps, and this one is no newer than the newest it had to let go of.
TOO_OLD = "the signer gave back a credential too old to tell whether it gave it before"
#: How far ahead of this clock a credential may start: the most skew a verifier allows.
_SKEW_NS = timefmt.MAX_CLOCK_SKEW_SECONDS * 1_000_000_000


class NoCredentialError(ValueError):
    """A signer gave back something other than a credential for this call."""


class _Kept:
    """A credential a signer gave back: when it starts and ends, and the
    check that took it in. ``handed``: the very copy :meth:`Under.sign`'s
    check gave back, which the helper above that check may use once. None
    when the check was a helper's, and once that one use is made."""

    __slots__ = ("starts", "ends", "stamp", "handed")

    def __init__(self, starts: int, ends: int, stamp: int, handed: Any) -> None:
        self.starts = starts
        self.ends = ends
        self.stamp = stamp
        self.handed = handed


class _Given:
    """The ids of the credentials signers gave back in this process.

    Each one is kept until the credential has run out, and a clock's skew
    past that, so a credential that is still valid never passes twice. When
    more than ``most`` are still valid, the ones that start first go, and
    from then on every credential that starts no later than the last of
    those is refused (:data:`TOO_OLD`): a full list refuses, it never lets
    a credential through twice.
    """

    def __init__(self, most: int) -> None:
        self.most = most
        self.ids: Dict[str, _Kept] = {}
        self.floor: Optional[int] = None
        #: How many credentials were taken in, so far.
        self.checks = 0
        #: The newest credentials an AgentIdentity's own check handed on, at most
        #: :data:`_MOST_HANDED`: only those keep their copy.
        self.handing: Deque[_Kept] = collections.deque()
        self.lock = threading.Lock()

    def take(
        self,
        given: str,
        starts: int,
        ends: int,
        since: Optional[int],
        now: int,
        made: Any = None,
        ours: Any = None,
        hand_on: bool = False,
    ) -> None:
        """Take in the credential ``given``, or refuse it. ``made`` is the
        object the signer gave back, and ``ours`` the copy this check gives
        back. ``hand_on``: this is the check in :meth:`Under.sign` (inside
        ``AgentIdentity.sign``, :func:`vouch.sign` and the n8n helper), whose copy a
        helper above may use.

        A helper that called a signer which checked the credential itself
        (an ``AgentIdentity``, or an adapter around one) uses it once more: one
        taken in after ``since``, the count when that helper called its
        signer, and only when the signer gave back the very copy the
        AgentIdentity's check gave back. Any other use is a second one: a signer
        that keeps what it gave and hands it to two calls never gets a
        second use, even when the two calls overlap, and a credential a
        helper's own check took in is never used again.

        Raises:
          NoCredentialError: it was given before, it is a copy of the one
            the AgentIdentity gave, or it is too old to tell.
        """
        with self.lock:
            kept = self.ids.get(given)
            if kept is not None:
                waiting = since is not None and kept.stamp > since and kept.handed is not None
                if waiting and made is not kept.handed:
                    raise NoCredentialError(COPY_GIVEN)
                if not waiting:
                    raise NoCredentialError(GIVEN_BEFORE)
                kept.handed = None  # its one use above the check that took it in
                return
            if self.floor is not None and starts <= self.floor:
                raise NoCredentialError(TOO_OLD)
            self.checks += 1
            entry = _Kept(starts, ends, self.checks, ours if hand_on else None)
            self.ids[given] = entry
            if hand_on:
                self.handing.append(entry)
                if len(self.handing) > _MOST_HANDED:
                    self.handing.popleft().handed = None
            if len(self.ids) > self.most:
                self._make_room(now)

    def _make_room(self, now: int) -> None:
        """Let go of the credentials that ran out; when that is not enough,
        of the ones that start first, and refuse their like from now on."""
        for given in [g for g, kept in self.ids.items() if kept.ends + _SKEW_NS < now]:
            del self.ids[given]
        if len(self.ids) <= self.most:
            return
        first = sorted(self.ids.items(), key=lambda item: item[1].starts)
        gone = first[: len(self.ids) - self.most * 9 // 10]
        # The floor is raised before any of them goes: a Ctrl-C between the
        # two never lets one that went through again.
        last = gone[-1][1].starts
        self.floor = last if self.floor is None else max(self.floor, last)
        for given, _ in gone:
            del self.ids[given]


#: How many copies an AgentIdentity's own check keeps for the helper above it,
#: the newest ones: a helper uses its copy at once, so older ones are let go.
_MOST_HANDED = 1000

_GIVEN = _Given(10000)


def checks_so_far() -> int:
    """The count to hand :func:`check_credential` as ``since``: take it just
    before the signer is called."""
    return _GIVEN.checks


def _json_copy(value: Any) -> Any:
    """``value`` as plain JSON values, read once. A credential with a value
    that has no JSON form is none.

    Raises:
      NoCredentialError: it has no JSON form.
    """
    try:
        return json.loads(json.dumps(value, allow_nan=False))
    except Exception as e:  # anything a value read on the way raises: it is no credential
        raise NoCredentialError(NO_CREDENTIAL) from e


def intent_copy(intent: Any) -> Optional[Dict[str, Any]]:
    """The intent a call signs, as plain JSON values read the way the signer
    reads them (:func:`vouch._corecall.json_text`), taken before the signer
    is called. The signer gets a copy of it, and :func:`check_credential`
    compares against it. None when it has no JSON form, which no signer
    signs either."""
    from vouch._corecall import json_text

    try:
        meant = json.loads(json_text(intent))
    except Exception:  # noqa: BLE001 - the signer says what it cannot sign
        return None
    return meant if isinstance(meant, dict) else None


def in_grant_currency(parent: Any, intent: Any) -> Any:
    """``intent`` as a signer signs it under ``parent`` (a grant or a grant
    chain), from the Rust core: an ``amount``, or a sub-grant's ``policy``,
    with no ``currency`` gets the currency the grants' policy names. The
    intent as it is when there is no parent or nothing to add.

    Grants the core cannot read add nothing here: signing under them is
    refused anyway, in the signing checks' own words."""
    from vouch._corecall import CoreError, call

    if parent is None or not isinstance(intent, dict):
        return intent
    try:
        return call("intent_in_grant_currency", {"parentCredential": parent, "intent": intent})
    except (CoreError, TypeError, ValueError, RecursionError):
        return intent  # compared as it is, so a credential that differs is refused


def _bound_same(made: Any, meant: Any) -> bool:
    """Whether the credential's intent, or a value in it, is the one signed.
    Both are plain JSON values: a bool is only ever the same bool, two whole
    numbers are compared exactly, a whole number and a fraction by value (a
    signer may hand ``5`` back as ``5.0``), text exactly, and lists and
    objects member by member, with the same names."""
    if isinstance(made, bool) or isinstance(meant, bool):
        return isinstance(made, bool) and isinstance(meant, bool) and made == meant
    if isinstance(made, (int, float)) and isinstance(meant, (int, float)):
        if isinstance(made, int) and isinstance(meant, int):
            return made == meant
        try:
            return float(made) == float(meant)
        except OverflowError:
            return False
    if isinstance(made, dict) and isinstance(meant, dict):
        return made.keys() == meant.keys() and all(_bound_same(made[k], meant[k]) for k in made)
    if isinstance(made, list) and isinstance(meant, list):
        return len(made) == len(meant) and all(map(_bound_same, made, meant))
    if isinstance(made, str) and isinstance(meant, str):
        return made == meant
    return made is None and meant is None


@functools.lru_cache(maxsize=256)
def _ed25519_key(key: str) -> Any:
    """The Ed25519 public key a Multikey holds, after the strict checks.

    Raises:
      ValueError: it holds no Ed25519 key the strict rules accept.
    """
    from vouch.crypto import multikey
    from vouch.crypto.ed25519_check import public_key_from_bytes

    kind, raw = multikey.decode(key)
    if kind != "Ed25519":
        raise ValueError("not an Ed25519 key")
    return public_key_from_bytes(raw)


def _signer_keys(signer: Any) -> Tuple[Optional[str], Any, Optional[bytes], Optional[bytes]]:
    """``(did, ed25519, ml_dsa, slh_dsa)``: the DID ``signer`` signs as
    and the public keys it holds, each None when it does not say. A did:key
    is its own key."""
    get_did = getattr(signer, "get_did", None)
    did = get_did() if callable(get_did) else getattr(signer, "did", None)
    did = did if isinstance(did, str) and did else None
    key = None
    get_key = getattr(signer, "get_public_key_multikey", None)
    if callable(get_key):
        try:
            key = get_key()
        except ValueError:  # it holds no public key
            key = None
    if not isinstance(key, str) and did is not None and did.startswith("did:key:"):
        key = did[len("did:key:") :]
    ed25519 = None
    if isinstance(key, str):
        try:
            ed25519 = _ed25519_key(key)
        except ValueError:
            raise NoCredentialError(NOT_SIGNED) from None  # nothing verifies under that key

    def held(name: str) -> Optional[bytes]:
        value = getattr(signer, name, None) if isinstance(signer, Signer) else None
        return bytes(value) if isinstance(value, (bytes, bytearray)) else None

    return did, ed25519, held("_mldsa_public"), held("_slhdsa128_public")


def _well_formed(proof: Dict[str, Any]) -> bool:
    """Whether a proof is one a verifier could check: a Data Integrity proof
    of a known suite whose proofValue is one signature of that suite."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    suite = proof.get("cryptosuite")
    if suite in hybrid.MLDSA_LEVEL_OF_SUITE and proof.get("type") == hybrid.PROOF_TYPE:
        hybrid.decode_mldsa_proof_value(proof.get("proofValue"), suite)
        return True
    decode = {
        hybrid.CRYPTOSUITE_EDDSA: data_integrity.decode_proof_value,
        hybrid.CRYPTOSUITE_SLHDSA128: hybrid.decode_slhdsa128_proof_value,
    }.get(suite)
    if decode is None or proof.get("type") != hybrid.PROOF_TYPE:
        return False
    decode(proof.get("proofValue"))
    return True


def _signed_by(made: Dict[str, Any], keys: Tuple[Any, ...]) -> bool:
    """Whether every proof of ``made`` names its issuer and verifies under
    the signer's keys. A post-quantum proof whose key the signer does not
    hold, and every proof of a signer that holds no key, must be well formed."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    _, ed25519, ml_dsa, slh_dsa = keys
    proof = made["proof"]
    proofs = proof if isinstance(proof, list) else [proof]
    if not all(data_integrity.proof_names_issuer(p, made["issuer"]) for p in proofs):
        return False
    try:
        if ed25519 is None:
            return all(_well_formed(p) for p in proofs)
        if not isinstance(proof, list):
            return data_integrity.verify_proof(made, ed25519)
        suites = {p.get("cryptosuite") for p in proofs}
        needs_ml = bool(suites & set(hybrid.MLDSA_LEVEL_OF_SUITE))
        needs_slh = hybrid.CRYPTOSUITE_SLHDSA128 in suites
        if (ml_dsa or not needs_ml) and (slh_dsa or not needs_slh):
            return hybrid.verify_proof_set(
                made,
                ed25519_public_key=ed25519,
                mldsa_public_key=ml_dsa if needs_ml else None,
                slhdsa128_public_key=slh_dsa if needs_slh else None,
            )
        classical = [p for p in proofs if p.get("cryptosuite") == hybrid.CRYPTOSUITE_EDDSA]
        return (
            len(classical) == 1
            and data_integrity.verify_proof({**made, "proof": classical[0]}, ed25519)
            and all(_well_formed(p) for p in proofs)
        )
    except (ValueError, TypeError):
        return False


def _under(made: Dict[str, Any], meant: Dict[str, Any], parent: Any) -> bool:
    """Whether ``made`` is signed under ``parent``: a call's last delegation
    link names the last grant (by id), and a grant names it by digest."""
    from vouch.delegation.grants import grant_digest, is_grant_intent

    grant = parent[-1] if isinstance(parent, (list, tuple)) and parent else parent
    if not isinstance(grant, dict):
        return False
    subject = made["credentialSubject"]
    if is_grant_intent(meant):
        try:
            return subject.get("parentGrantDigest") == grant_digest(grant)
        except (ValueError, TypeError):
            return False
    links = subject.get("delegationChain")
    above = (
        links[-1].get("parentCredential")
        if isinstance(links, list) and links and isinstance(links[-1], dict)
        else None
    )
    if not isinstance(above, dict):
        return False
    if isinstance(grant.get("id"), str):
        return above.get("id") == grant["id"]
    return _bound_same(above, _json_copy(grant))


def check_credential(
    made: Any,
    meant: Optional[Dict[str, Any]],
    signer: Any,
    parent: Any = None,
    *,
    since: Optional[int] = None,
    now: Optional[datetime] = None,
    hand_on: bool = False,
) -> Dict[str, Any]:
    """A private copy of ``made``, when it is a credential for this very call.

    Every signing helper passes what its signer gave back through this, so
    a signer that returns anything else refuses the call as a signer that
    fails does. The copy is read from ``made`` once, as plain JSON values,
    and every check reads the copy:

    - it is a credential: an id (text), an issuer (text), a
      ``credentialSubject`` object, a validity window and a proof (one, or
      a proof set);
    - the issuer is the DID ``signer`` signs as, and every proof verifies
      under the key ``signer`` holds (a did:key is its own key). A signer
      that holds no key here must give well-formed proofs;
    - it is valid ``now`` (by default, the time now);
    - its intent is ``meant``, field for field: the intent this call
      signed, copied (:func:`intent_copy`) before the signer was called;
    - under ``parent``, its last delegation link names the last grant (a
      grant names it by digest instead);
    - no signer gave it back before in this process, while it is valid.

    ``since`` is :func:`checks_so_far` just before the signer was called.
    ``hand_on``: only :meth:`Under.sign` sets it, the check inside
    ``AgentIdentity.sign``, :func:`vouch.sign` and the n8n helper, whose credential
    goes back to the code that called them. A helper that called one of
    them may then check the copy it gave back once more (see
    :meth:`_Given.take`); a credential any other check took in is never
    used again.

    Raises:
        NoCredentialError: it is not a credential for this call.
    """
    ours = _json_copy(made)
    proof = ours.get("proof") if isinstance(ours, dict) else None
    proofs = proof if isinstance(proof, list) else [proof]
    if not (
        isinstance(ours, dict)
        and isinstance(ours.get("id"), str)
        and ours["id"]
        and isinstance(ours.get("issuer"), str)
        and ours["issuer"]
        and isinstance(ours.get("credentialSubject"), dict)
        and proofs
        and all(isinstance(p, dict) and p for p in proofs)
    ):
        raise NoCredentialError(NO_CREDENTIAL)
    keys = _signer_keys(signer)
    if keys[0] is not None and ours["issuer"] != keys[0]:
        raise NoCredentialError(NOT_SIGNED)
    real_ns = timefmt.datetime_to_ns(timefmt.resolve_now())
    now_ns = real_ns if now is None else timefmt.datetime_to_ns(timefmt.resolve_now(now))
    try:
        starts = timefmt.parse_protocol_time_ns(ours.get("validFrom"))
        ends = timefmt.parse_protocol_time_ns(ours.get("validUntil"))
    except ValueError:
        raise NoCredentialError(NO_CREDENTIAL) from None
    if starts > ends or ends < now_ns or starts > now_ns + _SKEW_NS:
        raise NoCredentialError(NOT_NOW)
    bound = ours["credentialSubject"].get("intent")
    # The signer adds the grants' currency to an amount that names none.
    meant = in_grant_currency(parent, meant)
    if not (isinstance(bound, dict) and isinstance(meant, dict) and _bound_same(bound, meant)):
        raise NoCredentialError(OTHER_CALL)
    if parent is not None and not _under(ours, meant, parent):
        raise NoCredentialError(OTHER_CALL)
    if not _signed_by(ours, keys):
        raise NoCredentialError(NOT_SIGNED)
    _GIVEN.take(ours["id"], starts, ends, since, real_ns, made, ours, hand_on)
    return ours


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

    def sign(
        self,
        signer: Signer,
        intent: Dict[str, Any],
        *,
        suites: Optional[Sequence[str]] = None,
        **options: Any,
    ) -> Dict[str, Any]:
        """Sign the call ``intent`` describes, and check what the signer gives
        back (:func:`check_credential`). With ``suites``, the signer makes a
        post-quantum proof set with those proofs (``sign_post_quantum``)."""
        self.check(intent)
        try:
            return self._signed(signer, intent, options, hand_on=True, suites=suites)
        except ValueError as e:
            self.refuse(e)

    def _signed(
        self,
        signer: Any,
        intent: Dict[str, Any],
        options: Dict[str, Any],
        hand_on: bool = False,
        suites: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """What ``signer`` signs for ``intent`` under this, once checked. The
        signer gets its own copy of the intent, and the check reads the one
        kept here, read once (:func:`intent_copy`). ``hand_on``: the
        credential goes back to the code that called :meth:`sign` (see
        :func:`check_credential`). ``suites``: see :meth:`sign`."""
        meant = intent_copy(intent)
        since = checks_so_far()
        request = copy.deepcopy(intent if meant is None else meant)
        if suites is None:
            made = signer.sign(request, parent_credential=self.parent, **options)
        else:
            made = signer.sign_post_quantum(
                request, parent_credential=self.parent, post_quantum_suites=list(suites), **options
            )
        return check_credential(
            made,
            meant,
            signer,
            self.parent,
            since=since,
            now=options.get("valid_from"),
            hand_on=hand_on,
        )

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
        self,
        signer: Signer,
        intent: Dict[str, Any],
        suites: Optional[Sequence[str]] = None,
        **options: Any,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Sign the grant ``intent`` describes. Under ``VOUCH_GRANT`` the caller
        never held the grant above it, so the whole chain comes back.
        ``suites``: the post-quantum proofs to add next to the Ed25519 one, as
        for :meth:`sign`."""
        from vouch.delegation.grants import grant_chain, grant_resource_problem, is_grant_intent

        if self.path is not None and not is_grant_intent(intent):
            raise ValueError("a grant needs to=, the DID of the agent it is for")
        problem = grant_resource_problem(intent.get("resource"))
        if problem is not None:
            raise ValueError(problem)
        try:
            made = self._signed(signer, intent, options, suites=suites)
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
    path = path_as_found(os.path.expanduser(source))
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
    # The text names the grant's path, which a key may have been pasted into
    # by mistake: that key is not repeated. The Go and TypeScript SDKs use
    # the same rule.
    from vouch.tools.scan.finders import hide_setting

    if text not in _TOLD and len(_TOLD) < _TOLD_MAX:
        _TOLD.add(text)
        logger.warning("%s", hide_setting(text, os.environ.get(GRANT_ENV)))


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


#: Whether a call is one for the grant an agent holds, from that grant.
ForGrant = Callable[[ParentCredential], bool]


def held_grant(signer: Any, for_grant: Optional[ForGrant] = None) -> Optional[ParentCredential]:
    """The grant chain an ``AgentIdentity`` signs a call under, or None. Any
    other signer holds none.

    An agent made under a job card (:meth:`vouch.AgentIdentity.helper`, or a
    replica of such an agent) has nothing else to act on, so every call it
    signs is under its grant, and one outside that is refused. A lead only
    keeps the job card it made its helpers under. Its calls are under that
    card when they are for it (``for_grant`` says so); any other call it signs
    as it would without a helper. A grant that is no job card, such as that of
    a replica with no card behind it, is for :meth:`vouch.AgentIdentity.sign`
    alone: give it as ``parent_credential`` to sign a tool's calls under it."""
    from vouch.agent import AgentIdentity
    from vouch.autosign import _job_card_id

    if not isinstance(signer, AgentIdentity) or _job_card_id(signer._held) is None:
        return None
    if signer._made_with_grant or (for_grant is not None and for_grant(signer._held)):
        return signer._held
    return None


def signer_grant(
    signer: Union[Signer, AgentIdentity, None],
    parent: Optional[ParentCredential] = None,
    for_grant: Optional[ForGrant] = None,
) -> Under:
    """:func:`grant_for` for a call that ``signer`` (default: the process's
    own identity) signs. An ``AgentIdentity`` that holds a grant, such as a
    helper made under a job card, signs under that one when no ``parent`` is
    given (``for_grant``: see :func:`held_grant`). Reads no identity when
    there is nothing to decide."""
    parent = parent if parent is not None else held_grant(signer, for_grant)
    # An AgentIdentity signs with the signer it holds.
    signer = getattr(signer, "signer", signer)
    if parent is not None or GRANT_ENV not in os.environ:
        return grant_for(None, parent)
    if signer is not None:
        return grant_for(signer.get_did(), key=signer.get_public_key_multikey())
    from vouch.autosign import resolve_signer

    found = resolve_signer()
    return grant_for(None if found is None else found.get_did(), own=True)
