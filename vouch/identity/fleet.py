"""
Cross-device identity by per-device keys and delegation (the OSS path).

The private key never travels. Each device mints its OWN key locally, and the
user's root identity delegates scoped, time-bound, revocable authority to that
device's DID. A device signs its actions with its own key, chained under the
root grant. Losing a device means revoking one delegation, not rotating the
whole identity, and no key is ever copied between devices.

This is the open-source, protocol-native answer to "the same identity across all
my devices, without revealing the key". It builds entirely on shipped primitives
(delegation grants, resource-narrowing, the credential chain). Managed
cross-device sync and recovery, and threshold/MPC custody of the root key, are
separate concerns and out of scope here.

Two pieces:

  grant = enroll_device(root, device_did=..., action=..., target=..., resource=...)
      The root authorizes a device's DID for a scope. Hand the grant to the
      device; it signs actions with `parent_credential=grant`. A device that
      passes on part of its scope signs a sub-grant with
      `parent_credential=grant` and hands on `vouch.grant_chain(grant, sub)`.

  result = verify_delegated_chain([grant, action_credential],
                                  trusted_root={root_did: root_public_key})
      A verifier checks the whole chain back to a trusted root: every proof is
      valid, each step is authorized by the one before it, the scope only
      narrows, and the validity windows nest. This is the part that was missing:
      tying a device credential back to a trusted root key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
    Union,
)

from vouch import timefmt
from vouch._help import _KeepsCode, code_for, grant_code_for
from vouch.delegation.attenuation import capability_view, inherit, non_expansion
from vouch.delegation.grants import (
    delegatee_members,
    note_named_keys,
    presented_chain_problem,
)
from vouch.crypto.multikey import encode_mldsa_public, encode_slhdsa128_public
from vouch.signer import Signer
from vouch.verifier import (
    REASON_EXPIRED,
    CredentialPassport,
    MissingMLDSAKeyError,
    _has_ended,
    _status_refusal,
    verify,
)
from vouch._renamed import renamed


def _root_signer(root: Any) -> Signer:
    """Accept a Signer or an AgentIdentity (or anything exposing `.signer`)."""
    if isinstance(root, Signer):
        return root
    signer = getattr(root, "signer", None)
    if isinstance(signer, Signer):
        return signer
    raise TypeError("enroll_device requires a Signer or an AgentIdentity as the root")


def enroll_device(
    root: Any,
    *,
    device_did: str,
    action: str,
    target: str,
    resource: str,
    valid_seconds: int = 86400,
    reputation_score: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Issue a delegation grant from the root identity to a device's DID.

    The returned grant authorizes `device_did` to act within the given scope.
    The device, holding its own key, signs actions with this grant passed as
    ``parent_credential`` so each action chains back to the root. The root never
    sees or holds the device's key.

    Args:
      root: the root Signer or AgentIdentity (the durable user identity).
      device_did: the DID of the device's own key (for example a did:key the
        device minted locally). Give the line ``vouch whoami --keys`` prints on
        the device instead, and the grant names its post-quantum key too.
      action / target / resource: the scope the device is allowed to act within.
      valid_seconds: how long the device grant is valid (default 1 day).
      reputation_score: optional self-reported score in [0, 100].
      post_quantum: sign with two proofs, Ed25519 and ML-DSA (the default).
        False signs with the Ed25519 key alone, for a root key held
        elsewhere; the verifier then needs ``require_post_quantum=False``.

    Returns:
      The signed delegation grant credential (a dict), to hand to the device.
    """
    signer = _root_signer(root)
    intent: Dict[str, Any] = {
        "action": action,
        "target": target,
        "resource": resource,
        **delegatee_members(device_did),
    }
    return signer.sign(
        intent,
        valid_seconds=valid_seconds,
        reputation_score=reputation_score,
        post_quantum=post_quantum,
    )


#: In ``trusted_root`` of :func:`verify_delegated_chain`: this root is
#: trusted, and its key is read from its DID.
KEY_FROM_DID = object()


#: The refusal for a trusted root named by DID alone that is not an Ed25519
#: did:key whose key reads back. The same text in every Vouch Protocol SDK.
TRUSTED_ROOT_NEEDS_KEY = (
    "a trusted root given without its key must be an Ed25519 did:key: "
    "give its key too, a fleet root is always a key you hold"
)


def _roots_by_did(trusted_root: Any) -> Optional[Mapping[str, Any]]:
    """The fleet's trusted roots as a map from DID to key.

    A map is used as it is. One DID, or a list of DIDs, names roots without
    their keys (a bare domain means its did:web). Each must be a did:key,
    which carries its own key: the key is read from it here.

    Returns:
      The map, or None when a DID given alone is not an Ed25519 did:key
      whose key reads back. Text that is not a DID or a domain name at all
      gives None too, as it does in every SDK.

    Raises:
      TypeError: it is not text, a list of text or a map, or a map has a key
        that is not text.
    """
    if isinstance(trusted_root, Mapping):
        if not all(isinstance(did, str) for did in trusted_root):
            raise TypeError("trusted_root keys must be DIDs (strings)")
        return trusted_root
    from vouch.did.key import ed25519_public_from_did_key
    from vouch.trusted_roots import TrustedRootError
    from vouch.verifier import _normalize_trusted_roots

    try:
        dids = _normalize_trusted_roots(trusted_root)[1] or []
    except TrustedRootError:
        return None
    roots: Dict[str, Any] = {}
    for did in dids:
        try:
            ed25519_public_from_did_key(did)
        except ValueError:
            return None
        # The part after "did:key:" is the key, as a Multikey.
        roots[did] = did[len("did:key:") :]
    return roots


@dataclass(init=False)
class FleetResult(_KeepsCode):
    """Outcome of verifying a delegated device chain.

    ``code`` is one fixed word for the refusal, such as
    ``scope_exceeds_parent``, spelled the same in every language. It is set
    where the chain is refused, so a long value inside the reason never hides
    it. None when the chain was accepted, or when the refusal has no code. It
    can say more than ``reason`` does, so it is for your own code and your
    log. Read ``ok`` to decide.

    The fields can still be changed. A code given here stays with the reason
    it was given for: after ``reason`` or ``ok`` changes, ``code`` is the code
    of the new reason. ``copy`` and ``pickle`` keep a given code. Any copy made
    with ``dataclasses.replace`` or ``FleetResult(**vars(result))``, changed or
    not, reads its code again from its own reason.
    """

    ok: bool
    leaf: Optional[CredentialPassport] = None
    root_did: Optional[str] = None
    reason: Optional[str] = None

    def __init__(
        self,
        ok: bool,
        leaf: Optional[CredentialPassport] = None,
        root_did: Optional[str] = None,
        reason: Optional[str] = None,
        code: Optional[str] = None,
    ) -> None:
        self.ok = ok
        self.leaf = leaf
        self.root_did = root_did
        self.reason = reason
        self._keep_code(code, reason, None)

    @property
    def code(self) -> Optional[str]:
        """The fixed word for this refusal, or None."""
        return None if self.ok else self._code_of(self.reason, None)


@renamed(trusted_roots="trusted_root")
def verify_delegated_chain(
    credentials: Iterable[Dict[str, Any]],
    *,
    trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
    allow_did_resolution: bool = True,
    revoked: Optional[Union[Iterable[str], Callable[[str], bool]]] = None,
    require_action: Optional[str] = None,
    require_target: Optional[str] = None,
    require_resource: Optional[str] = None,
    check_status: bool = True,
    replay_store: Optional[Any] = None,
    grants_only: bool = False,
    require_post_quantum: bool = True,
    mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
) -> FleetResult:
    """Verify a delegation chain from a trusted root down to a leaf action.

    `credentials` is ordered root-first: ``[root_grant, ...intermediate grants,
    leaf_action]``. The first credential's issuer must be a trusted root. Every
    credential's Data Integrity proof and validity window are checked, each step
    must be authorized by the step before it (the child's issuer is the parent's
    delegatee), and no step may be broader than the one before it on action,
    target, resource, rate, or policy (`vouch.delegation.attenuation.non_expansion`, the
    same rule the verifier applies to embedded chains). Validity windows must
    nest.

    Before any credential is verified or any key is looked up, the
    credentials are read into a list (any iterable works, a one-pass iterator
    included) and checked from their fields alone:

      - every credential is a JSON object (a dict), else
        ``"credential {i} is not a JSON object"``;
      - every credential is bound to the credential before it
        (`presented_chain_problem` in the `vouch.delegation.grants` module), first failure wins:
        credential 0 carries no ``parentGrantDigest`` and no non-empty
        ``delegationChain``; a later credential with a digest carries the
        digest of the credential before it; a later credential with a
        non-empty ``delegationChain`` (an older nested sub-grant, or an
        action that embeds its chain) ends it with a link whose grant is
        JCS-equal to the credential before it. The refusal is
        ``"credential {i}: delegation_parent_mismatch"``, or
        ``"credential {i}: malformed_delegation"`` for a digest that is not
        a string, a ``delegationChain`` that is not a list, a digest together
        with a non-empty ``delegationChain``, or a credential with no JCS
        form.

    A credential with neither binding is read as before.

    Which signatures: each credential needs its Ed25519 signature and, by
    default, its ML-DSA signature too. The keys in ``trusted_root`` are
    Ed25519 keys. A did:key names only its Ed25519 key, so pin each issuer's
    ML-DSA key with ``mldsa_key_resolver``. A grant may name its delegatee's
    key (``delegateeKeys``), and then the root's is the only one to pin. A
    did:web or did:webvh issuer can publish it in its DID document instead.

    Each credential's issuer is read as the ``issuer`` string, the first
    entry of an issuer list, or an issuer object's string ``id``; anything
    else is ``"credential {i} has no issuer"``.

    Args:
      credentials: the presented chain, root grant first, leaf action last.
      trusted_root: who may issue the first credential. A ``{did: public_key}``
        map names the accepted root issuers with their keys. One did:key DID,
        or a list of them, names them without keys, because a did:key carries
        its own key. Any other DID given without its key (a bare domain means
        its did:web), a did:key whose key does not read back, or text that is
        not a DID at all, is refused with ``TRUSTED_ROOT_NEEDS_KEY``: give
        its key in the map. The root credential's
        issuer MUST appear here. Other links resolve their key from a map
        given here, then ``did:key``/``did:web``. Left out, or empty, nobody
        is trusted and nothing passes.
      allow_did_resolution: allow network ``did:web`` resolution for non-root
        links (``did:key`` always resolves offline).
      revoked: revocation oracle. Either a collection of revoked identifiers
        (device DIDs and/or credential ids) or a callable ``is_revoked(id) ->
        bool``. The chain is rejected if any link's issuer, any credential id, or
        any grant's delegatee is revoked. This is how losing a device is handled:
        revoke that device's DID and every chain through it stops verifying.
      require_action / require_target / require_resource: optional exact policy
        on the leaf action's intent.
      check_status: check every credential's credentialStatus (default on).
        Offline (``allow_did_resolution=False``) a credential that carries one
        is refused unless this is False.
      grants_only: the last credential is a grant too, as in the chain
        ``vouch delegate --parent`` writes, so it may leave ``intent.target``
        out. Nothing is remembered for it.
      replay_store: where the leaf action is remembered so it is used once,
        after every other check passes (by default the process-wide in-memory
        store; False turns it off). The grants are standing authority and are
        not remembered.
      require_post_quantum: every credential must carry its post-quantum
        proof (the default). False takes credentials signed with the Ed25519
        proof alone. A known ML-DSA key still asks for its proof.
      mldsa_key_resolver: ``did -> ML-DSA public key`` (raw bytes or a "u"
        Multikey), asked for the issuer of every credential in the chain and
        of every grant a credential embeds. ``{did: key}.get`` pins a map.
        A credential with an ML-DSA proof and no ML-DSA key for its issuer
        is refused (``"credential N needs an ML-DSA key"``).

    Returns:
      A FleetResult. ``ok`` is True only when every check passes.

    Raises:
      TypeError: ``trusted_root`` is not text, a list of text or a map (a set is a
        list), or a map under it has a key that is not text.
    """
    keys: Optional[Dict[str, Any]] = None
    if trusted_root is not None:
        # A did:key carries its own key, which is read from it and pinned.
        # Any other root named without its key is refused: a fleet root is
        # always a key the caller holds.
        roots = _roots_by_did(trusted_root)
        if roots is None:
            return FleetResult(ok=False, reason=TRUSTED_ROOT_NEEDS_KEY)
        keys = dict(roots)
    return _verify_delegated_chain(
        credentials,
        keys,
        {
            "allow_did_resolution": allow_did_resolution,
            "check_status": check_status,
            "require_post_quantum": bool(require_post_quantum),
            "mldsa_key_resolver": mldsa_key_resolver,
        },
        revoked=revoked,
        required=(
            ("action", require_action),
            ("target", require_target),
            ("resource", require_resource),
        ),
        replay_store=replay_store,
        grants_only=grants_only,
    )


def _verify_delegated_chain(
    credentials: Iterable[Dict[str, Any]],
    root_keys: Optional[Dict[str, Any]],
    options: Dict[str, Any],
    *,
    revoked: Optional[Union[Iterable[str], Callable[[str], bool]]] = None,
    required: Iterable[Tuple[str, Optional[str]]] = (),
    replay_store: Optional[Any] = None,
    grants_only: bool = False,
    callers_by_name: Collection[str] = (),
) -> FleetResult:
    """:func:`verify_delegated_chain`. ``options`` are those of
    ``vouch.verify`` that every credential is checked with, and
    ``callers_by_name`` the callers a policy names one by one."""
    # Read once: a generator or other one-pass iterable is walked several
    # times below.
    try:
        credentials = [] if credentials is None else list(credentials)
    except TypeError:
        # Not iterable at all (a number, say): refused, never raised.
        return _refused("the chain is not a list of credentials", _MALFORMED)
    if not credentials:
        return _refused("empty chain", _MALFORMED)
    for index, cred in enumerate(credentials):
        if not isinstance(cred, dict):
            return _refused(f"credential {index} is not a JSON object", _MALFORMED)
    # Every credential is bound to the one above it: checked from the
    # credentials alone, before any key is looked up.
    unbound = presented_chain_problem(credentials)
    if unbound is not None:
        index, code = unbound
        return _refused(f"credential {index}: {code}", code)
    root_keys = root_keys or {}
    is_revoked = _revocation_oracle(revoked)
    also = options.get("key_resolver")

    def resolve_key(did: str) -> Any:
        """The keys given here, for grants embedded in a credential's own
        chain too. Any other key is read from its DID."""
        if did in root_keys and root_keys[did] is not KEY_FROM_DID:
            return root_keys[did]
        return also(did) if also is not None else None

    # The post-quantum keys each verified grant names for the next signer. A
    # key the caller gives for that signer stands first.
    named: Dict[str, Dict[str, str]] = {}

    def given_key(name: str, did: str) -> Any:
        given = options.get(f"{name}_key_resolver")
        return given(did) if given is not None else None

    def key_or_named(name: str) -> Callable[[str], Any]:
        def resolve(did: str) -> Any:
            key = given_key(name, did)
            return key if key is not None else named.get(did, {}).get(name)

        return resolve

    def by_name(did: str) -> bool:
        """Whether the caller names ``did`` itself: as a root, by a key given
        for it, or in its policy."""
        return did in root_keys or did in callers_by_name or resolve_key(did) is not None

    passports: List[CredentialPassport] = []
    # For each credential, the last moment each status list its check used
    # still counts: judged again before the mark and after the store answers.
    list_ends: List[Dict[str, int]] = []
    for index, cred in enumerate(credentials):
        issuer = _issuer_of(cred)
        if not issuer:
            return _refused(f"credential {index} has no issuer", _MALFORMED)

        # The root anchor must be explicitly trusted. Later links resolve their
        # key from root_keys if present, otherwise by DID.
        key = root_keys.get(issuer)
        if index == 0 and key is None:
            return _refused(f"root issuer {issuer!r} is not in trusted_root", "untrusted_principal")
        if key is KEY_FROM_DID:
            key = None
        if index > 0:
            # The grant above, already verified, must name this issuer as its
            # delegatee before anything is resolved or fetched for it.
            problem = _link_problem(index - 1, passports[-1], issuer, is_revoked)
            if problem is not None:
                return problem

        # Every credential above the leaf is a grant: checked in the grant role,
        # where intent.target may be left out, and refused with a grant's code.
        is_grant = grants_only or index + 1 < len(credentials)
        code_of = grant_code_for if is_grant else code_for

        # The embedded delegation chain starts at the fleet's root, so the
        # fleet's trusted roots are the chain's trusted starting points. The
        # grants are standing authority, checked again on every call; only the
        # leaf action is a presentation, remembered so it is used once.
        ends: Dict[str, int] = {}
        try:
            outcome = verify(
                cred,
                public_key=key,
                **{
                    **options,
                    "key_resolver": resolve_key,
                    "mldsa_key_resolver": key_or_named("mldsa"),
                    "slhdsa128_key_resolver": key_or_named("slhdsa128"),
                },
                # A presented link carries no chain of its own: the fleet walk
                # below binds it to its parent. Only an embedded chain is
                # checked against the trusted roots here.
                trusted_root=root_keys if _embeds_chain(cred) else None,
                replay_store=False,
                # The fleet walk below decides which issuers it trusts.
                require_pinned_did_key=False,
                as_grant=is_grant,
                _list_ends=ends,
                _callers_by_name=tuple(callers_by_name),
                # Say which credential needs its ML-DSA key.
                _mldsa_key_error=True,
            )
        except MissingMLDSAKeyError:
            return FleetResult(
                ok=False,
                reason=f"credential {index} needs an ML-DSA key",
                code=code_of("missing_mldsa_key"),
            )
        ok, passport = outcome
        if not ok or passport is None:
            return FleetResult(
                ok=False,
                reason=f"credential {index} failed verification",
                code=code_of(outcome.reason),
            )

        # Revocation: a revoked issuer (device or root) or a revoked specific
        # credential breaks the chain.
        if is_revoked(passport.issuer):
            return _refused(f"credential {index} issuer {passport.issuer!r} is revoked", _REVOKED)
        if passport.credential_id and is_revoked(passport.credential_id):
            return _refused(f"credential {index} ({passport.credential_id}) is revoked", _REVOKED)
        passports.append(passport)
        list_ends.append(ends)
        if is_grant:
            to = str((passport.intent or {}).get("delegatee"))
            strict = options.get("require_post_quantum") is not False
            noted = note_named_keys(
                named,
                cred,
                given={did: _known_keys(given_key, did) for did in (passport.issuer, to)},
                require_post_quantum=strict,
                by_name=0 < index < len(credentials) - 1 and strict and by_name(to),
            )
            if isinstance(noted, str):
                return FleetResult(
                    ok=False, reason=f"credential {index}: {noted}", code=code_of(noted)
                )
            named = noted

    # Walk parent -> child links, comparing each child against its parent's
    # effective capability (dimensions a grant omits are inherited).
    effective = capability_view(passports[0].raw_credential, include_time=False)
    for i in range(len(passports) - 1):
        parent = passports[i]
        child = passports[i + 1]

        problem = _link_problem(i, parent, child.issuer, is_revoked)
        if problem is not None:
            return problem

        child_view = capability_view(child.raw_credential, include_time=False)
        dimension = non_expansion(effective, child_view)
        effective = inherit(effective, child_view)
        if dimension is not None:
            granted = (parent.intent or {}).get(dimension)
            asked = (child.intent or {}).get(dimension)
            return _refused(
                f"link {i}: {dimension} {asked!r} is not within the granted {granted!r}",
                _WIDER,
            )

        if not _window_within(child, parent):
            return _refused(f"link {i}: child validity is outside the grant window", _WIDER)

    leaf = passports[-1]
    intent = leaf.intent or {}
    for name, expected in required:
        if expected is not None and intent.get(name) != expected:
            return FleetResult(ok=False, leaf=leaf, reason=f"leaf intent.{name} != {expected!r}")

    # Every check passed: remember the leaf action, so it is used once (a
    # grant is not remembered). A leaf, or a grant above it, that ended
    # meanwhile is refused, before the mark and after the store answers, and
    # so is a chain with a status list that stopped counting meanwhile.
    skew = options.get("clock_skew_seconds", 30)
    replay_reason = _ended(passports, list_ends, skew) or _mark_leaf(
        leaf.raw_credential, False if grants_only else replay_store, skew
    )
    if replay_reason is None:
        replay_reason = _ended(passports, list_ends, skew)
    if replay_reason is not None:
        return _refused(replay_reason, code_for(replay_reason))
    by_grant = named.get(leaf.issuer)
    two_proofs = isinstance(leaf.raw_credential.get("proof"), list)
    if by_grant is not None and two_proofs and not _known_keys(given_key, leaf.issuer):
        # As a guard's passport says it: who named the key, when the caller
        # has it from a grant alone.
        leaf.key_named_by = by_grant["by"]
    return FleetResult(ok=True, leaf=leaf, root_did=passports[0].issuer)


_MALFORMED = "malformed_delegation"
_REVOKED = "delegation_revoked"
_WIDER = "scope_exceeds_parent"


def _refused(reason: str, code: Optional[str]) -> FleetResult:
    """A refusal with the code of the check that made it. The code is given
    here, never read back from the reason, so a long value in the reason
    cannot hide it."""
    return FleetResult(ok=False, reason=reason, code=code)


def _known_keys(given_key: Callable[[str, str], Any], did: str) -> Dict[str, str]:
    """The usable post-quantum keys the caller gives for ``did``, as Multikey
    text."""
    from vouch.verifier import _coerce_mldsa_public_key, _coerce_slhdsa128_public_key

    mldsa = _coerce_mldsa_public_key(given_key("mldsa", did))
    slhdsa128 = _coerce_slhdsa128_public_key(given_key("slhdsa128", did))
    return {
        **({} if mldsa is None else {"mldsa": encode_mldsa_public(mldsa)}),
        **({} if slhdsa128 is None else {"slhdsa128": encode_slhdsa128_public(slhdsa128)}),
    }


def _ended(
    passports: List[CredentialPassport],
    list_ends: List[Dict[str, int]],
    clock_skew_seconds: int,
) -> Optional[str]:
    """Why the chain no longer counts now (one clock reading): "the credential
    expired" when any credential of it has ended, or "credential {i} failed
    verification" (what checking it now would say) when a status list
    credential ``i`` was checked with has stopped counting. None while all of
    it still counts."""
    now = timefmt.resolve_now()
    for passport in passports:
        if _has_ended(passport.raw_credential, now, clock_skew_seconds):
            return REASON_EXPIRED
    for index, (passport, ends) in enumerate(zip(passports, list_ends)):
        if _status_refusal(passport.raw_credential, ends, now) is not None:
            return f"credential {index} failed verification"
    return None


def _link_problem(
    i: int, parent: CredentialPassport, child_issuer: str, is_revoked: Callable[[str], bool]
) -> Optional[FleetResult]:
    """The refusal when the verified grant ``parent`` (link ``i``) does not
    hand authority to ``child_issuer``, or None when it does."""
    delegatee = (parent.intent or {}).get("delegatee")
    if not delegatee:
        return _refused(f"link {i} (grant by {parent.issuer!r}) names no delegatee", _MALFORMED)
    if is_revoked(delegatee):
        return _refused(f"link {i}: delegatee {delegatee!r} is revoked", _REVOKED)
    if child_issuer != delegatee:
        return _refused(
            f"link {i}: child issuer {child_issuer!r} is not the delegatee "
            f"{delegatee!r} the parent authorized",
            "subject_issuer_mismatch",
        )
    return None


def _mark_leaf(
    credential: Dict[str, Any], replay_store: Optional[Any], clock_skew_seconds: int
) -> Optional[str]:
    """Mark the leaf action in the replay store; the refusal, or None."""
    from vouch.verifier import remember_once

    return remember_once(
        credential, None if replay_store is True else replay_store, clock_skew_seconds
    )


def _issuer_of(cred: Dict[str, Any]) -> Optional[str]:
    """The issuer the fleet reads, the same in every language: the
    ``issuer`` string, the first entry of an issuer list, or the ``id`` of an
    issuer object. Anything else (a number, an empty string, an object
    without a string ``id``, a list whose first entry is not a string) is no
    issuer."""
    issuer = cred.get("issuer")
    if isinstance(issuer, list):
        issuer = issuer[0] if issuer else None
    elif isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


def _window_within(child: CredentialPassport, parent: CredentialPassport) -> bool:
    """True if the child's validity window sits inside the parent's (time-bound
    delegation: a device cannot outlive its grant)."""
    from vouch.verifier import _parse_iso8601

    c_from = _parse_iso8601(child.valid_from)
    c_until = _parse_iso8601(child.valid_until)
    p_from = _parse_iso8601(parent.valid_from)
    p_until = _parse_iso8601(parent.valid_until)
    if not all((c_from, c_until, p_from, p_until)):
        return False
    return c_from >= p_from and c_until <= p_until


def _revocation_oracle(
    revoked: Optional[Iterable[str] | Callable[[str], bool]],
) -> Callable[[str], bool]:
    """Normalize the `revoked` argument into an `is_revoked(id) -> bool` callable."""
    if revoked is None:
        return lambda _id: False
    if callable(revoked):
        return revoked
    revoked_set = set(revoked)
    return lambda _id: _id in revoked_set


class DeviceRegistry:
    """A small in-memory record of a root's enrolled and revoked devices.

    Convenience for the common case: track which device DIDs a root has enrolled
    and which it has revoked, and pass :meth:`is_revoked` straight to
    :func:`verify_delegated_chain`. Back it with your own store (a database, a
    BitstringStatusList) by subclassing or by passing a different oracle; this is
    only the simplest default.
    """

    def __init__(self) -> None:
        self._enrolled: Dict[str, Dict[str, Any]] = {}
        self._revoked: Set[str] = set()

    def enroll(self, device_did: str, grant: Optional[Dict[str, Any]] = None) -> None:
        """Record a device as enrolled (optionally keeping its grant)."""
        self._enrolled[device_did] = {"grant": grant}
        self._revoked.discard(device_did)

    def revoke(self, device_did: str) -> None:
        """Revoke a device. Chains issued by or delegated to it stop verifying."""
        self._revoked.add(device_did)

    def is_revoked(self, identifier: str) -> bool:
        return identifier in self._revoked

    def active_devices(self) -> List[str]:
        return [d for d in self._enrolled if d not in self._revoked]

    @property
    def revoked(self) -> Set[str]:
        return set(self._revoked)


__all__ = ["enroll_device", "verify_delegated_chain", "FleetResult", "DeviceRegistry"]


def _embeds_chain(cred: Any) -> bool:
    """True when a credential carries a delegationChain of its own."""
    if isinstance(cred, str):
        import json

        try:
            cred = json.loads(cred)
        except (ValueError, RecursionError):
            return False
    subject = cred.get("credentialSubject") if isinstance(cred, dict) else None
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    return isinstance(chain, list) and len(chain) > 0
