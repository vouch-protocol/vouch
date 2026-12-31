"""
Root of Trust for Machine Identity (Vouch Protocol).

Lets Vouch Protocol act as the trust anchor for AI agent and robot identity.
A verifier pins ONE Vouch root, then verifies any agent offline by walking:

    action credential  ->  authority-issued identity credential
        ->  recognized-issuer credential  ->  Vouch root

Three credential types compose this chain. Each carries two Data Integrity
proofs by default, Ed25519 (`eddsa-jcs-2022`) and ML-DSA (`mldsa44-jcs-2024`),
as every Vouch Protocol credential does. A verifier requires both by default
and pins each issuer's ML-DSA key (a did:key names only its Ed25519 key):

  1. Root of Trust credential      self-issued by the root (issuer == subject)
  2. Recognized-issuer credential  issued by the root, naming an issuer that
                                   may attest agent or robot identity
  3. Agent identity credential     issued by a recognized issuer, binding an
                                   agent key to real attributes (issuer != subject)

`vouch.credential.build_vouch_credential` is self-issued today (issuer == subject). This
module adds the authority layer that turns a self-asserted DID into an identity
anchored to a trust root, with no external certificate authority and no central
per-agent lookup. Anyone can stand up their own root and recognize their own
issuers, so the model stays self-sovereign.
"""

from __future__ import annotations

import json
import math
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from jwcrypto.common import base64url_decode

from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch import timefmt
from vouch.keys import KeyPair, generate_identity
from vouch.signer import Signer
from vouch.verifier import Verifier, CredentialPassport, _status_refusal, remember_once
from vouch._renamed import renamed

__all__ = [
    "ROOT_OF_TRUST_TYPE",
    "RECOGNIZED_ISSUER_TYPE",
    "AGENT_IDENTITY_TYPE",
    "ACTION_ISSUE_AGENT_IDENTITY",
    "ACTION_ISSUE_ROBOT_IDENTITY",
    "IdentityChainResult",
    "generate_did_key_identity",
    "build_root_of_trust",
    "build_recognized_issuer",
    "build_agent_identity_credential",
    "verify_identity_chain",
    "walk_chain",
    "register_recognized_issuer",
    "IDENTITY_BUNDLE_TYPE",
    "build_identity_bundle",
    "verify_bundle",
]

# Credential type identifiers (the second entry in each `type` array).
ROOT_OF_TRUST_TYPE = "VouchRootOfTrust"
RECOGNIZED_ISSUER_TYPE = "RecognizedIssuerCredential"
AGENT_IDENTITY_TYPE = "AgentIdentityCredential"

# Type tag for the portable identity bundle produced by
# :func:`build_identity_bundle`. A bundle packages the credentials a verifier
# needs to check an agent against a pinned root, so an operator can hand off a
# single file and the receiver verifies it offline.
IDENTITY_BUNDLE_TYPE = "VouchIdentityBundle"

# Actions an issuer can be recognized to perform.
ACTION_ISSUE_AGENT_IDENTITY = "issueAgentIdentity"
ACTION_ISSUE_ROBOT_IDENTITY = "issueRobotIdentity"

# The three trust-layer credential types. A single credential must carry exactly
# one of these, otherwise one signed object could be replayed into a different
# slot of the chain (type confusion).
_TRUST_TYPES = frozenset({ROOT_OF_TRUST_TYPE, RECOGNIZED_ISSUER_TYPE, AGENT_IDENTITY_TYPE})

# Default validity windows. Roots are long lived; issuer and identity
# credentials rotate more often. All are overridable per call.
_ROOT_VALID_SECONDS = 10 * 365 * 24 * 3600
_ISSUER_VALID_SECONDS = 365 * 24 * 3600
_IDENTITY_VALID_SECONDS = 365 * 24 * 3600


@dataclass
class IdentityChainResult:
    """Outcome of :func:`verify_identity_chain`.

    Attributes:
      ok: True only if every link verified and anchored to the pinned root.
      reason: Structured failure reason when ``ok`` is False, else None.
      agent_did: The subject DID of the identity credential (the agent).
      issuer_did: The recognized issuer that attested the agent identity.
      root_did: The pinned Vouch root the chain anchored to.
      attributes: The identity attributes bound to the agent.
      action: The verified action passport when an action credential was
        supplied and bound to the agent, else None.
      code: The fixed code of the refusal, read-only, such as
        ``nonce_replay`` for an action credential that was already used.
        None when ``ok``, or when the refusal has no code.
    """

    ok: bool
    reason: Optional[str] = None
    agent_did: Optional[str] = None
    issuer_did: Optional[str] = None
    root_did: Optional[str] = None
    attributes: Optional[Dict[str, Any]] = None
    action: Optional[CredentialPassport] = None

    @property
    def code(self) -> Optional[str]:
        """The fixed code of a refusal, one of a short list spelled the same
        in every language. It is for showing, logging and testing: read
        ``ok`` to decide."""
        from vouch._help import code_for

        return None if self.ok else code_for(self.reason)


# ---------------------------------------------------------------------------
# Identity helpers
# ---------------------------------------------------------------------------


def generate_did_key_identity() -> KeyPair:
    """Generate a fresh ``did:key`` identity (self-certifying, no hosting).

    The identifier embeds the public key, so the key resolves offline with no
    network. It is the same as :func:`vouch.keys.generate_identity` with no
    domain. Wrap it with ``Signer.from_keypair(keys)`` to sign.
    """
    keys = generate_identity()
    pub = json.loads(keys.public_key_jwk)
    raw = base64url_decode(pub["x"])
    keys.did = "did:key:" + multikey.encode_ed25519_public(raw)
    return keys


# ---------------------------------------------------------------------------
# Credential builders
# ---------------------------------------------------------------------------


def build_root_of_trust(
    root_signer: Signer,
    *,
    name: str,
    scope: Optional[List[str]] = None,
    valid_seconds: int = _ROOT_VALID_SECONDS,
    valid_from: Optional[datetime] = None,
    created: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Self-issue the Vouch Root of Trust credential.

    Issuer and subject are both the root's own DID. Verifiers pin the root DID
    and MAY keep this credential to display what the root anchors. It is not
    required for verification (the pinned DID is the anchor), but it makes the
    root self-describing.

    Args:
      root_signer: Signer holding the root key.
      name: Human-readable name of the root (e.g. "Vouch Machine Identity Root").
      scope: What the root anchors. Defaults to ["ai-agent", "robot"].
      valid_seconds: Validity window. Defaults to ten years.
      credential_id: Optional credential id. Defaults to a fresh UUID URN.
      post_quantum: Sign with both proofs, Ed25519 and ML-DSA (the default).
        False signs with the Ed25519 key alone.
    """
    credential = _build(
        "root",
        issuer_did=root_signer.did,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        credential_id=credential_id,
        name=name,
        scope=scope,
    )
    return _sign(root_signer, credential, created=created, post_quantum=post_quantum)


def build_recognized_issuer(
    root_signer: Signer,
    *,
    issuer_did: str,
    recognized_actions: Optional[List[str]] = None,
    valid_seconds: int = _ISSUER_VALID_SECONDS,
    valid_from: Optional[datetime] = None,
    created: Optional[datetime] = None,
    credential_status: Optional[Dict[str, Any]] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Issue a recognized-issuer credential from the root.

    The root attests that ``issuer_did`` may issue the given identity actions.
    ``recognizedIn`` chains back to the root DID so a verifier can trace the
    recognition to the anchor it pinned. The holder staples this credential to
    what it presents, so the verifier needs no central lookup.

    Args:
      root_signer: Signer holding the root key.
      issuer_did: The DID being recognized as an issuer.
      recognized_actions: Actions the issuer may perform. Defaults to
        [ACTION_ISSUE_AGENT_IDENTITY].
      valid_seconds: Validity window. Defaults to one year.
      credential_status: Optional W3C `credentialStatus` entry for revocation
        (e.g. via `vouch.status.list.build_status_list_entry`).
      credential_id: Optional credential id.
      post_quantum: Sign with both proofs, Ed25519 and ML-DSA (the default).
        False signs with the Ed25519 key alone.
    """
    credential = _build(
        "recognizedIssuer",
        issuer_did=root_signer.did,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        credential_id=credential_id,
        credential_status=credential_status,
        subjectDid=issuer_did,
        recognizedActions=(
            list(recognized_actions)
            if isinstance(recognized_actions, (list, tuple))
            else recognized_actions
        ),
    )
    return _sign(root_signer, credential, created=created, post_quantum=post_quantum)


def build_agent_identity_credential(
    issuer_signer: Signer,
    *,
    subject_did: str,
    attributes: Dict[str, Any],
    valid_seconds: int = _IDENTITY_VALID_SECONDS,
    valid_from: Optional[datetime] = None,
    created: Optional[datetime] = None,
    credential_status: Optional[Dict[str, Any]] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Issue an authority-issued identity credential for an agent.

    Here the issuer differs from the subject: a recognized issuer binds the
    agent's DID to real attributes (owner, model, capability class, creation
    time). This is the piece that turns a self-asserted agent DID into an
    identity a third party stands behind.

    The credential's type is ``AgentIdentityCredential``. It carries two
    proofs, Ed25519 and ML-DSA, unless ``post_quantum=False``.
    :func:`build_agent_identity_credential` is the same function under the
    name every Vouch Protocol SDK uses.

    Args:
      issuer_signer: Signer of a recognized issuer.
      subject_did: The agent's DID (the subject of this credential).
      attributes: Identity attributes to bind (owner, model, capabilityClass,
        createdAt, and so on).
      valid_seconds: Validity window. Defaults to one year.
      credential_status: Optional W3C `credentialStatus` entry for revocation.
      credential_id: Optional credential id.
      post_quantum: Sign with both proofs, Ed25519 and ML-DSA (the default).
        False signs with the Ed25519 key alone.
    """
    credential = _build(
        "agentIdentity",
        issuer_did=issuer_signer.did,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        credential_id=credential_id,
        credential_status=credential_status,
        subjectDid=subject_did,
        attributes=attributes,
    )
    return _sign(issuer_signer, credential, created=created, post_quantum=post_quantum)


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


@renamed(trusted_roots="pinned_keys")
def verify_identity_chain(
    identity_credential: Dict[str, Any],
    recognized_issuer_credential: Dict[str, Any],
    *,
    trusted_root: str,
    action_credential: Optional[Dict[str, Any]] = None,
    root_credential: Optional[Dict[str, Any]] = None,
    required_action: str = ACTION_ISSUE_AGENT_IDENTITY,
    allow_did_resolution: bool = False,
    clock_skew_seconds: int = 30,
    is_revoked: Optional[Callable[[Dict[str, Any]], bool]] = None,
    replay_store: Optional[Any] = None,
    pinned_keys: Optional[Dict[str, str]] = None,
    require_post_quantum: bool = True,
    mldsa_keys: Optional[Mapping[str, Union[bytes, str]]] = None,
) -> IdentityChainResult:
    """Verify an agent identity against a pinned Vouch root.

    Walks the chain: the recognized-issuer credential must be signed by the
    pinned root and grant ``required_action``; the identity credential must be
    signed by that recognized issuer; the optional action credential must be
    signed by the agent the identity describes. Everything anchors at
    ``trusted_root``, which is the ONE DID the verifier trusts up front.

    With ``did:key`` identities this runs fully offline. Set
    ``allow_did_resolution=True`` to resolve ``did:web`` issuers over the
    network, or pass ``pinned_keys`` (DID -> public JWK JSON) to give the
    keys you already hold.

    ``trusted_root`` and ``pinned_keys`` are two different things, and both
    may be given: the first is the one root you trust, the second is a map of
    keys. The recognition and the identity credential each carry two proofs,
    Ed25519 and ML-DSA, and both are checked: the ML-DSA one with the key
    ``mldsa_keys`` pins for its issuer. An action credential is checked as
    :meth:`Verifier.check_vouch_credential` checks it, with the agent's
    pinned ML-DSA key.

    Args:
      identity_credential: The authority-issued identity for the agent.
      recognized_issuer_credential: The root's recognition of the issuer.
      trusted_root: The Vouch root DID the verifier pins.
      action_credential: Optional agent action credential to bind to the
        identity (the agent's own signed action).
      root_credential: Optional Root of Trust credential to check for
        self-consistency against ``trusted_root``.
      required_action: Action the issuer must be recognized for. Defaults to
        ``issueAgentIdentity``.
      allow_did_resolution: Allow network ``did:web`` resolution. Defaults False.
      pinned_keys: Optional map of DID -> public JWK JSON: the keys you
        already hold, so nothing is fetched for those DIDs. A pinned key only
        says which key checks a DID's signature: it never makes that DID
        trusted. When the action credential carries a chain of grants, the
        chain must start at ``trusted_root``; a chain that starts at a DID
        that is only pinned is refused (``action_chain_untrusted_root``). This
        is separate from a guard policy's ``trust.keys``, where a kept key
        does make a trusted caller. This is the name every Vouch Protocol SDK
        uses.
      clock_skew_seconds: Allowed clock drift for temporal checks.
      is_revoked: Optional callable that returns True if a credential is
        revoked. Called on the recognized-issuer and identity credentials.
      replay_store: Where the action credential is remembered once every
        check passes, so it is accepted only once ("this credential was
        already used" the second time). By default the process-wide
        in-memory store; pass a shared store for several servers, or False to
        turn it off. The identity and recognition are standing credentials
        and are not remembered.
      require_post_quantum: Every credential of the chain, and the action,
        must carry its ML-DSA proof (the default). False takes ones signed
        with the Ed25519 key alone, unless the issuer's ML-DSA key is pinned.
      mldsa_keys: The ML-DSA public key of each issuer you trust (raw bytes
        or a "u" Multikey), by DID: the root's, the recognized issuer's and
        the agent's. A proof set whose issuer has no key here is refused
        (``<link>_mldsa_key_missing``).

    Returns:
      An :class:`IdentityChainResult`.

    Raises:
      ValueError: ``clock_skew_seconds`` is not a whole number from 0 to 120,
        or an ``mldsa_keys`` entry is not an ML-DSA public key.
    """
    # A caller error, not a verdict: a skew outside 0..120 is refused outright.
    timefmt.check_clock_skew(clock_skew_seconds)
    pq = post_quantum_members(require_post_quantum, mldsa_keys)
    subject = (
        identity_credential.get("credentialSubject")
        if isinstance(identity_credential, dict)
        else None
    )
    agent = subject.get("id") if isinstance(subject, dict) else None
    agent_mldsa = pq["mldsaKeys"].get(agent) if isinstance(agent, str) else None
    action: Dict[str, Any] = {}
    # The last moment each status list the action was checked with still
    # counts: judged again before the mark and after the store answers.
    action_list_ends: Dict[str, int] = {}

    def verify_action() -> Dict[str, Any]:
        # The issuer must be the agent the chain names (checked in the core).
        # The pinned keys only find keys. A chain of grants the action carries
        # must start at trusted_root, never at a DID that is only pinned; an
        # action with no chain is the agent's own and needs none.
        verifier = Verifier(
            trusted_root=pinned_keys or None,
            allow_did_resolution=allow_did_resolution,
            clock_skew_seconds=clock_skew_seconds,
            replay_store=False,  # marked below, after the binding checks
        )
        outcome = verifier._check(
            action_credential,
            trusted_root=[trusted_root] if isinstance(trusted_root, str) else [],
            chain_outside_roots=False,
            require_pinned_did_key=False,
            list_ends=action_list_ends,
            require_post_quantum=pq["requirePostQuantum"],
            mldsa_public_key=agent_mldsa,
        )
        ok, passport = outcome
        verified = bool(ok) and passport is not None
        action["passport"] = passport if verified else None
        # The verifier's refusal, so the core can tell a chain that does not
        # start at the trusted root from a bad signature.
        return {
            "valid": verified,
            "issuer": passport.issuer if verified else None,
            "reason": None if verified else outcome.reason,
        }

    result = walk_chain(
        {
            "op": "verifyChain",
            "identity": identity_credential,
            "recognized": recognized_issuer_credential,
            "trustedRoot": root_of_trust_pin(trusted_root),
            "root": root_credential,
            "hasAction": action_credential is not None,
            "requiredAction": required_action,
            "clockSkewSeconds": clock_skew_seconds,
            **pq,
        },
        credentials={"recognized": recognized_issuer_credential, "identity": identity_credential},
        pinned_keys=pinned_keys,
        allow_did_resolution=allow_did_resolution,
        is_revoked=is_revoked,
        verify_action=verify_action,
    )
    if not result["ok"]:
        return IdentityChainResult(ok=False, reason=result["reason"])
    # The walk answers one question at a time, and each answer takes time: a
    # credential of the chain that ended meanwhile no longer counts, and
    # neither does one that ends while the store answers below.
    held = (
        ("recognized_issuer_", recognized_issuer_credential),
        ("identity_", identity_credential),
        ("root_", root_credential),
    )
    action_passport: Optional[CredentialPassport] = action.get("passport")
    replay_reason = _chain_ended(held, action_passport, action_list_ends, clock_skew_seconds)
    if replay_reason is None and action_passport is not None:
        replay_reason = remember_once(
            action_passport.raw_credential, replay_store, clock_skew_seconds=clock_skew_seconds
        ) or _chain_ended(held, action_passport, action_list_ends, clock_skew_seconds)
    if replay_reason is not None:
        return IdentityChainResult(ok=False, reason=replay_reason)
    return IdentityChainResult(
        ok=True,
        agent_did=result["agentDid"],
        issuer_did=result["issuerDid"],
        root_did=result["rootDid"],
        attributes=result["attributes"],
        action=action_passport,
    )


def _chain_ended(
    held: Tuple[Tuple[str, Optional[Dict[str, Any]]], ...],
    action: Optional[CredentialPassport],
    action_list_ends: Dict[str, int],
    clock_skew_seconds: int,
) -> Optional[str]:
    """Why the chain no longer counts now: a credential of ``held`` that
    ended (:func:`_trust_ended`), or ``action_proof_invalid`` (what checking
    the action now would say) once a status list the action was checked with
    has stopped counting. None while all of it still counts."""
    ended = _trust_ended(held, clock_skew_seconds)
    if ended is None and action is not None:
        if _status_refusal(action.raw_credential, action_list_ends, timefmt.resolve_now()):
            ended = "action_proof_invalid"
    return ended


def _trust_ended(
    held: Tuple[Tuple[str, Optional[Dict[str, Any]]], ...], clock_skew_seconds: int
) -> Optional[str]:
    """The core's refusal (``<prefix>expired``) for the first credential of
    ``held`` whose ``validUntil``, plus the clock skew, is past now, else
    None. The walk has read every one of them, so an unreadable time counts
    as ended."""
    now = timefmt.datetime_to_ns(timefmt.resolve_now())
    skew = timefmt.check_clock_skew(clock_skew_seconds) * 10**9
    for prefix, credential in held:
        if credential is None:
            continue
        try:
            ended = now - timefmt.parse_protocol_time_ns(credential["validUntil"]) > skew
        except (timefmt.ProtocolTimeError, KeyError, TypeError, ValueError):
            ended = True
        if ended:
            return prefix + "expired"
    return None


def walk_chain(
    request: Dict[str, Any],
    *,
    credentials: Dict[str, Any],
    pinned_keys: Optional[Dict[str, str]],
    allow_did_resolution: bool,
    is_revoked: Optional[Callable[[Dict[str, Any]], bool]],
    verify_action: Optional[Callable[[], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Walk a chain in the Rust core (``root_of_trust_rules``), answering
    what it asks, one question at a time, in the reference's order: an
    issuer's key (from the verifier's resolver), whether a credential is
    revoked (``is_revoked``), and the action credential's verdict. Returns
    the core's result object. Used for agent and robot identity chains."""
    import base64

    from vouch import _corecall
    from vouch.crypto.ed25519_check import raw_public_key

    request = dict(
        request,
        keys=[],
        checkRevoked=is_revoked is not None,
        revoked={},
    )
    # A credential with no canonical form (a NaN, an infinity, a lone
    # surrogate, a number out of range, nesting too deep) is handed over with
    # those values as null and named unreadable: its proof is malformed, as
    # the reference finds when it cannot canonicalize it.
    unreadable = []
    for member, slot in _CREDENTIAL_SLOTS:
        if member in request and request[member] is not None:
            copy, readable = _readable(request[member])
            if not readable:
                request[member] = copy
                unreadable.append(slot)
    # A required action with no JSON form is one no issuer holds, as the
    # reference's ``in`` finds it.
    if "requiredAction" in request and not _corecall.readable(request["requiredAction"]):
        request["requiredAction"] = None
        unreadable.append("requiredAction")
    if unreadable:
        request["unreadable"] = unreadable
    # Each question is asked once: two keys, two revocations, one action.
    for _ in range(16):
        # Answering one takes time, so the dates are read at the time now.
        request["now"] = _now_text()
        out = _corecall.call("root_of_trust_rules", request)
        if "result" in out:
            return out["result"]
        ask = out["ask"]
        if ask["kind"] == "key":
            key = _resolve_key(ask["did"], ask["vm"], pinned_keys, allow_did_resolution)
            raw = None if key is None else base64.b64encode(raw_public_key(key)).decode("ascii")
            request["keys"].append({"did": ask["did"], "vm": ask["vm"], "publicKey": raw})
        elif ask["kind"] == "revoked" and is_revoked is not None:
            which = ask["which"]
            request["revoked"][which] = bool(is_revoked(credentials[which]))
        elif ask["kind"] == "action" and verify_action is not None:
            request["action"] = verify_action()
        else:  # pragma: no cover - the core asks only what the request allows
            raise RuntimeError(f"unexpected root of trust question: {ask!r}")
    raise RuntimeError("the root of trust walk did not finish")  # pragma: no cover


def root_of_trust_pin(trusted_root: Any) -> Any:
    """The pinned root as the core reads it: text as given, a false value as
    no root, and any other value as a root no issuer can be (the reference
    compares it and never matches)."""
    if isinstance(trusted_root, str):
        # Text with a lone surrogate is no DID an issuer can name.
        return trusted_root if _is_text(trusted_root) else True
    if not trusted_root:
        return ""
    return True


def post_quantum_members(
    require_post_quantum: bool, mldsa_keys: Optional[Mapping[str, Union[bytes, str]]]
) -> Dict[str, Any]:
    """``requirePostQuantum`` and ``mldsaKeys`` of a chain walk: the
    requirement, and each pinned ML-DSA key as a "u" Multikey by DID.

    Raises:
      ValueError: ``require_post_quantum`` is not True or False, or a key is
        not an ML-DSA public key.
    """
    if require_post_quantum is not True and require_post_quantum is not False:
        raise ValueError("require_post_quantum is True or False")
    pinned: Dict[str, str] = {}
    for did, key in (mldsa_keys or {}).items():
        if not isinstance(did, str):
            raise ValueError("mldsa_keys is a map of DID to ML-DSA public key")
        if isinstance(key, str):
            algorithm, raw = multikey.decode(key)
            if multikey.mldsa_algorithm_of_length(len(raw)) != algorithm:
                raise ValueError(f"the key pinned for {did} is not an ML-DSA public key")
        elif isinstance(key, (bytes, bytearray)):
            raw = bytes(key)
        else:
            raise ValueError(f"the key pinned for {did} is not an ML-DSA public key")
        pinned[did] = multikey.encode_mldsa_public(raw)
    return {"requirePostQuantum": require_post_quantum, "mldsaKeys": pinned}


# The request members that carry a credential, and the slot the core names.
_CREDENTIAL_SLOTS = (
    ("identity", "identity"),
    ("authorityIdentity", "identity"),
    ("recognized", "recognized"),
    ("root", "root"),
    ("hardwareCredential", "hardwareCredential"),
)

# How deep the null copy of an unreadable credential keeps its values: the
# checks before its proof read only the top levels (type, issuer, proof).
_UNREADABLE_COPY_DEPTH = 64


def _readable(value: Any) -> Tuple[Any, bool]:
    """(value, True) when it has a canonical JSON form, else a copy with every
    value that has none (and every level past the first 64) as None, and
    False."""
    from vouch import _corecall
    from vouch.crypto import jcs

    try:
        jcs.canonicalize(value)
        return value, True
    except (_corecall.CoreError, TypeError, ValueError, UnicodeError, RecursionError):
        pass

    def clean(v: Any, depth: int) -> Any:
        if depth > _UNREADABLE_COPY_DEPTH:
            return None
        if isinstance(v, dict):
            return {
                k: clean(x, depth + 1) for k, x in v.items() if isinstance(k, str) and _is_text(k)
            }
        if isinstance(v, (list, tuple)):
            return [clean(x, depth + 1) for x in v]
        if isinstance(v, str):
            return v if _is_text(v) else None
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, int):
            return v if -(2**63) <= v < 2**64 else None
        if isinstance(v, float):
            return v if math.isfinite(v) else None
        return None

    return clean(value, 1), False


def _is_text(value: str) -> bool:
    """True when the string encodes as UTF-8 (no lone surrogate)."""
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _now_text() -> str:
    """The time now as a protocol time, to the microsecond."""
    u = datetime.now(timezone.utc)
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:{u.minute:02d}:"
        f"{u.second:02d}.{u.microsecond:06d}Z"
    )


# ---------------------------------------------------------------------------
# Portable identity bundle
# ---------------------------------------------------------------------------


def build_identity_bundle(
    *,
    identity: Dict[str, Any],
    recognition: Dict[str, Any],
    action: Optional[Dict[str, Any]] = None,
    root: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Package a verifiable identity into one portable bundle.

    A bundle staples the pieces a verifier needs together so an operator can
    hand off a single file. The receiver pins a root DID and calls
    :func:`verify_bundle`, with no central lookup and no network for
    ``did:key`` identities.

    Args:
      identity: The authority-issued agent identity credential.
      recognition: The recognized-issuer credential that proves the identity's
        issuer is recognized by a root. Required so the bundle is verifiable.
      action: Optional agent action credential to carry alongside the identity.
      root: Optional Root of Trust credential, so the bundle is self-describing
        about the anchor it chains to.

    Returns:
      A JSON-serializable bundle dict. Optional keys are omitted when None.
    """
    bundle: Dict[str, Any] = {
        "type": IDENTITY_BUNDLE_TYPE,
        "vouchVersion": "1.0",
        "identity": identity,
        "recognizedIssuer": recognition,
    }
    if action is not None:
        bundle["action"] = action
    if root is not None:
        bundle["root"] = root
    return bundle


def verify_bundle(
    bundle: Dict[str, Any],
    *,
    trusted_root: str,
    required_action: str = ACTION_ISSUE_AGENT_IDENTITY,
    allow_did_resolution: bool = False,
    clock_skew_seconds: int = 30,
    is_revoked: Optional[Callable[[Dict[str, Any]], bool]] = None,
    pinned_keys: Optional[Dict[str, str]] = None,
    require_post_quantum: bool = True,
    mldsa_keys: Optional[Mapping[str, Union[bytes, str]]] = None,
) -> IdentityChainResult:
    """Verify a portable identity bundle against a pinned root.

    Reads the credentials out of the bundle and delegates to
    :func:`verify_identity_chain`, so verifying a bundle verifies the agent
    identity against the pinned root as well as any bundled action. A malformed
    bundle returns a clean rejection with reason ``bad_bundle``.

    Args:
      bundle: A bundle produced by :func:`build_identity_bundle`.
      trusted_root: The root DID the verifier pins as its trust anchor.
      required_action: Action the issuer must be recognized for. Defaults to
        ``issueAgentIdentity``.
      allow_did_resolution: Allow network ``did:web`` resolution. Defaults False.
      pinned_keys: Optional map of DID -> public JWK JSON: the keys you
        already hold, as in :func:`verify_identity_chain`.
      clock_skew_seconds: Allowed clock drift for temporal checks.
      is_revoked: Optional callable that returns True if a credential is revoked.
      require_post_quantum: Require the ML-DSA proof on every credential (the
        default), as in :func:`verify_identity_chain`.
      mldsa_keys: The pinned ML-DSA key of each issuer, by DID, as in
        :func:`verify_identity_chain`.

    Returns:
      An :class:`IdentityChainResult`.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != IDENTITY_BUNDLE_TYPE:
        return IdentityChainResult(ok=False, reason="bad_bundle")

    identity = bundle.get("identity")
    recognition = bundle.get("recognizedIssuer")
    if not isinstance(identity, dict) or not isinstance(recognition, dict):
        return IdentityChainResult(ok=False, reason="bad_bundle")

    action = bundle.get("action")
    if action is not None and not isinstance(action, dict):
        return IdentityChainResult(ok=False, reason="bad_bundle")
    root = bundle.get("root")
    if root is not None and not isinstance(root, dict):
        return IdentityChainResult(ok=False, reason="bad_bundle")

    return verify_identity_chain(
        identity,
        recognition,
        trusted_root=trusted_root,
        action_credential=action,
        root_credential=root,
        required_action=required_action,
        allow_did_resolution=allow_did_resolution,
        pinned_keys=pinned_keys,
        clock_skew_seconds=clock_skew_seconds,
        is_revoked=is_revoked,
        require_post_quantum=require_post_quantum,
        mldsa_keys=mldsa_keys,
    )


def register_recognized_issuer(registry: Any, recognized_issuer_credential: Dict[str, Any]) -> str:
    """Consume a recognized-issuer credential into a Vouch Shield TrustRegistry.

    The caller should verify the credential first (via
    :func:`verify_identity_chain` or :func:`_verify_trust_credential`). This
    adds the recognized issuer DID to the registry's trusted set and returns it.
    """
    subject = recognized_issuer_credential.get("credentialSubject") or {}
    issuer_did = subject.get("id")
    if not issuer_did:
        raise ValueError("recognized-issuer credential has no subject id")
    registry.trust(issuer_did)
    return issuer_did


# ---------------------------------------------------------------------------
# Module-private helpers
# ---------------------------------------------------------------------------


def _build(
    kind: str,
    *,
    issuer_did: str,
    valid_seconds: Any,
    valid_from: Optional[datetime],
    credential_id: Optional[str],
    credential_status: Optional[Dict[str, Any]] = None,
    **fields: Any,
) -> Dict[str, Any]:
    """The unsigned trust credential of ``kind``, built in the Rust core
    (``root_of_trust_rules`` build): the envelope, the subject, the window,
    the checks of its inputs."""
    from vouch import _corecall

    request: Dict[str, Any] = {
        "op": "build",
        "kind": kind,
        "issuerDid": issuer_did,
        "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "validFrom": _iso(valid_from or datetime.now(timezone.utc)),
        "validSeconds": valid_seconds,
        "credentialStatus": credential_status,
    }
    request.update({k: v for k, v in fields.items() if v is not None})
    if valid_seconds is None and kind == "robotIdentity":
        # The robot builder's "no lifetime given": the identity default.
        del request["validSeconds"]
    if isinstance(valid_seconds, bool) or (
        valid_seconds is not None and not isinstance(valid_seconds, int)
    ):
        request["validSeconds"] = 0  # refused with the reference's text
    try:
        return _corecall.call("root_of_trust_rules", request)["credential"]
    except _corecall.CoreError as exc:
        raise ValueError(_corecall.message(exc)) from None


def _sign(
    signer: Signer,
    credential: Dict[str, Any],
    *,
    created: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Sign a trust credential with ``signer``: two proofs, Ed25519
    (eddsa-jcs-2022) and ML-DSA, or with ``post_quantum=False`` the Ed25519
    proof alone.

    The Ed25519 proof works with in-process signers (raw Ed25519 key) and
    backend signers (a sign-callback whose key lives outside the process). The
    ML-DSA proof needs the keys in this process. ``created`` overrides the
    proof timestamp, which is used to produce reproducible test vectors.

    Raises:
      ValueError: ``post_quantum`` is not True or False; or it is True and the
        signer holds no ML-DSA key, or its key is held elsewhere. The message
        says to add a key or sign with post_quantum=False.
    """
    if post_quantum is not True and post_quantum is not False:
        raise ValueError("post_quantum is True or False")
    if post_quantum:
        if getattr(signer, "_raw_priv", None) is None:
            if getattr(signer, "_sign_func", None) is not None:
                raise ValueError(
                    f"the key of {signer.did} is held elsewhere, so this identity signs with "
                    "the Ed25519 key alone: sign with post_quantum=False"
                )
            raise ValueError("signer cannot sign: no private key or sign callback available")
        signer._ensure_mldsa_keypair()  # no key: says how to add one, or to opt out
        return data_integrity_hybrid.sign_proof_set(
            credential,
            ed25519_private_key=signer._raw_priv,
            ed25519_verification_method=signer.verification_method_id(),
            mldsa_secret_key=signer._mldsa_secret,
            mldsa_verification_method=signer.mldsa_verification_method_id(),
            created=created,
        )
    if getattr(signer, "_raw_priv", None) is not None:
        key = signer._raw_priv
    elif getattr(signer, "_sign_func", None) is not None:
        key = signer._sign_func
    else:
        raise ValueError("signer cannot sign: no private key or sign callback available")
    credential = dict(credential)
    credential["proof"] = data_integrity.build_proof(
        credential, key, signer.verification_method_id(), created=created
    )
    return credential


def _resolve_key(
    did: str,
    vm_id: Optional[str],
    pinned_keys: Optional[Dict[str, str]],
    allow_did_resolution: bool,
):
    """Resolve an issuer's Ed25519 public key, reusing the Verifier's resolver.

    ``did:key`` resolves offline from the identifier; ``did:web`` needs
    ``allow_did_resolution``; pinned keys come from ``pinned_keys``.
    """
    verifier = Verifier(
        trusted_root=pinned_keys or None,
        allow_did_resolution=allow_did_resolution,
    )
    return verifier._resolve_credential_public_key(did, vm_id)


def _issuer_of(credential: Dict[str, Any]) -> Optional[str]:
    """Return the issuer DID, tolerating the list form used by multi-issuer VCs."""
    issuer = credential.get("issuer")
    if isinstance(issuer, list):
        return issuer[0] if issuer else None
    return issuer if isinstance(issuer, str) else None


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]
