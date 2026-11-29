"""
Flat delegation chains: grant digests, grant chains, and the rule that binds
every grant to the grant above it.

A grant made by a delegatee (a sub-grant) does not copy the chain above it.
It names its direct parent grant by digest instead, in
``credentialSubject.parentGrantDigest``. The delegatee of a sub-grant is handed
a grant chain: a JSON list of grants, root first. A credential signed under a
grant chain carries one delegation link per grant (``delegationChain``), so its
size grows by one grant per hop and its JSON nesting depth stays the same.

The rules, the same in every language:

* ``grant_digest(g)`` is ``"u"`` followed by the base64url (no padding)
  encoding of the bytes ``0x12 0x20`` and the SHA-256 of the JCS form of the
  whole grant, proof included. That is a multibase, multihash SHA-256 value,
  the shape of VC 2.0 ``digestMultibase``. Digests compare as exact strings.
* Binding (checked by verifiers for every embedded chain, and by signers before
  they sign): the first link's grant is a root grant (no digest, no embedded
  chain). Every later link's grant either carries the digest of the grant
  before it, or (the older nested form) embeds a chain that is JCS-equal to the
  links before it in the credential.

Every rule lives here, and the signer, the verifiers and the fleet check call
into this module, so they agree by construction.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .jcs import canonicalize

#: The reason a grant in a chain is not bound to the grant before it.
REASON_PARENT_MISMATCH = "delegation_parent_mismatch"
#: The reason a binding field is present but malformed, or cannot be hashed.
REASON_MALFORMED = "malformed_delegation"

#: The credentialSubject field where a sub-grant names its direct parent grant.
PARENT_GRANT_DIGEST = "parentGrantDigest"

#: The refusal when a single grant that names a parent grant is passed alone.
NAMES_PARENT_GRANT = (
    "this grant names a parent grant; pass the whole grant chain (a list, root first)"
)

# The multihash prefix of a SHA-256 digest: code 0x12, length 0x20 (32 bytes).
_MULTIHASH_SHA2_256 = b"\x12\x20"

#: A parent for signing: one grant, or a grant chain (a list of grants, root first).
ParentCredential = Union[Dict[str, Any], Sequence[Dict[str, Any]]]


class GrantDigestError(ValueError):
    """A grant cannot be put in JCS form (it is not plain JSON: a NaN or
    infinite number, a lone surrogate, or a type JSON cannot carry), so it has
    no digest. Verifiers report it as ``malformed_delegation``."""


def _jcs(value: Any) -> bytes:
    """The JCS bytes of ``value``, or GrantDigestError when it has none."""
    try:
        return canonicalize(value)
    except (TypeError, ValueError, RecursionError) as e:
        raise GrantDigestError(f"not plain JSON: {str(e)[:120]}") from e


def grant_digest(grant: Dict[str, Any]) -> str:
    """The digest of a grant, the value a sub-grant puts in
    ``credentialSubject.parentGrantDigest``.

    ``"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant)))``, over the
    whole grant object, its proof (or proof set) included.

    Args:
      grant: the signed grant, as a dict.

    Returns:
      The digest string: "u" and 46 base64url characters, for example
        ``"uEiCJcGBDXiN3XLgg5yQXBbX0UV019vMoX1n9_Ttuka1VAQ"``.

    Raises:
      GrantDigestError: the grant is not a JSON object, or it is not plain
        JSON, so it has no JCS form.
    """
    if not isinstance(grant, dict):
        raise GrantDigestError("a grant must be a JSON object")
    digest = _MULTIHASH_SHA2_256 + hashlib.sha256(_jcs(grant)).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _subject_of(grant: Dict[str, Any]) -> Dict[str, Any]:
    subject = grant.get("credentialSubject")
    return subject if isinstance(subject, dict) else {}


def _binding_failure(chain: Sequence[Any]) -> Optional[Tuple[int, str]]:
    """(index of the link, reason) for the first link whose grant is not bound
    to the grant before it, or None. Links are checked in order; for each one:
    the binding fields' types, then both bindings at once, then the binding."""
    for i, link in enumerate(chain):
        grant = link.get("parentCredential") if isinstance(link, dict) else None
        if not isinstance(grant, dict):
            return i, REASON_MALFORMED
        subject = _subject_of(grant)
        # A present null, number or object is malformed, never absent (D29).
        has_digest = PARENT_GRANT_DIGEST in subject
        if has_digest and not isinstance(subject[PARENT_GRANT_DIGEST], str):
            return i, REASON_MALFORMED
        if "delegationChain" in subject and not isinstance(subject["delegationChain"], list):
            return i, REASON_MALFORMED
        embedded = subject.get("delegationChain") or []
        if has_digest and embedded:
            return i, REASON_MALFORMED
        if i == 0:
            # The first grant is a root grant: it names no grant above it.
            if has_digest or embedded:
                return i, REASON_PARENT_MISMATCH
            continue
        try:
            if has_digest:
                bound = subject[PARENT_GRANT_DIGEST] == grant_digest(
                    chain[i - 1]["parentCredential"]
                )
            elif embedded:
                # The older nested form: the grant's own copy of the chain
                # above it must be exactly the links before it.
                bound = _jcs(embedded) == _jcs(list(chain[:i]))
            else:
                bound = False
        except GrantDigestError:
            return i, REASON_MALFORMED
        if not bound:
            return i, REASON_PARENT_MISMATCH
    return None


def chain_binding_problem(chain: Sequence[Any]) -> Optional[str]:
    """The binding rule for an embedded delegation chain: None when every
    link's grant is bound to the grant before it, otherwise the reason.

    For each link, in order (first failure wins):

      - ``parentGrantDigest`` present but not a string, or
        ``delegationChain`` present but not a list       -> malformed_delegation
      - the grant carries a digest and a non-empty
        embedded chain                                    -> malformed_delegation
      - first link: the grant carries a digest or a
        non-empty embedded chain (not a root grant)       -> delegation_parent_mismatch
      - later links: the digest is the digest of the
        previous link's grant, or the embedded chain is
        JCS-equal to the links before this one; neither   -> delegation_parent_mismatch
      - a grant or the chain has no JCS form              -> malformed_delegation

    Verifiers run it at the end of the pre-filter, before any key is resolved,
    and only when every link's ``parentCredential`` is an object. A link
    without one is malformed here.

    Args:
      chain: the delegation links, root first.
    """
    failure = _binding_failure(chain)
    return None if failure is None else failure[1]


def presented_chain_problem(credentials: Sequence[Any]) -> Optional[Tuple[int, str]]:
    """The binding rule for credentials presented one by one, root first (a
    fleet chain): (index, reason) for the first credential that breaks it, or
    None.

      - credential 0 carries a ``parentGrantDigest``        -> delegation_parent_mismatch
      - credential i >= 1 carries one that is not the digest
        of credential i-1                                  -> delegation_parent_mismatch
      - a ``parentGrantDigest`` that is not a string, or a
        credential with no JCS form                        -> malformed_delegation

    A credential without a digest is read as before (its place in the chain
    is checked by the issuer and delegatee walk).

    Args:
      credentials: the presented credentials, root grant first.
    """
    for i, cred in enumerate(credentials):
        if not isinstance(cred, dict):
            continue
        subject = _subject_of(cred)
        if PARENT_GRANT_DIGEST not in subject:
            continue
        digest = subject[PARENT_GRANT_DIGEST]
        if not isinstance(digest, str):
            return i, REASON_MALFORMED
        if i == 0:
            return i, REASON_PARENT_MISMATCH
        previous = credentials[i - 1]
        try:
            bound = isinstance(previous, dict) and digest == grant_digest(previous)
        except GrantDigestError:
            return i, REASON_MALFORMED
        if not bound:
            return i, REASON_PARENT_MISMATCH
    return None


# ---------------------------------------------------------------------------
# Grant chains (the signing side)
# ---------------------------------------------------------------------------


def _embedded_chain(grant: Dict[str, Any]) -> List[Any]:
    chain = _subject_of(grant).get("delegationChain")
    return chain if isinstance(chain, list) else []


def is_grant_intent(intent: Any) -> bool:
    """True when an intent names a delegatee (a non-empty string), so what is
    signed with it is a grant."""
    delegatee = intent.get("delegatee") if isinstance(intent, dict) else None
    return isinstance(delegatee, str) and bool(delegatee)


def parent_grants(parent: ParentCredential) -> List[Dict[str, Any]]:
    """The grants a parent stands for, root first.

    A grant chain (a list) is taken as it is. A single grant is a root grant,
    or an older grant that embeds the chain above it, whose embedded grants
    come first. A single grant that names a parent grant by digest is refused,
    because the grants above it are missing.

    Raises:
      ValueError: the parent is an empty list, holds something other than
        grants, names a parent grant without its ancestors, or embeds a chain
        that is not a list of links carrying grants.
      TypeError: the parent is neither a dict nor a list.
    """
    if isinstance(parent, dict):
        subject = _subject_of(parent)
        if PARENT_GRANT_DIGEST in subject:
            raise ValueError(NAMES_PARENT_GRANT)
        if "delegationChain" in subject and not isinstance(subject["delegationChain"], list):
            raise ValueError("Delegation refused: the parent grant's delegationChain is not a list")
        grants: List[Dict[str, Any]] = []
        for link in _embedded_chain(parent):
            grant = link.get("parentCredential") if isinstance(link, dict) else None
            if not isinstance(grant, dict):
                raise ValueError(
                    "Delegation refused: a link in the parent grant's delegationChain "
                    "carries no signed grant"
                )
            grants.append(grant)
        return grants + [parent]
    if isinstance(parent, (list, tuple)):
        if not parent:
            raise ValueError("Delegation refused: the grant chain is empty")
        if not all(isinstance(g, dict) for g in parent):
            raise ValueError("Delegation refused: every grant in the grant chain must be an object")
        return list(parent)
    raise TypeError(
        "parent_credential must be a grant (a dict) or a grant chain (a list of grants, root first)"
    )


def _intent_of(grant: Dict[str, Any]) -> Dict[str, Any]:
    intent = _subject_of(grant).get("intent")
    if not isinstance(intent, dict):
        raise ValueError("Delegation refused: the parent grant carries no intent object")
    return intent


def _link(grant: Dict[str, Any], intent: Dict[str, Any]) -> Dict[str, Any]:
    """The delegation link for one grant (Specification 9.2), in the shape
    every verifier reads: the intent is the one signed at the next step."""
    from .signer import _parent_proof_binding_value

    return {
        "issuer": grant.get("issuer", ""),
        "subject": _intent_of(grant).get("delegatee"),
        "intent": intent,
        "validFrom": grant.get("validFrom"),
        "validUntil": grant.get("validUntil"),
        "parentProofValue": _parent_proof_binding_value(grant)[:64],
        "parentCredential": grant,
    }


def chain_links(grants: Sequence[Dict[str, Any]], intent: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The delegation links for a credential signed under ``grants`` (root
    first) with ``intent``: one link per grant. Link j's intent is the intent
    of grant j+1, and the last link's is ``intent``.

    When a grant embeds the chain above it (the older nested form), the links
    before it are copied from it verbatim, so they stay JCS-equal to what that
    grant signed.

    Raises:
      ValueError: a grant carries no intent object, or the grants before an
        older nested grant are not the ones it embeds.
    """
    grants = list(grants)
    links: List[Dict[str, Any]] = []
    start = 0
    for j in range(len(grants) - 1, -1, -1):
        embedded = _embedded_chain(grants[j])
        if not embedded:
            continue
        same = len(embedded) == j and all(
            isinstance(link, dict)
            and isinstance(link.get("parentCredential"), dict)
            and _jcs(link["parentCredential"]) == _jcs(grants[i])
            for i, link in enumerate(embedded)
        )
        if not same:
            raise ValueError(
                f"Delegation refused: grant {j + 1} of the grant chain embeds a chain "
                "that is not the grants before it"
            )
        links = list(embedded)
        start = j
        break
    for j in range(start, len(grants)):
        step_intent = _intent_of(grants[j + 1]) if j + 1 < len(grants) else intent
        links.append(_link(grants[j], step_intent))
    return links


def _issuer(grant: Dict[str, Any]) -> Any:
    issuer = grant.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer


def check_grant_chain(
    grants: Sequence[Dict[str, Any]], intent: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Check a grant chain from its link fields and build the links for
    ``intent`` signed under it (see :func:`chain_links`).

    Each grant is a signed credential with an intent, each grant's delegatee
    is the next grant's issuer, and every grant is bound to the grant before it
    (:func:`chain_binding_problem`). Who the last delegatee is, and whether
    ``intent`` stays inside the chain, are the signer's checks.

    Raises:
      ValueError: the first rule the chain breaks.
    """
    grants = list(grants)
    for grant in grants:
        _intent_of(grant)
        if not grant.get("issuer") or not isinstance(grant.get("proof"), (dict, list)):
            raise ValueError("Delegation refused: the parent grant is not a signed credential")
    for j in range(len(grants) - 1):
        delegatee = _intent_of(grants[j]).get("delegatee")
        if not isinstance(delegatee, str) or not delegatee:
            raise ValueError(
                f"Delegation refused: grant {j + 1} of the grant chain names no delegatee"
            )
        if delegatee != _issuer(grants[j + 1]):
            raise ValueError(
                f"Delegation refused: grant {j + 1} of the grant chain names delegatee "
                f"{delegatee!r}, but grant {j + 2} is issued by {_issuer(grants[j + 1])!r}"
            )
    links = chain_links(grants, intent)
    failure = _binding_failure(links)
    if failure is not None:
        index, reason = failure
        raise ValueError(
            f"Delegation refused: grant {index + 1} of the grant chain is not bound to the "
            f"grant before it ({reason})"
        )
    return links


def chain_capability(
    grants: Sequence[Dict[str, Any]], *, include_time: bool = True
) -> Dict[str, Any]:
    """The effective capability at the end of a grant chain: the last grant's
    view, with every dimension it omits inherited from the grants above it
    (the same fold :func:`vouch.attenuation.effective_capability` does over an
    embedded chain)."""
    from .attenuation import capability_view, inherit

    effective: Optional[Dict[str, Any]] = None
    for grant in grants:
        view = capability_view(grant, include_time=include_time)
        effective = view if effective is None else inherit(effective, view)
    if effective is None:
        raise ValueError("Delegation refused: the grant chain is empty")
    return effective


def grant_chain(parent: ParentCredential, grant: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The grant chain to hand the delegatee of ``grant``: the grants above
    it, root first, then ``grant`` itself.

    ``parent`` is what ``grant`` was signed under: a root grant, an older grant
    that embeds its chain, or a grant chain. The delegatee passes the result
    as ``parent_credential=`` when it signs::

        sub = agent.delegate(action="read", target="calendar", resource=url,
                             to=helper_did, parent_credential=my_grants)
        handoff = vouch.grant_chain(my_grants, sub)

    Raises:
      ValueError: ``grant`` names no delegatee, is not issued by the
        delegatee of the last parent grant, or is not bound to it, or the
        chain itself breaks a rule of :func:`check_grant_chain`.
    """
    grants = parent_grants(parent)
    if not isinstance(grant, dict):
        raise TypeError("grant must be a signed grant (a dict)")
    if not is_grant_intent(_intent_of(grant)):
        raise ValueError("this credential names no delegatee, so nobody can sign under it")
    check_grant_chain(grants + [grant], _intent_of(grant))
    return grants + [grant]


__all__ = [
    "REASON_PARENT_MISMATCH",
    "REASON_MALFORMED",
    "PARENT_GRANT_DIGEST",
    "NAMES_PARENT_GRANT",
    "GrantDigestError",
    "grant_digest",
    "grant_chain",
    "chain_binding_problem",
    "presented_chain_problem",
    "chain_links",
    "check_grant_chain",
    "chain_capability",
    "parent_grants",
    "is_grant_intent",
]
