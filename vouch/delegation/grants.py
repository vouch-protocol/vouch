"""
Flat delegation chains: grant digests, grant chains, and the rule that binds
every grant to the grant above it.

The package attribute ``vouch.delegation.grants`` is the ``grant_chain`` function, so
name the functions here as ``<name>`` in the ``vouch.delegation.grants`` module and
import them with ``from vouch.delegation.grants import <name>``.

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
* Binding fields: a ``parentGrantDigest`` that is present must be a string, a
  ``delegationChain`` that is present must be a list, and one credential never
  carries a digest together with a non-empty ``delegationChain``. Anything else
  is ``malformed_delegation``. This holds for every grant in a chain, for every
  credential in a fleet chain, and for the credential being verified itself.
* Binding (checked by verifiers for every embedded chain, and by signers before
  they sign): the first link's grant is a root grant (no digest, no embedded
  chain). Every later link's grant either carries the digest of the grant
  before it, or (the older nested form) embeds a chain that is JCS-equal to the
  links before it in the credential.
* Fleet chains (credentials presented one by one, root first): credential 0
  names no parent. A later credential with a digest carries the digest of the
  credential before it; one with a non-empty ``delegationChain`` ends that
  chain with a link whose grant is JCS-equal to the credential before it.
* Signing: before a signer signs under a grant chain it checks the chain from
  its link fields: every grant signed and issued by a DID, each delegatee the
  next grant's issuer, every grant bound to the one before it, no grant
  broader than the one before it (time included), and every link copied from
  an older nested grant naming that grant's issuer and delegatee.

Every rule lives here, and the signer, the verifiers and the fleet check call
into this module, so they agree by construction.
"""

from __future__ import annotations

import base64
import copy
import hashlib
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from vouch.crypto.jcs import canonicalize

#: The reason a grant in a chain is not bound to the grant before it.
REASON_PARENT_MISMATCH = "delegation_parent_mismatch"
#: The reason a binding field is present but malformed, or cannot be hashed.
REASON_MALFORMED = "malformed_delegation"
# A chain that goes on past a replica grant (`vouch.delegation.replica`): a replica
# cannot hand its authority on.
REASON_REPLICA_CHAIN_TOO_LONG = "replica_chain_too_long"
# The intent field that marks a replica grant.
REPLICA_OF = "replicaOf"

#: The credentialSubject field where a sub-grant names its direct parent grant.
PARENT_GRANT_DIGEST = "parentGrantDigest"

#: The refusal when a single grant that names a parent grant is passed alone.
NAMES_PARENT_GRANT = (
    "this grant names a parent grant; pass the whole grant chain (a list, root first)"
)

#: The line `vouch verify` and the MCP verify tool add for a credential that
#: carries a parentGrantDigest, an empty string included (it verifies alone;
#: its chain is checked apart).
SUB_GRANT_NOTE = "This is a sub-grant: verify it with its grant chain."

#: The line `vouch verify` and the MCP verify tool add when they are handed a
#: JSON list (such as a grant chain) instead of one credential.
JSON_LIST_HINT = (
    "This is a JSON list, such as a grant chain. Pass one grant or one credential "
    "instead: a grant chain is checked when you run `vouch verify` on a credential "
    "signed under it."
)

#: The refusal when a signer is handed a parent grant that has no JCS form
#: (a NaN or infinite number, a lone surrogate, or a type JSON cannot carry).
PARENT_NOT_PLAIN_JSON = (
    "Delegation refused: the parent grant is not plain JSON, so it has no digest"
)

# The multihash prefix of a SHA-256 digest: code 0x12, length 0x20 (32 bytes).
_MULTIHASH_SHA2_256 = b"\x12\x20"

#: A parent for signing: one grant, or a grant chain (a list of grants, root first).
ParentCredential = Union[Dict[str, Any], Sequence[Dict[str, Any]]]


class GrantDigestError(ValueError):
    """A grant cannot be put in JCS form (it is not plain JSON: a NaN or
    infinite number, a lone surrogate, or a type JSON cannot carry), so it has
    no digest. Verifiers report it as ``malformed_delegation``.

    The message names the kind of error only (for example
    ``"not plain JSON (ValueError)"``), never any part of the value."""


def _jcs(value: Any) -> bytes:
    """The JCS bytes of ``value``, or GrantDigestError when it has none."""
    try:
        return canonicalize(value)
    except (TypeError, ValueError, RecursionError) as e:
        # Not chained: the JCS error's message can carry part of the value.
        raise GrantDigestError(f"not plain JSON ({type(e).__name__})") from None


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


def _subject_of(grant: Any) -> Dict[str, Any]:
    """The grant's ``credentialSubject``; ``{}`` when the grant is not an
    object or its subject is not one."""
    subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
    return subject if isinstance(subject, dict) else {}


def binding_fields_problem(subject: Any) -> Optional[str]:
    """The shape of a credential's own binding fields, read from its
    ``credentialSubject``: None when they are well formed, otherwise
    ``malformed_delegation``.

      - ``parentGrantDigest`` present and not a string     -> malformed_delegation
      - ``delegationChain`` present and not a list         -> malformed_delegation
      - a digest together with a non-empty
        ``delegationChain``                                -> malformed_delegation

    A present null, number or object is malformed, never absent (D29). An
    empty ``delegationChain`` is no chain. The verifiers apply this to the
    credential they verify (its shape check), to every grant in an embedded
    chain and to every credential in a fleet chain.

    Args:
      subject: the credential's ``credentialSubject``; anything that is not
        an object carries no binding fields.
    """
    if not isinstance(subject, dict):
        return None
    has_digest = PARENT_GRANT_DIGEST in subject
    if has_digest and not isinstance(subject[PARENT_GRANT_DIGEST], str):
        return REASON_MALFORMED
    if "delegationChain" in subject and not isinstance(subject["delegationChain"], list):
        return REASON_MALFORMED
    if has_digest and subject.get("delegationChain"):
        return REASON_MALFORMED
    return None


def _binding_failure(chain: Sequence[Any]) -> Optional[Tuple[int, str]]:
    """(index of the link, reason) for the first link whose grant is not bound
    to the grant before it, or None. Links are checked in order; for each one:
    the binding fields' shape (:func:`binding_fields_problem`), then the
    binding."""
    for i, link in enumerate(chain):
        grant = link.get("parentCredential") if isinstance(link, dict) else None
        if not isinstance(grant, dict):
            return i, REASON_MALFORMED
        subject = _subject_of(grant)
        malformed = binding_fields_problem(subject)
        if malformed is not None:
            return i, malformed
        has_digest = PARENT_GRANT_DIGEST in subject
        embedded = subject.get("delegationChain") or []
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

      - the link carries no grant object                  -> malformed_delegation
      - ``parentGrantDigest`` present but not a string, or
        ``delegationChain`` present but not a list       -> malformed_delegation
      - the grant carries a digest and a non-empty
        embedded chain (:func:`binding_fields_problem`)   -> malformed_delegation
      - first link: the grant carries a digest or a
        non-empty embedded chain (not a root grant)       -> delegation_parent_mismatch
      - later links: the digest is the digest of the
        previous link's grant, or the embedded chain is
        JCS-equal to the links before this one; neither   -> delegation_parent_mismatch
      - a grant or the chain has no JCS form              -> malformed_delegation

    Then, once every link is bound: a replica grant (its intent carries
    ``replicaOf``) anywhere but in the last link    -> replica_chain_too_long
    (a replica cannot hand its authority on).

    Verifiers run it at the end of the pre-filter, before any key is resolved,
    and only when every link's ``parentCredential`` is an object. A link
    without one is malformed here.

    Args:
      chain: the delegation links, root first.
    """
    failure = _binding_failure(chain) or _replica_failure(chain)
    return None if failure is None else failure[1]


def is_replica_grant(grant: Any) -> bool:
    """True when a grant's intent marks it as a replica grant (``replicaOf``)."""
    intent = _subject_of(grant).get("intent") if isinstance(grant, dict) else None
    return isinstance(intent, dict) and REPLICA_OF in intent


def _replica_failure(chain: Sequence[Any]) -> Optional[Tuple[int, str]]:
    """(index, replica_chain_too_long) for the first link before the last
    whose grant is a replica grant, or None."""
    links = list(chain)
    for i, link in enumerate(links[:-1]):
        grant = link.get("parentCredential") if isinstance(link, dict) else None
        if is_replica_grant(grant):
            return i, REASON_REPLICA_CHAIN_TOO_LONG
    return None


def presented_chain_problem(credentials: Iterable[Any]) -> Optional[Tuple[int, str]]:
    """The binding rule for credentials presented one by one, root first (a
    fleet chain): (index, reason) for the first credential that breaks it, or
    None. Any iterable works (it is read into a list first), a one-pass
    iterator included.

    For each credential, in order (first failure wins):

      - the credential is not an object                    -> malformed_delegation
        (the fleet verifier refuses it before this runs:
        "credential {i} is not a JSON object")
      - ``parentGrantDigest`` present and not a string,
        ``delegationChain`` present and not a list, or a
        digest together with a non-empty
        ``delegationChain``                                -> malformed_delegation
      - credential 0 carries a digest or a non-empty
        ``delegationChain`` (it is not a root grant)        -> delegation_parent_mismatch
      - credential i >= 1 carries a digest that is not the
        digest of credential i-1                           -> delegation_parent_mismatch
      - credential i >= 1 carries a non-empty
        ``delegationChain`` (an older nested sub-grant, or
        a credential that embeds its chain) whose last
        link's ``parentCredential`` is not an object
        JCS-equal to credential i-1                        -> delegation_parent_mismatch
      - a credential, or that last link's grant, has no
        JCS form                                           -> malformed_delegation

    A credential with neither binding is read as before (its place in the
    chain is checked by the issuer and delegatee walk).

    Args:
      credentials: the presented credentials, root grant first.
    """
    # Read once: credential i is compared with credential i-1.
    credentials = list(credentials)
    for i, cred in enumerate(credentials):
        if not isinstance(cred, dict):
            return i, REASON_MALFORMED
        subject = _subject_of(cred)
        malformed = binding_fields_problem(subject)
        if malformed is not None:
            return i, malformed
        has_digest = PARENT_GRANT_DIGEST in subject
        embedded = subject.get("delegationChain") or []
        if i == 0:
            # The first credential is a root grant: it names nothing above it.
            if has_digest or embedded:
                return i, REASON_PARENT_MISMATCH
            continue
        if not has_digest and not embedded:
            continue
        previous = credentials[i - 1]
        try:
            if has_digest:
                bound = subject[PARENT_GRANT_DIGEST] == grant_digest(previous)
            else:
                # The older nested form, or a credential that embeds its
                # chain: the chain it carries ends at the credential before it.
                last = embedded[-1]
                last_grant = last.get("parentCredential") if isinstance(last, dict) else None
                bound = isinstance(last_grant, dict) and _jcs(last_grant) == _jcs(previous)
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


def _intent_of(grant: Any) -> Dict[str, Any]:
    """The grant's intent object. A grant that is not an object, or whose
    subject carries no intent object, is refused with the same text."""
    intent = _subject_of(grant).get("intent")
    if not isinstance(intent, dict):
        raise ValueError("Delegation refused: the parent grant carries no intent object")
    return intent


def _issuer(grant: Any) -> Any:
    """The grant's issuer: the string, or the ``id`` of an issuer object."""
    issuer = grant.get("issuer") if isinstance(grant, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer


def _link(grant: Dict[str, Any], intent: Dict[str, Any]) -> Dict[str, Any]:
    """The delegation link for one grant (Specification 9.2), in the shape
    every verifier reads: the intent is the one signed at the next step.

    The link's issuer is the grant's issuer as a string (the ``id`` of an
    issuer object). The intent and the grant are deep copies, so the link
    shares nothing with the caller's objects."""
    from vouch.signer import _parent_proof_binding_value

    issuer = _issuer(grant)
    return {
        "issuer": issuer if isinstance(issuer, str) else "",
        "subject": _intent_of(grant).get("delegatee"),
        "intent": copy.deepcopy(intent),
        "validFrom": grant.get("validFrom"),
        "validUntil": grant.get("validUntil"),
        "parentProofValue": _parent_proof_binding_value(grant)[:64],
        "parentCredential": copy.deepcopy(grant),
    }


def chain_links(grants: Sequence[Dict[str, Any]], intent: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The delegation links for a credential signed under ``grants`` (root
    first) with ``intent``: one link per grant. Link j's intent is the intent
    of grant j+1, and the last link's is ``intent``.

    When a grant embeds the chain above it (the older nested form), the links
    before it are copied from it verbatim, so they stay JCS-equal to what that
    grant signed. Each copied link must carry grant i of the chain, name grant
    i's issuer as its issuer, and name grant i's delegatee as its subject.

    Every link is a deep copy: the result shares no object with ``grants``,
    ``intent`` or the links a nested grant embeds.

    Raises:
      ValueError: a grant is not an object or carries no intent object
        ("Delegation refused: the parent grant carries no intent object",
        checked for every grant first), the grants before an older nested
        grant are not the ones it embeds, or a link it embeds names another
        issuer or subject than its grant.
    """
    grants = list(grants)
    for grant in grants:
        _intent_of(grant)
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
        for i, link in enumerate(embedded):
            if link.get("issuer") != _issuer(grants[i]):
                raise ValueError(
                    f"Delegation refused: grant {j + 1} of the grant chain embeds a link "
                    f"whose issuer is not the issuer of grant {i + 1}"
                )
            if link.get("subject") != _intent_of(grants[i]).get("delegatee"):
                raise ValueError(
                    f"Delegation refused: grant {j + 1} of the grant chain embeds a link "
                    f"whose subject is not the delegatee of grant {i + 1}"
                )
        links = copy.deepcopy(embedded)
        start = j
        break
    for j in range(start, len(grants)):
        step_intent = _intent_of(grants[j + 1]) if j + 1 < len(grants) else intent
        links.append(_link(grants[j], step_intent))
    return links


def check_grant_chain(
    grants: Sequence[Dict[str, Any]], intent: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Check a grant chain from its link fields and build the links for
    ``intent`` signed under it (see :func:`chain_links`).

    The rules, in order (first failure wins):

      - each grant is an object whose subject carries an intent object
        ("Delegation refused: the parent grant carries no intent object"),
        is signed, and is issued by a DID string (an issuer object's string
        ``id`` counts, and the link carries the string);
      - each grant's delegatee is the next grant's issuer;
      - a link copied from an older nested grant names that grant's issuer
        and delegatee (:func:`chain_links`);
      - every grant is bound to the grant before it
        (:func:`chain_binding_problem`);
      - no grant but the last is a replica grant, and a replica grant is
        never used to sign another grant ("... a replica cannot hand its
        authority on (replica_chain_too_long)");
      - with two grants or more: the first grant writes down every dimension
        in a form that can be compared, time included ("Delegation refused:
        grant 1 of the grant chain has a malformed '{dimension}'",
        `vouch.delegation.attenuation.malformed_dimension`), and no grant is broader than
        the grants before it on any dimension, time included
        (`vouch.delegation.attenuation.first_broader_step` over the grants), so a window
        clamped to the last grant sits inside every grant above it.

    Who the last delegatee is, and whether ``intent`` stays inside the chain,
    are the signer's checks. No signature is checked here: the verifier
    checks every grant's proof.

    Raises:
      ValueError: the first rule the chain breaks.
    """
    from vouch.delegation.attenuation import (
        capability_view,
        first_broader_step,
        malformed_dimension,
    )

    grants = list(grants)
    for j, grant in enumerate(grants):
        _intent_of(grant)
        if not grant.get("issuer") or not isinstance(grant.get("proof"), (dict, list)):
            raise ValueError("Delegation refused: the parent grant is not a signed credential")
        if not isinstance(_issuer(grant), str):
            raise ValueError(
                f"Delegation refused: grant {j + 1} of the grant chain has an issuer that "
                "is not a string or an object with a string id"
            )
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
    replica = _replica_failure(links)
    if replica is None and grants and is_replica_grant(grants[-1]) and is_grant_intent(intent):
        replica = (len(grants) - 1, REASON_REPLICA_CHAIN_TOO_LONG)
    if replica is not None:
        raise ValueError(
            f"Delegation refused: grant {replica[0] + 1} of the grant chain is a replica "
            "grant, and a replica cannot hand its authority on (replica_chain_too_long)"
        )
    # A single grant has no grant before it; the signer checks the new
    # intent against it.
    if len(grants) > 1:
        views = [capability_view(g) for g in grants]
        # A malformed bound on the first grant is named as such: nothing in
        # the chain can be shown to sit inside it.
        dimension = malformed_dimension(views[0])
        if dimension is not None:
            raise ValueError(
                f"Delegation refused: grant 1 of the grant chain has a malformed {dimension!r}"
            )
        dimension = first_broader_step(views)
        if dimension is not None:
            raise ValueError(
                "Delegation refused: a grant in the grant chain is broader than the grant "
                f"before it on {dimension!r}"
            )
    return links


def chain_capability(
    grants: Sequence[Dict[str, Any]], *, include_time: bool = True
) -> Dict[str, Any]:
    """The effective capability at the end of a grant chain: the last grant's
    view, with every dimension it omits inherited from the grants above it
    (the same fold :func:`vouch.delegation.attenuation.effective_capability` does over an
    embedded chain)."""
    from vouch.delegation.attenuation import capability_view, inherit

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

    The result is a deep copy: it shares no object with ``parent`` or
    ``grant``, so changing one never changes the other.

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
    return copy.deepcopy(grants + [grant])


__all__ = [
    "REASON_PARENT_MISMATCH",
    "REASON_REPLICA_CHAIN_TOO_LONG",
    "REPLICA_OF",
    "is_replica_grant",
    "REASON_MALFORMED",
    "PARENT_GRANT_DIGEST",
    "NAMES_PARENT_GRANT",
    "SUB_GRANT_NOTE",
    "JSON_LIST_HINT",
    "PARENT_NOT_PLAIN_JSON",
    "GrantDigestError",
    "grant_digest",
    "grant_chain",
    "binding_fields_problem",
    "chain_binding_problem",
    "presented_chain_problem",
    "chain_links",
    "check_grant_chain",
    "chain_capability",
    "parent_grants",
    "is_grant_intent",
]


def delegation_links(
    parent_credential: ParentCredential, intent: Dict[str, Any], agent_did: str
) -> List[Dict[str, Any]]:
    """The ``delegationChain`` links for a credential that ``agent_did`` signs
    with ``intent`` under ``parent_credential`` (a grant, or a grant chain,
    root first).

    This is the step :meth:`vouch.Signer.sign` runs with ``parent_credential=``,
    for an agent that holds no key in this process (its key sits in the
    sidecar, a KMS or another program) and needs the links to hand to
    whatever signs for it. The sidecar itself takes the grant as
    ``parentCredential`` and builds the links the same way.

    The checks are the ones signing applies: the last grant is signed and
    names ``agent_did`` as its delegatee, the grants follow on from and are
    bound to each other, and ``intent`` stays inside the chain on every
    dimension. A refusal raises ``ValueError`` with the same text signing
    gives.

    For a sub-grant (an intent that names a delegatee) signing attaches no
    links; it names the parent grant by digest instead (see
    :func:`grant_chain`).
    """
    from vouch.signer import _delegation_links

    if not isinstance(intent, dict):
        raise TypeError("intent must be a dict")
    return _delegation_links(agent_did, parent_credential, intent)
