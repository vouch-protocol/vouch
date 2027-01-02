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

Every rule runs in the Rust core (``core/vouch-core/src/grant_chain.rs``), the
same code every Vouch Protocol SDK uses. The signer, the verifiers and the
fleet check call into this module, so they agree by construction.
"""

from __future__ import annotations

import inspect
import json
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from vouch._corecall import call, json_text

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

#: The line the MCP verify tool adds when it is handed a JSON list (such as a
#: grant chain) instead of one credential.
JSON_LIST_HINT = (
    "This is a JSON list, such as a grant chain. A grant chain is checked when you use "
    "it: pass it to `delegate` as `parent`, or sign under it. To check it by itself, run "
    "`vouch verify chain.json` in a terminal."
)

#: The refusal when a signer is handed a parent grant that has no JCS form
#: (a NaN or infinite number, a lone surrogate, or a type JSON cannot carry).
PARENT_NOT_PLAIN_JSON = (
    "Delegation refused: the parent grant is not plain JSON, so it has no digest"
)

#: A parent for signing: one grant, or a grant chain (a list of grants, root first).
ParentCredential = Union[Dict[str, Any], Sequence[Dict[str, Any]]]


class GrantDigestError(ValueError):
    """A grant cannot be put in JCS form (it is not plain JSON: a NaN or
    infinite number, a lone surrogate, or a type JSON cannot carry), so it has
    no digest. Verifiers report it as ``malformed_delegation``.

    The message names the kind of error only (for example
    ``"not plain JSON (ValueError)"``), never any part of the value."""


def _rule(rule: str, **arguments: Any) -> Any:
    """One grant chain rule, run in the Rust core.

    Raises:
      GrantDigestError: an argument is not plain JSON, so it has no JCS form,
        or the core found a grant with no digest.
      TypeError: the core refused an argument of the wrong type.
      ValueError: the core refused the chain (the reference's text).
    """
    request = dict(arguments, fn=rule)
    try:
        text = json_text(request)
        text.encode("utf-8")
    except (TypeError, ValueError, RecursionError) as e:
        # Not chained: the error's message can carry part of the value.
        raise GrantDigestError(f"not plain JSON ({type(e).__name__})") from None
    from vouch._corecall import call_text

    answer = call_text("grant_chain_rules", text)
    if "error" in answer:
        kind = answer.get("kind")
        if kind == "digest":
            raise GrantDigestError(answer["error"])
        if kind == "type":
            raise TypeError(answer["error"])
        raise ValueError(answer["error"])
    return answer["ok"]


def grant_digest(grant: Dict[str, Any]) -> str:
    """The digest of a grant, the value a sub-grant puts in
    ``credentialSubject.parentGrantDigest``.

    ``"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant)))``, over the
    whole grant object, its proof (or proof set) included.

    A revoked list holds another digest, of the grant without its proof: write
    it with ``vouch revoke grant.json``.

    Args:
      grant: the signed grant, as a dict.

    Returns:
      The digest string: "u" and 46 base64url characters, for example
        ``"uEiCJcGBDXiN3XLgg5yQXBbX0UV019vMoX1n9_Ttuka1VAQ"``.

    Raises:
      GrantDigestError: the grant is not a JSON object, or it is not plain
        JSON, so it has no JCS form.

    Example:
      ```python
      from vouch import AgentIdentity, grant_digest

      root = AgentIdentity(persist=False)
      grant = root.delegate(action="read", target="reports-api", resource="reports",
                            to=AgentIdentity(persist=False).did)
      print(grant_digest(grant)[:1])  # u
      ```
    """
    if not isinstance(grant, dict):
        raise GrantDigestError("a grant must be a JSON object")
    return _rule("grantDigest", grant=grant)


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
    try:
        return _rule("bindingFieldsProblem", subject=subject)
    except GrantDigestError:
        return REASON_MALFORMED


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
    try:
        return _rule("chainBindingProblem", chain=list(chain))
    except GrantDigestError:
        return REASON_MALFORMED


def is_replica_grant(grant: Any) -> bool:
    """True when a grant's intent marks it as a replica grant (``replicaOf``)."""
    subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return isinstance(intent, dict) and REPLICA_OF in intent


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
    credentials = list(credentials)
    # The core reads JSON. A credential that is not a JSON object, or has no
    # JSON form, stops the walk where it stands, unless a credential before
    # it already breaks the rule.
    usable = len(credentials)
    for i, cred in enumerate(credentials):
        try:
            if not isinstance(cred, dict):
                raise TypeError("not a JSON object")
            json_text(cred).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            usable = i
            break
    found = _rule("presentedChainProblem", credentials=credentials[:usable])
    if found is not None:
        return found[0], found[1]
    if usable == len(credentials):
        return None
    bad = credentials[usable]
    if isinstance(bad, dict) and usable + 1 < len(credentials):
        # A plain credential with no JCS form is malformed for the one after
        # it that names it (by digest, or as the end of its chain).
        following = credentials[usable + 1]
        subject = following.get("credentialSubject") if isinstance(following, dict) else None
        if isinstance(subject, dict) and (
            PARENT_GRANT_DIGEST in subject or subject.get("delegationChain")
        ):
            return usable + 1, REASON_MALFORMED
    return usable, REASON_MALFORMED


# ---------------------------------------------------------------------------
# Grant chains (the signing side)
# ---------------------------------------------------------------------------


def is_grant_intent(intent: Any) -> bool:
    """True when an intent names a delegatee (a non-empty string), so what is
    signed with it is a grant."""
    delegatee = intent.get("delegatee") if isinstance(intent, dict) else None
    return isinstance(delegatee, str) and bool(delegatee)


#: How a refusal of a ``*`` in a grant starts, in every language and in
#: ``vouch delegate``.
GRANT_STAR = "* means nothing special in a grant: wildcards belong in policy rules"


def grant_resource_problem(resource: Any) -> Optional[str]:
    """Why a grant for ``resource`` would cover less than its maker means,
    with the fix, or None.

    In a grant ``*`` and ``**`` are ordinary characters, so a grant for
    ``reports/**`` covers only that text and never ``reports/q3``. A grant
    already covers everything under its resource, so the fix is what stands
    before the first ``*``. A resource that is a tool's arguments (a JSON
    object) keeps a ``*`` in a value as it is."""
    if not isinstance(resource, str) or "*" not in resource:
        return None
    return _rule("grantResourceProblem", resource=resource)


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
    if isinstance(parent, tuple):
        parent = list(parent)
    if not isinstance(parent, (dict, list)):
        raise TypeError(
            "parent_credential must be a grant (a dict) or a grant chain "
            "(a list of grants, root first)"
        )
    return _rule("parentGrants", parent=parent)


#: Answers a grant issuer's DID with its key: a Multikey or JWK (its Ed25519
#: key), a policy's pinned key (`vouch.policy.PinnedKey`, which can hold its
#: post-quantum keys too), or None when the key is not known.
GrantKeyResolver = Callable[[str], Any]


def _document(value: Any, did: str) -> Any:
    """A DID document as a dict, from the dict itself or from its JSON text.

    Raises:
      TypeError: it is text, and not JSON text.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        return value
    try:
        return json.loads(value)
    except (ValueError, RecursionError):
        raise TypeError(f"documents= holds text for {did} that is not a DID document") from None


def known_grant_keys(
    parent: Any,
    key_resolver: Optional[GrantKeyResolver] = None,
    documents: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """What the core checks the proofs of ``parent``'s grants with: the
    ``documents``, ``resolvedKeys``, ``mldsaKeys`` and ``slhdsa128Keys`` of
    a signing request. The resolver is asked once for each grant issuer.

    Raises:
      TypeError: ``documents`` is not a dict by DID or holds text that is not
        JSON, or the resolver is async or answers with something that is not a
        key.
    """
    if key_resolver is None and not documents:
        return {}
    if documents and not isinstance(documents, Mapping):
        raise TypeError("documents= must be a dict of DID documents, by DID")
    from vouch.crypto.multikey import (
        encode_ed25519_public,
        encode_mldsa_public,
        encode_slhdsa128_public,
    )
    from vouch.verifier import _key_text

    try:
        grants = parent_grants(parent)
    except (TypeError, ValueError):
        return {}  # signing refuses it, and says why
    out: Dict[str, Any] = {}

    def put(member: str, did: str, value: Any) -> None:
        if isinstance(value, (bytes, bytearray)):  # a post-quantum key as it is
            encode = encode_mldsa_public if member == "mldsaKeys" else encode_slhdsa128_public
            value = encode(bytes(value))
        if value is not None:
            out.setdefault(member, {})[did] = value

    for did in dict.fromkeys(map(_issuer_did, grants)):
        if did is None:
            continue
        if documents and did.startswith(("did:web:", "did:webvh:")):
            document = documents.get(did)
            put("documents", did, _document(getattr(document, "raw", document), did))
        if key_resolver is None:
            continue
        try:
            key = key_resolver(did)
        except Exception:  # noqa: BLE001 - a lookup that failed knows no usable key: refuse
            put("resolvedKeys", did, False)
            continue
        if inspect.isawaitable(key):
            if inspect.iscoroutine(key):
                key.close()
            raise TypeError("key_resolver must be a plain function: an async one is never awaited")
        if isinstance(key, Mapping) and "ed25519" in key:  # as a policy's trust.keys has it
            put("mldsaKeys", did, key.get("mldsa"))
            put("slhdsa128Keys", did, key.get("slhdsa128"))
            key = key["ed25519"]
        if hasattr(key, "ed25519"):
            put("mldsaKeys", did, getattr(key, "mldsa", None))
            put("slhdsa128Keys", did, getattr(key, "slhdsa128", None))
            key = key.ed25519
        if isinstance(key, (bytes, bytearray)) and len(key) == 32:
            key = encode_ed25519_public(bytes(key))
        if key is None:
            continue
        text = _key_text(key)
        if text is False and not isinstance(key, (str, Mapping)):
            raise TypeError(
                "key_resolver must answer with a Multikey, a JWK, the 32 bytes of an Ed25519 "
                f"public key, a policy's pinned key or None, not a {type(key).__name__}"
            )
        put("resolvedKeys", did, text)
    return out


def _issuer_did(grant: Dict[str, Any]) -> Optional[str]:
    issuer = grant.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer.startswith("did:") else None


def check_parent_grants(
    parent: ParentCredential,
    *,
    key_resolver: Optional[GrantKeyResolver] = None,
    documents: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Check the signatures of a grant, or of every grant in a grant chain,
    with the keys at hand. Signing runs the same check by itself, so call this
    only to look at a grant before you use it. Nothing is fetched.

    A grant from a did:key is always checked. For any other issuer, pass its
    key (``key_resolver``, a function of the DID) or its DID document
    (``documents``, by DID).

    Returns:
      ``{"refusal": ..., "unchecked": [...]}``. ``refusal`` is None, or why
      signing under the grants is refused. ``unchecked`` lists what no key was
      at hand for: ``{"did", "what", "grantDigest"}``, where ``what`` is
      ``"signature"`` or ``"post-quantum proof"``.
    """
    from vouch.timefmt import format_protocol_time, resolve_now

    if isinstance(parent, tuple):
        parent = list(parent)
    return call(
        "check_parent_grants",
        {
            "parentCredential": parent,
            "now": format_protocol_time(resolve_now()),
            **known_grant_keys(parent, key_resolver, documents),
        },
    )


def unchecked_grant_note(unchecked: Mapping[str, Any]) -> str:
    """One entry of :func:`check_parent_grants`'s ``unchecked``, in words."""
    from vouch.verifier import shown_did

    did = shown_did(unchecked["did"])
    return f"the {unchecked['what']} of the grant from {did} was not checked here"


def _objects(grants: Sequence[Any]) -> List[Any]:
    """The grants as the core reads them: anything that is not an object
    (bytes included) is refused like any other non-object grant."""
    return [g if isinstance(g, dict) else None for g in grants]


def chain_links(grants: Sequence[Dict[str, Any]], intent: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The delegation links for a credential signed under ``grants`` (root
    first) with ``intent``: one link per grant. Link j's intent is the intent
    of grant j+1, and the last link's is ``intent``.

    Each link (Specification 9.2) names the grant's issuer (the ``id`` of an
    issuer object), its delegatee as the subject, the intent signed at the
    next step, the grant's validity window, the first 64 characters of its
    proof value, and the grant itself.

    When a grant embeds the chain above it (the older nested form), the links
    before it are copied from it verbatim, so they stay JCS-equal to what that
    grant signed. Each copied link must carry grant i of the chain, name grant
    i's issuer as its issuer, and name grant i's delegatee as its subject.

    The result is new JSON: it shares no object with ``grants``, ``intent``
    or the links a nested grant embeds.

    Raises:
      ValueError: a grant is not an object or carries no intent object
        ("Delegation refused: the parent grant carries no intent object",
        checked for every grant first), the grants before an older nested
        grant are not the ones it embeds, or a link it embeds names another
        issuer or subject than its grant.
    """
    return _rule("chainLinks", grants=_objects(grants), intent=intent)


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
    return _rule("checkGrantChain", grants=_objects(grants), intent=intent)


def chain_capability(
    grants: Sequence[Dict[str, Any]], *, include_time: bool = True
) -> Dict[str, Any]:
    """The effective capability at the end of a grant chain: the last grant's
    view, with every dimension it omits inherited from the grants above it
    (the same fold :func:`vouch.delegation.attenuation.effective_capability` does over an
    embedded chain)."""
    return _rule("chainCapability", grants=_objects(grants), includeTime=include_time)


def grant_chain(parent: ParentCredential, grant: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The grant chain to hand the delegatee of ``grant``: the grants above
    it, root first, then ``grant`` itself.

    ``parent`` is what ``grant`` was signed under: a root grant, an older grant
    that embeds its chain, or a grant chain. The delegatee passes the result
    as ``parent_credential=`` when it signs::

        sub = agent.delegate(action="read", target="calendar", resource=url,
                             to=helper_did, parent_credential=my_grants)
        handoff = vouch.grant_chain(my_grants, sub)

    The result is new JSON: it shares no object with ``parent`` or ``grant``,
    so changing one never changes the other.

    Raises:
      ValueError: ``grant`` names no delegatee, is not issued by the
        delegatee of the last parent grant, or is not bound to it, or the
        chain itself breaks a rule of :func:`check_grant_chain`.

    Example:
      ```python
      from vouch import AgentIdentity, grant_chain

      root = AgentIdentity(persist=False)
      manager = AgentIdentity(persist=False)
      worker = AgentIdentity(persist=False)
      reports = "https://files.example.com/reports"
      grant = root.delegate(action="read", target="files", resource=reports, to=manager)
      sub = manager.delegate(action="read", target="files", resource=reports + "/2026",
                             to=worker, parent_credential=grant)
      handoff = grant_chain(grant, sub)  # give this to the worker
      print(len(handoff))  # 2
      ```
    """
    if isinstance(parent, tuple):
        parent = list(parent)
    if not isinstance(parent, (dict, list)):
        raise TypeError(
            "parent_credential must be a grant (a dict) or a grant chain "
            "(a list of grants, root first)"
        )
    if not isinstance(grant, dict):
        raise TypeError("grant must be a signed grant (a dict)")
    return _rule("grantChain", parent=parent, grant=grant)


# ---------------------------------------------------------------------------
# Whom a grant is for
# ---------------------------------------------------------------------------


def agent_line(did: str, mldsa: Optional[str] = None, slhdsa128: Optional[str] = None) -> str:
    """The line an agent hands to whoever gives it permission: its DID, ``=``
    and its post-quantum public keys (Multikey text, a comma between two). A
    ``did:key`` names only its Ed25519 key, so the grant names the others for
    it. Any other DID publishes its keys, so its line is the DID alone."""
    return _rule("writeAgentLine", did=did, mldsa=mldsa, slhdsa128=slhdsa128)


def read_agent_line(text: str) -> Tuple[str, Optional[Dict[str, str]]]:
    """The DID and the keys (``{"mldsa", "slhdsa128"}``, or None) in an
    agent's line. A DID alone is a line too.

    Raises:
      ValueError: it is neither.
    """
    read = _rule("readAgentLine", text=text)
    return read["did"], read["delegateeKeys"]


def note_named_keys(
    named: Mapping[str, Mapping[str, str]],
    grant: Mapping[str, Any],
    *,
    require_post_quantum: bool,
    given: Optional[Mapping[str, Mapping[str, str]]] = None,
    by_name: bool = False,
) -> Union[Dict[str, Dict[str, str]], str]:
    """The post-quantum keys the grants of a chain name, one more grant down:
    ``named`` (``{}`` at first) with what ``grant``, which has verified, names
    for its delegatee. ``given`` are the keys the caller has itself. Both are
    ``{did: {"mldsa", "slhdsa128"}}``, and the answer adds ``"by"``: who named
    them. ``by_name``: the server names the delegatee itself, below the root's
    own grant, so only a given key counts for it. A string is the reason the
    chain is refused. The rule is the core's, for every walk alike."""
    answer = _rule(
        "noteNamedKeys",
        named=named,
        grant=grant,
        given=given or {},
        requirePostQuantum=require_post_quantum,
        byName=by_name,
    )
    problem = answer.get("problem")
    return str(problem) if problem is not None else answer["named"]


def delegatee_members(to: Any) -> Dict[str, Any]:
    """What a grant's intent says of the agent it is for: ``delegatee``, and
    ``delegateeKeys`` when ``to`` tells its post-quantum keys. ``to`` is an
    AgentIdentity, its line (:func:`read_agent_line`) or a DID.

    Raises:
      ValueError: a line that cannot be read.
    """
    line = getattr(to, "agent_line", to)
    if not isinstance(line, str) or "=" not in line:
        # A DID, or something the core refuses in its own words.
        return {"delegatee": line}
    did, keys = read_agent_line(line)
    return {"delegatee": did, **({"delegateeKeys": keys} if keys else {})}


__all__ = [
    "agent_line",
    "note_named_keys",
    "read_agent_line",
    "delegatee_members",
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
    "check_parent_grants",
    "is_grant_intent",
]


def delegation_links(
    parent_credential: ParentCredential,
    intent: Dict[str, Any],
    agent_did: str,
    *,
    key_resolver: Optional[GrantKeyResolver] = None,
    documents: Optional[Mapping[str, Dict[str, Any]]] = None,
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
    bound to each other, ``intent`` stays inside the chain on every
    dimension, and every grant's signature verifies, for each issuer whose key
    is at hand (a did:key; or pass ``key_resolver`` or ``documents``, as for
    :func:`check_parent_grants`). A refusal raises ``ValueError`` with the same text signing
    gives.

    For a sub-grant (an intent that names a delegatee) signing attaches no
    links; it names the parent grant by digest instead (see
    :func:`grant_chain`).
    """
    from vouch.signer import _delegation_links

    if not isinstance(intent, dict):
        raise TypeError("intent must be a dict")
    return _delegation_links(
        agent_did,
        parent_credential,
        intent,
        known_grant_keys(parent_credential, key_resolver, documents),
    )
