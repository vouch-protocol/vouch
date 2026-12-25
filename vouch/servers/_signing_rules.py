"""What a signer may sign by its policy: the rules for its own DID, the roots
a grant may start at, and who the operator revoked. The MCP signer server and
``vouch connect`` ask the same questions here.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from typing import Any, Dict, NamedTuple, Optional, Sequence, Tuple

from vouch.policy._revoked import RevokedList, refused_by, words


class Refused(NamedTuple):
    """Why the policy does not let the signer sign something.

    Attributes:
      reason: the rules' own words.
      resource: the resource they were asked about.
      grant: what was wrong with the grant, when a ``"*"`` rule needed one.
      fence: when an ``except`` holds for the call, ``(entry id, not
        plain)`` (see RuleSet.fence_hit). No rule added can then allow it.
    """

    reason: str
    resource: str
    grant: Optional[str]
    fence: Optional[Tuple[str, bool]] = None


def rules_example(did: str, action: str, target: str, resource: str) -> str:
    """A minimal policy file that allows exactly this one action, as JSON."""
    return json.dumps(
        {
            "version": 1,
            "rules": [
                {
                    "did": did,
                    "allow": [{"action": action, "target": target, "resource": resource}],
                }
            ],
        },
        separators=(",", ":"),
    )


def allow_it(
    source: Optional[str],
    did: str,
    action: str,
    target: str,
    resource: str,
    *,
    restart: bool = True,
    subtree: bool = False,
    fence: Optional[Tuple[str, bool]] = None,
) -> str:
    """What the owner does to allow this: a command to run when the words can
    stand in one, else the rule to add.

    The words are the caller's, so the text says what the command allows, and
    the command names all of them: one that left the target out would allow far
    more than was asked for. Only a call's arguments, as JSON, are left out: a
    rule for them would allow that one call again. A rule reads ``*`` as "any",
    so a request that holds one gets no command. ``restart``: the policy is read
    once, at the start. ``subtree``: the request is for a grant, which covers
    everything under the resource too. ``fence``: the except that refused it,
    as ``(entry id, not plain)`` (see RuleSet.fence_hit). No rule added opens
    what an except leaves out, so the words then name the entry and give no
    command. They are for the owner: a model is told no more than it is for
    any resource outside what is allowed."""
    from vouch.policy.rules import (
        _looks_like_url,
        _url_start,
        _url_tail,
        normalize_resource,
        plain_call_problem,
    )

    if fence is not None:
        rule, not_plain = fence
        if not_plain:
            why = plain_call_problem(resource)
            return (
                f"The except in rule {rule} needs a resource written plain: one path or web "
                "address that every tool reads the same way. This one is not"
                + (f" ({why})" if why else "")
                + ", so this tool needs a resource of its own"
            )
        return (
            f"An except in rule {rule} leaves this resource out. To allow it, the owner narrows "
            "that except"
        )

    arguments = _is_object(resource)
    words = (did, action, target) if arguments else (did, action, target, resource)
    if any("*" in word for word in words):
        return (
            'The request holds a *, which a rule reads as "any". The owner decides what to allow '
            "and writes that rule"
        )
    if not action or not target:
        return "Say what the request is for: its action and its target"
    if not arguments and re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:/*", resource):
        return (
            "Every such address is under that resource. The owner decides what to allow and "
            "writes that rule"
        )
    if not arguments and not _fits_a_rule(resource):
        if _looks_like_url(resource):
            return URL_FORM
        return "No rule can name that resource, so ask for it by its plain path"
    if not arguments and _url_start(resource):
        # Shown in its one form, the form a rule reads it in.
        resource = normalize_resource(resource) or resource
        words = (did, action, target, resource)
    plain = all(  # no &, which ends a command in the Windows prompt, quoted or not
        len(w) <= 200 and re.fullmatch(r"[\w.:/@%+=,~#?][\w.:/@%+=,~#?-]*", w, re.ASCII)
        for w in words
    )
    # A web address's query or fragment (from a ? or #) is matched apart from
    # its path, with nothing under it. What a grant covers under it, only a
    # rule for the address without its query and everything under it can, so
    # the advice first asks for the address without its query. Otherwise it
    # also says how to allow any query.
    tail = "" if arguments else _url_tail(resource)
    query = bool(tail)
    folder = _url_folder(resource) if query and subtree else None
    any_tail = ""
    if query and not folder:
        word = "query" if tail[0] == "?" else "fragment"
        any_tail = f". To allow any {word} there, write {resource[: -len(tail)]}{tail[0]}** instead"
    lead = "To allow it"
    if folder:
        lead = (
            f"Ask for the grant on {resource[: -len(tail)]}, without its query: a rule for that "
            "address and everything under it can allow that. Or, to allow this one"
        )
    named = folder or resource
    covers = (
        "for any arguments or resource"
        if arguments
        else "for the address without its query and everything under it"
        if folder
        else "for that resource"
        if query
        else "for that resource and everything under it"
    )
    if source and source[:1] != "<" and plain and "," not in action:
        command = (
            f"vouch policy init {shlex.quote(os.path.abspath(source))} --signer "
            f"--did {shlex.quote(did)} --action {shlex.quote(action)} "
            f"--target {shlex.quote(target)}"
        )
        runs = "the owner runs this" + (" and starts the server again" if restart else "")
        if arguments:
            return f"To allow {action} on {target} {covers}, {runs}: {command}"
        return (
            f"{lead}, {covers}, {runs} (leave out --resource to allow every resource): "
            f"{command} --resource {shlex.quote(named)}{any_tail}"
        )
    under = "**" if arguments else named if query else resource.rstrip("/") + "/**"
    return (
        f"{lead}, {covers}, the owner adds an entry to the policy; minimal JSON example: "
        + rules_example(did, action, target, under)
        + any_tail
    )


#: Why a web address that a rule cannot name is refused.
URL_FORM = (
    "A URL is read only as scheme://host/path?query, so ask for it that way: a host name or "
    "[IPv6] address with an optional :port, a path with no //, no . or .. part, no backslash "
    "and no encoded /, \\, ? or #, and no space at its end. Only schemes other than http, "
    "https, ws, wss, ftp and file may have a user name before the host or an empty host"
)


def _url_folder(resource: str) -> str:
    """The rule for a web address with a query, without its query, and
    everything under it, such as ``GET https://api.example/items/**`` for
    ``GET https://api.example/items?page=2``."""
    from vouch.policy.rules import _url_parts

    start, host, _path, parts, _tail = _url_parts(resource)
    return start + host + "".join("/" + part for part in parts if part) + "/**"


def _is_object(text: str) -> bool:
    """Whether ``text`` is a JSON object, as the arguments of a call are."""
    from vouch.guard._engine import _finite

    try:
        return text[:1] == "{" and isinstance(json.loads(text, parse_constant=_finite), dict)
    except (ValueError, RecursionError):
        return False


def _fits_a_rule(resource: str) -> bool:
    """Whether a rule can be written for ``resource``: not for one with a ``.``
    or ``..`` part, nor for one the rules refuse to read."""
    from vouch.policy.rules import RuleError, normalize_pattern, normalize_resource

    try:
        normalize_pattern(resource)
    except RuleError:
        return False
    return normalize_resource(resource) is not None


def _subtree_of(resource: str) -> str:
    """The resource that stands for everything under ``resource``."""
    return resource.rstrip("/") + "/**"


def _rules_cover_subtree(rules: Any, did: str, action: str, target: str, resource: str) -> bool:
    """True when one rule for ``did`` (or for ``"*"``) allows ``resource`` and
    everything under it, at any depth.

    A grant for ``r`` covers ``r/a``, ``r/a/b`` and so on, so the rules must
    hold a pattern that ends in ``**`` after a part that matches ``r`` or a
    parent of it, and the same rule must match ``r/**`` too. A one-level
    pattern such as ``r/*`` is not enough, even though it matches the text
    ``r/**`` as a single segment, and a ``*`` at the end of a web address rule
    covers any query.
    """
    from vouch.policy.rules import ANY, _url_start, _view, normalize_resource, resource_matches

    if not rules.ok:
        return False
    normalised = normalize_resource(resource)
    under = normalize_resource(_subtree_of(resource))
    if normalised is None or under is None:
        return False
    url = bool(_url_start(normalised))

    def ends_in_any(pattern: str) -> bool:
        segments, tail = _view(pattern, url)
        return not tail and segments[-1:] == ["**"]

    # The same rule must match both: a "**" that can take every part below.
    return any(
        rule.matches_act(action, target)
        and ends_in_any(rule.resource)
        and resource_matches(rule.resource, normalised)
        and resource_matches(rule.resource, under)
        for rule in [*rules.by_did.get(did, ()), *rules.by_did.get(ANY, ())]
    )


def rules_problem(
    rules: Any,
    did: str,
    action: str,
    target: str,
    resource: str,
    *,
    subtree: bool = False,
    chain: Optional[Sequence[str]] = None,
) -> Optional[Tuple[str, str]]:
    """``(reason, checked resource)`` when the rules do not allow ``did`` the
    action, else None.

    With ``subtree`` the rules must also allow everything under the resource
    (see :func:`_rules_cover_subtree`), and no ``except`` may reach into it.
    ``chain``: the DIDs of the grant ``did`` signs under, whose blocks'
    ``except`` lists hold too (see RuleSet.check): ``()`` for no grant, and
    every block's hold when it is left out.

    Raises:
      TypeError: ``chain`` is one string, not a list of DIDs.
    """
    from vouch.policy.rules import REASON_RESOURCE_OUTSIDE_SCOPE

    decision = rules.check(did, action, target, resource, chain)
    if not decision.allow:
        return decision.reason, resource
    if subtree and (
        not _rules_cover_subtree(rules, did, action, target, resource)
        or rules.fence_hit(did, action, target, resource, chain, under=True) is not None
    ):
        # A grant for the resource covers everything under it.
        return REASON_RESOURCE_OUTSIDE_SCOPE, _subtree_of(resource)
    return None


def grant_chain_dids(parent: Any) -> Tuple[str, ...]:
    """The DIDs a grant or grant chain names: each grant's issuer and the
    delegatee it names, root first.

    Raises:
      TypeError, ValueError: ``parent`` is not a grant or grant chain.
    """
    from vouch.delegation.grants import parent_grants

    dids = []
    for grant in parent_grants(parent):
        issuer = grant.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        subject = grant.get("credentialSubject")
        intent = subject.get("intent") if isinstance(subject, dict) else None
        delegatee = intent.get("delegatee") if isinstance(intent, dict) else None
        dids += [d for d in (issuer, delegatee) if isinstance(d, str) and d]
    return tuple(dids)


def _grant_start(policy: Any, parent: Any) -> Tuple[Optional[str], Optional[str]]:
    """``(the DID a grant or grant chain starts at, None)``, with every
    signature in it checked, else ``(None, why not)``."""
    from vouch.delegation.grants import check_parent_grants, parent_grants

    try:
        check = check_parent_grants(parent, key_resolver=policy.trust.keys.get)
        grants = parent_grants(parent)
    except (TypeError, ValueError) as exc:
        return None, str(exc)
    if check["refusal"]:
        return None, check["refusal"]
    unsigned = next((u["did"] for u in check["unchecked"] if u["what"] == "signature"), None)
    if unsigned is not None:
        return None, (
            f"the signature of the grant from {unsigned} cannot be checked here. Add that key "
            f"to trust.keys in the policy ({policy.source})"
        )
    first = grants[0]
    # A grant that says it was itself made under another is not a start,
    # whatever it claims.
    if (first.get("credentialSubject") or {}).get("delegationChain"):
        return None, "the first grant names a chain above it; pass the whole chain, root first"
    issuer = first.get("issuer")
    return (issuer.get("id") if isinstance(issuer, dict) else issuer), None


def _revoked(policy: Any, did: str, parent: Any) -> Optional[Tuple[str, str]]:
    """What the revoked list says of ``did`` and the grant it would sign
    under, or None."""
    revoked = RevokedList.of(policy)
    if revoked is None:
        return None
    grants = list(parent) if isinstance(parent, (list, tuple)) else [parent]
    return refused_by(revoked.text(), {"issuer": did}, *grants)


def revoked_words(policy: Any, did: str, parent: Any = None) -> Optional[str]:
    """Words for the refusal when the operator revoked ``did``, or a grant it
    would sign under (``vouch revoke``), else None."""
    found = _revoked(policy, did, parent)
    return None if found is None else words(*found)


def signing_refusal(
    policy: Any,
    did: str,
    action: str,
    target: str,
    resource: str,
    *,
    subtree: bool = False,
    parent: Any = None,
) -> Optional[Refused]:
    """Why the policy's rules do not let the signer ``did`` sign this, or None.
    Ask :func:`revoked_words` first.

    With ``subtree`` the rules must also allow everything under the resource
    (a delegation grant for ``r`` also covers everything under ``r/``).
    ``parent`` is the grant it signs under, if any: a ``"*"`` rule counts for
    one that starts at a root (see Policy.signer_rules). With
    ``signing.allowAnyAction`` only the ``except`` lists are asked.
    """
    from vouch.policy.rules import REASON_RESOURCE_OUTSIDE_SCOPE

    any_action = policy.signing.allow_any_action
    if any_action and not policy.rules.has_excepts:
        return None
    chain: Tuple[str, ...] = ()
    if parent is not None and policy.rules.has_excepts:
        # The except lists of every DID in the grant hold for what is signed
        # under it, as they do at the guard that checks it.
        try:
            chain = grant_chain_dids(parent)
        except (TypeError, ValueError) as exc:
            return Refused(REASON_RESOURCE_OUTSIDE_SCOPE, resource, str(exc))
    hit = None
    if policy.rules.has_excepts:
        hit = policy.rules.fence_hit(did, action, target, resource, chain, under=subtree)
    if any_action:
        # Any action, and still nothing an except leaves out.
        return None if hit is None else Refused(REASON_RESOURCE_OUTSIDE_SCOPE, resource, None, hit)

    def problem_with(rules: Any) -> Optional[Tuple[str, str]]:
        return rules_problem(rules, did, action, target, resource, subtree=subtree, chain=chain)

    problem = problem_with(policy.signer_rules(did))
    why = None
    if problem is not None and parent is not None and policy.trust.delegates_accepted:
        start, why = _grant_start(policy, parent)
        if why is None and start not in policy.trust.roots:
            why = "the grant does not start at one of the policy's trust.roots"
        if why is None:
            problem = problem_with(policy.signer_rules(did, root=start))
    return None if problem is None else Refused(*problem, why, hit)


def signing_problem(policy: Any, did: str, intent: Dict[str, Any], parent: Any) -> Optional[str]:
    """Why the policy does not let the signer ``did`` sign the call ``intent``
    describes, in one line that says what the owner can do, or None."""
    revoked = _revoked(policy, did, parent)
    if revoked is not None:
        if revoked[0] == "malformed_credential":
            return "the grant is damaged"
        yours = RevokedList.of(policy)  # the owner's own, and no server's
        named = f"your own revoked list ({yours.path}) names this agent, or a grant it signs under"
        return yours.problem or named
    asked = (intent["action"], intent["target"], intent["resource"])
    refused = signing_refusal(policy, did, *asked, parent=parent)
    if refused is None:
        return None
    if refused.grant is not None:
        return f"the policy ({policy.source}) needs a grant for this: {refused.grant}"
    said = f"the policy ({policy.source}) does not allow it: {refused.reason}. "
    return said + allow_it(policy.source, did, *asked, restart=False, fence=refused.fence)


__all__ = [
    "Refused",
    "allow_it",
    "grant_chain_dids",
    "revoked_words",
    "rules_example",
    "rules_problem",
    "signing_problem",
    "signing_refusal",
]
