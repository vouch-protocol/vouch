"""
Vouch Protocol MCP Server.

A Model Context Protocol server, built on the official MCP Python SDK,
that lets MCP-compatible clients (Claude Desktop, Cursor, agent
frameworks in any language) both *issue* and *verify* Vouch Credentials.

Works with both major lines of the official SDK: mcp 1.x (protocol
revisions up to 2025-11-25, FastMCP class) and mcp 2.x (the stateless
2026-07-28 revision, MCPServer class). All tools here are stateless
request/response functions, and live passes are explicit signed
handles the client passes back in, which is exactly the state model the
2026-07-28 revision prescribes.

Relationship to ``vouch.autosign``:

    ``autosign`` is the in-process, Python-native path: it wraps a tool so
    every call is signed deterministically, before the tool body runs, with
    no LLM cooperation. This MCP server is the out-of-process, cross-language
    path: any MCP client calls ``sign`` / ``verify`` over
    the wire, and the private key stays in this server's process, never in
    the model's context. Both share one signing primitive: ``sign_intent``.

Tools:
    sign        Issue a credential authorizing one action (PQC optional).
    verify  Verify a credential someone else presented.
    create_session     Issue a trust-decaying live pass (Heartbeat).
    check_revocation   Check whether a credential or a grant chain was taken back.
    get_identity       Return this agent's DID.
    job_status         Show the job card it signs under: counts and waiting requests.
    evaluate_freshness Bounded-staleness revocation gate for offline/DTN use.
    verify_disconnected_edge  Authenticate a disconnected-edge (DTN) credential.
    scan               Scan text for leaked private keys and key material.
    decode_did         Decode a DID key / Multikey and report its algorithm.
    delegate           Issue a narrowed sub-delegation grant to another agent.
    check_action       Decide if a DID may act on a resource (the policy rules).
    check_action_aat   Decide if an AAT delegation chain permits a tool call.
    check_trust        Recompute a live pass's decayed trust vs a threshold.
    disclose_ai_origin Sign a disclosure that content is AI-generated.
    create_authority_state    Publish this authority's signed epoch and status.
    verify_authority_state    Verify an AuthorityState credential someone published.
    check_authority_freshness Apply the Authority Freshness gate to an action.
    reputation         Compute an agent's reputation score from its outcomes.
    attribute          Attribute authorship from a signed attribution manifest.

The server reads one policy file: ``--policy``, else VOUCH_POLICY, else your
own policy, ``$VOUCH_DIR/policy.json``. A ``vouch-policy.json`` in the working
folder is never read unless named. Every tool that signs (sign,
delegate, create_session, disclose_ai_origin, create_authority_state) signs
only what the policy's ``rules`` allow this server's DID, and never for longer
than ``signing.maxValidity`` (default 1h). With no rules for its DID (and
``signing.allowAnyAction`` off) the server will not start. delegate also hands
a grant only to a delegatee the rules allow the same action, and the values
the model picks inside a live pass or an authority state are bounded.
The verify tool accepts only issuers in ``trust.issuers``, ``trust.keys``,
``trust.roots``, or this server itself, and takes an issuer's key from the
issuer, never from the caller.

Run (stdio, for Claude Desktop / Cursor):
    VOUCH_KEY=... VOUCH_DID=... vouch-mcp-signer --policy vouch-policy.json

Run (Streamable HTTP, for remote / hosted use):
    VOUCH_MCP_TRANSPORT=http VOUCH_MCP_HOST=127.0.0.1 VOUCH_MCP_PORT=8080 \
        VOUCH_KEY=... VOUCH_DID=... vouch-mcp-signer --policy vouch-policy.json

    The HTTP transport has no authentication of its own: anyone who can reach
    the port can call every tool, the signing tools included. It listens on
    127.0.0.1 by default. To serve other machines, keep it there and put a
    proxy that authenticates callers in front of it. The server logs a warning
    when VOUCH_MCP_HOST is anything other than a loopback address.

The server keeps the last authority epoch it published in ``$VOUCH_DIR/mcp``
(default ``~/.vouch/mcp``), so it survives a restart.

Run (sourcing authority from an AAT delegation chain):
    VOUCH_KEY=... VOUCH_DID=... vouch-mcp-signer --aat-chain leaf.json --aat-root-key root.pub.pem
"""

from __future__ import annotations

import contextlib
import functools
import inspect
import json
import logging
import math
import os
import re
import secrets
import shlex
import stat
import sys
import threading
import time
from typing import Annotated, Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

# The official MCP Python SDK renamed its high-level server class for the
# 2026-07-28 protocol revision: mcp>=2.0 ships ``mcp.server.MCPServer``
# (stateless core, no initialize handshake, server/discover), while mcp 1.x
# ships ``mcp.server.fastmcp.FastMCP``. The tool decorator API is identical,
# so we support both and let the installed SDK determine the protocol
# revisions spoken on the wire.
try:
    from mcp.server import MCPServer as _ServerClass  # mcp >= 2.0

    _MCP_SDK_V2 = True
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _ServerClass  # mcp 1.x

        _MCP_SDK_V2 = False
    except ImportError as exc:  # pragma: no cover
        from vouch._extras import missing

        raise missing("mcp-signer", "The MCP signer server", "mcp", exc)

from pydantic import BeforeValidator

from vouch._help import code_for, help_for

from vouch._operator_grant import (
    GRANT_ENV,
    NO_GRANT,
    OperatorGrantError,
    Under,
    grant_for,
    grant_at_start,
)
from vouch._paths import path_as_found
from vouch.autosign import (
    check_amount,
    NO_IDENTITY_PROBLEM,
    identity_problem,
    resolve_signer,
    sign_intent,
)
from vouch.delegation.grants import is_grant_intent
from vouch.did import webvh as did_webvh
from vouch.net.hosts import did_host
from vouch.policy._revoked import RevokedList, refused_by, words
from vouch.policy.rules import REASON_RESOURCE_OUTSIDE_SCOPE, RuleDecision
from vouch.servers._signing_rules import (
    allow_it,
    grant_chain_dids,
    revoked_words,
    rules_problem,
    signing_refusal,
)
from vouch.verifier import REASON_NO_KEY, _names_delegatee


def _as_text(value: Any) -> Any:
    """An argument that holds JSON, as the text the tools read. The MCP SDK
    hands over the object when it can read the text, and a client may send the
    object itself."""
    if value is None or isinstance(value, str):
        return value
    try:
        return json.dumps(value)
    except (TypeError, ValueError, RecursionError):  # not from a JSON request
        return "?"  # refused as not valid JSON


#: A tool argument that holds JSON, or a key that may be a JWK.
JsonText = Annotated[str, BeforeValidator(_as_text)]
OptionalJsonText = Annotated[Optional[str], BeforeValidator(_as_text)]

_HOST = os.getenv("VOUCH_MCP_HOST", "127.0.0.1")
_PORT = int(os.getenv("VOUCH_MCP_PORT", "8080"))

# Optional AAT delegation source. When --aat-chain points at a verified
# Attenuating Authorization Token chain, ``check_action_aat`` sources its rules
# from that chain's leaf. See integrations/aat/README.md.
_AAT_CHAIN: Optional[str] = None
_AAT_HOLDER_KEY: Optional[str] = None
# The operator's AAT root public key (a path to its PEM). The chain is checked
# against this key, never against the key the chain file names.
_AAT_ROOT_KEY: Optional[str] = None
_aat_gate_cache: dict = {}

# The policy file (--policy; else VOUCH_POLICY, else $VOUCH_DIR/policy.json).
# Without one the server holds no authority and signs nothing.
_POLICY_PATH: Optional[str] = None
# What --policy said at start (None: not given), for the messages.
_POLICY_GIVEN: Optional[str] = None
_policy_cache: dict = {}
# --allow-caller-time: a tool caller's now_iso stands even when it is far from
# this server's clock.
_ALLOW_CALLER_TIME = False
# The folder where create_authority_state keeps the last epoch it published:
# $VOUCH_DIR/mcp once the server is started with main(); None (in memory)
# when the tools are used as a library.
_STATE_DIR: Optional[str] = None

logger = logging.getLogger(__name__)

# A DID the signing tools accept as a delegatee or a subject: a method name and
# a method-specific id, with no path, query, fragment or spaces.
_DID_SHAPE = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,256}")


def _is_did(value: object) -> bool:
    return isinstance(value, str) and _DID_SHAPE.fullmatch(value) is not None


_NO_IDENTITY = (
    "Error: no Vouch identity configured. Set VOUCH_KEY (and VOUCH_DID), or run 'vouch init'."
)


def _no_identity_message() -> str:
    """Why this server has no identity to sign with, and what to do. With
    nothing saved at all, the answer also names the environment settings an
    MCP client can pass instead."""
    problem = identity_problem()
    if problem and problem != NO_IDENTITY_PROBLEM:
        return f"Error: {problem}."
    return _NO_IDENTITY


def _hides_excepts(reason: str) -> bool:
    """Whether a refusal the model reads gets no command, so that it cannot
    tell an ``except`` from a resource no rule allows: every ``resource
    outside scope`` refusal, where the policy has an ``except``. No rule
    added opens what an except leaves out."""
    return reason == REASON_RESOURCE_OUTSIDE_SCOPE and _policy().rules.has_excepts


def _rules_fix(
    reason: str,
    did: str,
    action: str,
    target: str,
    resource: str,
    *,
    own_did: bool = False,
    grant: Optional[str] = None,
    subtree: bool = False,
) -> Optional[str]:
    """What to do about a refusal that comes from the policy setup rather than
    the rules themselves, or None.

    With no policy the server signs nothing (deny by default), so the fix is
    the command that writes one where the server reads it. A policy that could
    not be loaded gives its cause. With ``own_did`` (the sign tool), it is the
    command that lets the DID this server signs as do it. ``grant`` is what
    was wrong with the grant it was asked to sign under. ``subtree``: it was
    asked for a grant, which covers everything under the resource too.

    The model reads these words. Where the policy has an ``except``, no
    ``resource outside scope`` refusal gets a command (see
    :func:`_hides_excepts`), so the words never tell an except apart from a
    resource no rule allows.
    """
    from vouch.policy.rules import (
        ANY,
        REASON_MALFORMED_RULES,
        REASON_NO_MATCHING_RULE,
        REASON_UNKNOWN_DID,
    )

    if _hides_excepts(reason):
        return None
    problem = _policy_cache.get("problem")
    if problem:
        return problem
    if not _policy_cache.get("loaded"):
        from vouch.policy import cli_policy_path

        return "no policy file is loaded, so this server signs nothing. " + allow_it(
            cli_policy_path(os.environ), did, action, target, resource, subtree=subtree
        )
    if reason == REASON_MALFORMED_RULES:
        cause = _shield().rules.malformed_reason
        if cause:
            return cause
    known = (REASON_UNKNOWN_DID, REASON_NO_MATCHING_RULE, REASON_RESOURCE_OUTSIDE_SCOPE)
    if not own_did or reason not in known:
        return None
    source = _policy().source
    add = allow_it(source, did, action, target, resource, subtree=subtree)
    if reason != REASON_UNKNOWN_DID:
        return f"the policy ({source}) does not allow this. {add}"
    here = f"the policy ({source}) has no rules for {did}, the DID this server signs as"
    if ANY not in _policy().rules.by_did:
        return f"{here}. {add}"
    if grant is not None:
        return f'{here}. Its "*" rules need a grant, and this one did not do: {grant}'
    if _policy().trust.delegates_accepted:
        return (
            f'{here}. Its "*" rules are for callers with a grant from trust.roots: pass the '
            "grant as parent"
        )
    return f'{here}. Its "*" rules are for the callers trust names, and this is not one. {add}'


def _startup_policy_path(given: Optional[str], env: Any) -> Optional[str]:
    """The policy file the command reads.

    ``--policy <path>`` names it. Otherwise (no ``--policy``, or an empty
    value, which is what an extension passes when its policy setting is left
    empty) ``VOUCH_POLICY`` names it, else the user's own policy,
    ``$VOUCH_DIR/policy.json``: never ``./vouch-policy.json`` in the working
    directory, which an opened workspace or a cloned repository controls.
    """
    if given is not None and given.strip():
        return given
    named = (env.get("VOUCH_POLICY") or "").strip()
    if named:
        return named
    from vouch.policy import cli_policy_path

    return cli_policy_path(env)


def _policy_found_by(given: Optional[str], env: Any) -> str:
    """How the policy file was found, in the words the start line uses."""
    if given is not None and given.strip():
        return "named by --policy"
    if (env.get("VOUCH_POLICY") or "").strip():
        return "named by VOUCH_POLICY"
    return "your own policy, as neither --policy nor VOUCH_POLICY names one"


def _folder_policy_note(given: Optional[str], env: Any) -> str:
    """What to say about a vouch-policy.json in the working folder that is not
    read: nothing when the policy was named, or when there is none."""
    if (given is not None and given.strip()) or (env.get("VOUCH_POLICY") or "").strip():
        return ""
    here = os.path.abspath("vouch-policy.json")
    if not os.path.isfile(here):
        return ""
    return (
        f" The {here} in this folder is not read, because a folder you open can belong to "
        f"someone else's project. To use it: --policy {shlex.quote(here)}"
    )


def policy_start_line(path: str, given: Optional[str], env: Any) -> str:
    """The line the signer prints at start: which policy file it reads, and
    how it was found.

    The search order is ``--policy``, else ``VOUCH_POLICY``, else your own
    policy, ``$VOUCH_DIR/policy.json``. The sidecar reads ``--policy``, else
    ``VOUCH_POLICY``, else ``vouch-policy.json`` in the folder it starts in.
    To have both read one file, name it with ``VOUCH_POLICY`` or ``--policy``.
    """
    return (
        f"Vouch Protocol MCP signer: reading the policy {path} "
        f"({_policy_found_by(given, env)}).{_folder_policy_note(given, env)}"
    )


def _policy():
    """The server's policy, loaded once (--policy, VOUCH_POLICY or
    $VOUCH_DIR/policy.json). When the tools are used as a library and no policy
    file exists, an empty policy: no rules (sign nothing) and no trusted
    issuers."""
    from vouch.exceptions import PolicyError
    from vouch.policy import Policy, load_policy

    if "policy" not in _policy_cache:
        try:
            _policy_cache["policy"] = load_policy(_POLICY_PATH)
            _policy_cache["loaded"] = True
        except PolicyError as exc:
            _policy_cache["policy"] = Policy.from_dict({"version": 1}, env={})
            _policy_cache["loaded"] = False
            if not str(exc).startswith("no policy file"):
                _policy_cache["problem"] = str(exc).splitlines()[0]
    return _policy_cache["policy"]


def _use_policy(policy: Any) -> None:
    """Set the policy the tools read: a Policy, a dict, a path, or None for
    none at all. For tests and embedding; the command reads --policy."""
    from vouch.policy import resolve_policy

    _policy_cache.clear()
    if policy is None:
        from vouch.policy import Policy

        _policy_cache["policy"] = Policy.from_dict({"version": 1}, env={})
        _policy_cache["loaded"] = False
        return
    _policy_cache["policy"] = resolve_policy(policy, env={})
    _policy_cache["loaded"] = True


def _amend_policy(**sections: Any) -> None:
    """Change sections of the current policy (for tests and embedding): each
    dict is merged into its section. ``trust`` lists may be given as
    comma-separated text."""
    doc = _policy().to_dict()
    for name, value in sections.items():
        if name == "trust" and isinstance(value, dict):
            value = {
                k: ([x.strip() for x in v.split(",") if x.strip()] if isinstance(v, str) else v)
                for k, v in value.items()
            }
            if "acceptDelegates" not in value:
                doc["trust"].pop("acceptDelegates", None)
        if isinstance(value, dict) and isinstance(doc.get(name), dict):
            doc[name] = {**doc[name], **value}
        else:
            doc[name] = value
    _use_policy(doc)


class _Rules:
    """The policy's rules (none: deny all)."""

    def __init__(self, rules: Any) -> None:
        self.rules = rules

    def check(self, did: str, action: str, target: str, resource: str, chain: Any = None):
        return self.rules.check(did, action, target, resource, chain)


def _shield() -> _Rules:
    """The server's rules, from the policy."""
    return _Rules(_policy().rules)


#: The default ``signing.maxValidity``: the longest validity window, in
#: seconds, of anything this server signs. A protected MCP server accepts at
#: most this much by default too.
DEFAULT_MAX_CREDENTIAL_SECONDS = 3600


def _max_credential_seconds() -> int:
    """The longest validity window this server signs (``signing.maxValidity``)."""
    return int(_policy().signing.max_validity)


def _default_validity() -> int:
    """The validity of a credential when the caller names none
    (``signing.defaultValidity``)."""
    return int(_policy().signing.default_validity)


def _lifetime(valid_seconds: Optional[int], default: int) -> "tuple[Optional[int], Optional[str]]":
    """``(seconds to sign for, None)``, or ``(None, error message)``.

    A requested lifetime longer than ``signing.maxValidity`` is refused,
    never quietly shortened, so the caller knows what it got. With none
    requested, ``default`` is used, capped at the limit.
    """
    limit = _max_credential_seconds()
    if valid_seconds is None:
        return min(default, limit), None
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds < 1:
        return None, "Error: valid_seconds must be a whole number of seconds, at least 1."
    if valid_seconds > limit:
        return None, (
            f"Error: valid_seconds may be at most {limit} on this server "
            "(signing.maxValidity in its policy)."
        )
    return valid_seconds, None


def _stopped_here(*judged: Any) -> Optional[Tuple[str, str]]:
    """``(code, words)`` when this server's operator stopped one of ``judged``
    (``vouch revoke``), else None. Each is a credential or a DID."""
    named = [{"issuer": one} if isinstance(one, str) else one for one in judged if one]
    found = refused_by(_revoked_text(), *named)
    return None if found is None else (found[0], words(*found) or found[0])


def _revoked_text() -> Optional[str]:
    """This server's own revoked list, None when it has none."""
    revoked = RevokedList.of(_policy())
    return None if revoked is None else revoked.text()


def _why_refused(outcome: Any) -> Optional[str]:
    """Why a credential did not verify, for the AI assistant that asked. The words
    are ours alone: a reason that names what the credential says of itself, in
    a command to run, is cut short."""
    reason = getattr(outcome, "reason", None)
    if not reason:
        return None
    said = words(reason, getattr(outcome, "revoked_entry", None)) or reason
    start = "the chain's starting point is not trusted"
    return start if said.startswith(start) else said


def _refused(reason: Optional[str]) -> Optional[str]:
    """The JSON refusal that gives ``reason``, or None without one."""
    if reason is None:
        return None
    return json.dumps({"error": "refused", "reason": reason}, separators=(",", ":"))


def _signing_refusal(
    signer_did: str,
    action: str,
    target: str,
    resource: str,
    *,
    subtree: bool = False,
    parent: Any = None,
) -> Optional[str]:
    """The JSON refusal when the policy does not let this server sign the
    statement, else None. Every tool that signs asks this first (see
    :func:`vouch.servers._signing_rules.signing_refusal`)."""
    policy = _policy()
    revoked = _refused(revoked_words(policy, signer_did, parent))
    if revoked is not None:
        return revoked
    problem = signing_refusal(
        policy, signer_did, action, target, resource, subtree=subtree, parent=parent
    )
    if problem is None:
        return None
    refusal = {
        "error": "refused",
        "reason": problem.reason,
        "action": action,
        "target": target,
        "resource": problem.resource,
    }
    fix = _rules_fix(
        problem.reason,
        signer_did,
        action,
        target,
        resource,
        own_did=True,
        grant=problem.grant,
        subtree=subtree,
    )
    if fix:
        refusal["fix"] = fix
    return json.dumps(refusal, separators=(",", ":"))


def _delegatee_refusal(delegatee: str, action: str, target: str, resource: str) -> Optional[str]:
    """The JSON refusal when the rules do not let ``delegatee`` hold a grant
    for ``action`` on ``target``/``resource`` (and everything under it), else
    None.

    The delegate tool hands authority only to a DID the rules name and allow
    to do the same thing, so the model cannot pick who receives it. A ``"*"``
    rule names nobody, so it does not count here.
    """
    revoked = _refused(revoked_words(_policy(), delegatee))
    if revoked is not None:
        return revoked
    named = _policy().rules_naming(delegatee)
    # The excepts of the grants it signs under are asked for its own signature
    # (see _signing_refusal).
    problem = rules_problem(named, delegatee, action, target, resource, subtree=True, chain=())
    if problem is None:
        return None
    reason, checked = problem
    refusal = {
        "error": "refused",
        "reason": reason,
        "action": action,
        "target": target,
        "resource": checked,
        "delegatee": delegatee,
    }
    if not _hides_excepts(reason):
        refusal["fix"] = (
            f"the policy ({_policy().source}) does not allow {delegatee}, the delegatee, this "
            "action on this resource and everything under it. "
            + allow_it(_policy().source, delegatee, action, target, resource, subtree=True)
        )
    return json.dumps(refusal, separators=(",", ":"))


def _tool_trusted_roots() -> Optional[list]:
    """The trusted starting points for a delegation chain: the policy's
    ``trust.roots``, else its issuers and pinned keys. None when the policy
    names none, in which case a chained credential is refused."""
    roots = _policy().trust.chain_roots()
    return list(roots) or None


def _policy_trusted_issuers() -> list:
    """The policy's ``trust.issuers`` and the DIDs of ``trust.keys``."""
    trust = _policy().trust
    return sorted(set(trust.issuers) | set(trust.keys))


def _tool_trusted_issuers() -> frozenset:
    """Issuers the verify, status and freshness tools accept and will fetch
    anything for: the policy's issuers, pinned keys and roots, and this
    server's own DID."""
    trusted = set(_tool_trusted_roots() or [])
    trusted.update(_policy_trusted_issuers())
    own = resolve_signer()
    if own is not None and getattr(own, "did", None):
        trusted.add(own.did)
    return frozenset(trusted)


def _claimed_issuer(credential: object) -> Optional[str]:
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


class _NameGivenTwice(json.JSONDecodeError):
    """A JSON text gives one name twice in an object."""

    def __init__(self, name: Any) -> None:
        super().__init__("a name is given twice", "", 0)
        self.name = name


def _load_json(text: str, parse_constant: Optional[Callable[[str], Any]] = None):
    """``json.loads`` that refuses deeply nested text before parsing it, and a
    name given twice in one object: another reader could take the other one.
    ``parse_constant`` is handed to ``json.loads``, for a caller that refuses
    NaN and Infinity.

    Raises:
        json.JSONDecodeError: the text is not JSON, nests too deeply for the
            verify code to walk, or gives a name twice (``_NameGivenTwice``).
    """
    from vouch.keys import _json_too_deep, _RepeatedMember, _unique_members
    from vouch._limits import MAX_NESTING

    if _json_too_deep(text, MAX_NESTING):
        raise json.JSONDecodeError("nested too deeply", text if isinstance(text, str) else "", 0)
    try:
        return json.loads(text, object_pairs_hook=_unique_members, parse_constant=parse_constant)
    except _RepeatedMember as e:
        raise _NameGivenTwice(e.args[0]) from None
    except RecursionError:
        raise json.JSONDecodeError("nested too deeply", "", 0) from None


def _parse_now(now_iso: Optional[str]):
    """The caller's clock in the strict protocol time grammar, or None for now.

    Raises:
        ValueError: ``now_iso`` is not a protocol time.
    """
    if not now_iso:
        return None
    from vouch.timefmt import parse_protocol_time

    return parse_protocol_time(now_iso)


#: The flag that lets a tool caller's ``now_iso`` stand even when it is far
#: from this server's clock.
ALLOW_CALLER_TIME_FLAG = "--allow-caller-time"

#: What a tool answer says when it used this server's clock instead.
CALLER_TIME_IGNORED = (
    "now_iso was ignored: a caller's time may not be earlier than this server's clock "
    "or more than {skew} seconds ahead of it, so this server's own time was used "
    "(the operator can start the server with " + ALLOW_CALLER_TIME_FLAG + " to allow a "
    "caller's time)"
)

#: How far behind this server's clock a caller's time may be and still be
#: taken as the same moment (the round trip of the call itself).
_CALLER_TIME_LAG_SECONDS = 1


def _tool_clock(now_iso: Optional[str]) -> "tuple[Optional[object], str]":
    """``(the time a verifier tool decides at, a note for the answer)``.

    A tool caller (the model) does not decide how old something is. Its
    ``now_iso`` may only make a check stricter: it is used when it falls
    between this server's clock and the usual clock skew ahead of it. A time
    earlier than this server's clock (which would make a live pass or a
    snapshot look younger) or further ahead is replaced by this server's
    clock, and the note says so, unless the operator started the server with
    --allow-caller-time. None means this server's clock.

    Raises:
        ValueError: ``now_iso`` is not a protocol time.
    """
    from datetime import datetime, timezone

    from vouch.timefmt import MAX_CLOCK_SKEW_SECONDS

    claimed = _parse_now(now_iso)
    if claimed is None:
        return None, ""
    if _ALLOW_CALLER_TIME:
        return claimed, ""
    ahead = (claimed - datetime.now(timezone.utc)).total_seconds()
    if 0 <= ahead <= MAX_CLOCK_SKEW_SECONDS:
        return claimed, ""
    if -_CALLER_TIME_LAG_SECONDS <= ahead < 0:
        return None, ""
    return None, CALLER_TIME_IGNORED.format(skew=MAX_CLOCK_SKEW_SECONDS)


if _MCP_SDK_V2:
    # mcp>=2.0 takes host/port per transport at run() time, not here.
    mcp = _ServerClass("vouch")
else:
    mcp = _ServerClass("vouch", host=_HOST, port=_PORT)


#: The start of the last line of a refusal in plain words: what to do next.
HELP_PREFIX = "What to do: "

#: How a note under a verdict starts. A verdict followed by other lines (a
#: hint that already says what to do) gets no second help.
_NOTE_LINE = "  note: "

#: How a refusal in plain words starts. Only such an answer gets a
#: "What to do" line; every other answer is a result and stays as it was.
_REFUSAL_STARTS = (
    "REJECTED",
    "INVALID",
    "DENY",
    "UNAVAILABLE",
    "STALE",
    "REVOKED",
    "SUSPENDED",
    "UNTRUSTED",
    "NOT REVOCABLE",
    "Error",
    "the policy (",
)


class _Decided(str):
    """An answer whose help, if any, its tool already chose from the fixed
    reason, before any text from the caller was put around it."""


def _answer(text: str, reason: Optional[str] = None) -> str:
    """``text`` with the help for ``reason`` as its last line, when the table
    has help for it. :func:`with_help` then leaves it alone, so text the
    caller sent (a tier name, a tool name) never picks the help."""
    found = help_for(reason) if reason else None
    return _Decided(text if found is None else f"{text}\n{HELP_PREFIX}{found}")


def with_help(answer: Any) -> Any:
    """A tool's answer, with what to do next added when it is a refusal.

    A JSON refusal (``{"error": ...}``) gets ``"help"`` as its last key, and
    ``"code"`` right before it when a grant is the reason; the keys before
    them, ``fix`` among them, stay exactly as they were. A refusal
    in plain words (``REJECTED: ...``, ``DENY ...``) gets one more line,
    ``What to do: <help>``. Both are fixed text from the help table, found
    from the reason, so they never repeat what the caller sent. An answer the
    table has no help for, one that already ends with what to do, or one that
    is no refusal, is given back as it was.
    """
    if isinstance(answer, _Decided):
        return str(answer)
    if not isinstance(answer, str) or not answer:
        return answer
    if answer.startswith("{"):
        try:
            value = json.loads(answer)
        except ValueError:
            return answer
        if not isinstance(value, dict) or "error" not in value or "help" in value:
            return answer
        said = value.get("reason"), value.get("detail")
        added = {"code": code_for(*said), "help": help_for(*said)}
        extra = "".join(
            f",{json.dumps(key)}:{json.dumps(text)}"
            for key, text in added.items()
            if text is not None and key not in value
        )
        if not extra or not answer.endswith("}"):
            return answer
        return f"{answer[:-1]}{extra}}}"
    if not answer.startswith(_REFUSAL_STARTS):
        # A success answer, or a JSON list such as a grant chain, carries the
        # caller's own fields; it is given back exactly as it was.
        return answer
    found = help_for(answer)
    first, *rest = answer.split("\n")
    if found is None and rest and all(line.startswith(_NOTE_LINE) for line in rest):
        # Notes on lines of their own say where a key came from, not what to do.
        found = help_for(first)
    return answer if found is None else f"{answer}\n{HELP_PREFIX}{found}"


def _helped(tool: Any) -> Any:
    """Add what to do next to each refusal ``tool`` answers (see
    :func:`with_help`). What the tool takes, and how the SDK sees it, stay
    the same."""
    if inspect.iscoroutinefunction(tool):

        @functools.wraps(tool)
        async def helped_async(*args: Any, **kwargs: Any) -> Any:
            return with_help(await tool(*args, **kwargs))

        return helped_async

    @functools.wraps(tool)
    def helped(*args: Any, **kwargs: Any) -> Any:
        return with_help(tool(*args, **kwargs))

    return helped


#: Why a request's own ``parent`` is refused while the operator has set one:
#: the caller must not be able to swap the grant for a wider one.
PARENT_NOT_TAKEN = (
    f"the operator of this server set the grant it signs under ({GRANT_ENV}), so a request "
    "cannot name another. Leave 'parent' out."
)


def _operator_grant(signer: Any) -> Under:
    """The grant ``VOUCH_GRANT`` names, for a request that names none.

    Raises:
        OperatorGrantError: it is set and names no usable grant.
    """
    return grant_for(signer.get_did(), own=True)


def _check_grant_at_startup() -> None:
    """Tell the operator now what every request would be told: that the grant
    ``VOUCH_GRANT`` names cannot be used. It is read again for each request.
    A key pasted into the setting by mistake is not repeated."""
    from vouch.tools.scan.finders import hide_secrets

    source = os.environ.get(GRANT_ENV)
    if source is None:
        return
    signer = resolve_signer()
    try:
        path = grant_at_start(source, None if signer is None else signer.get_did())
    except OperatorGrantError as exc:
        logger.warning(
            "%s: %s. Until then, this server signs nothing.",
            exc,
            hide_secrets(exc.path) if exc.path else "(no file)",
        )
    else:
        logger.info("Signing under the grant %s names: %s", GRANT_ENV, hide_secrets(path))


def _which_grant(under: Under) -> str:
    """For a refusal: that the operator's grant is the one it is about. The
    caller is the model, so the answer names no path."""
    return "" if under.path is None else f" (the grant {GRANT_ENV} names)"


def _under_grant(
    signer: Any, action: str, target: str, resource: str, valid_seconds: int
) -> "tuple[int, Optional[str]]":
    """``(how long it may last, None)`` for what cannot carry the grant that
    ``VOUCH_GRANT`` names, else ``(0, why the grant does not cover it)``. It is
    checked like a call that spends nothing, by signing one that is not handed
    out, and it ends no later than the grant."""
    under = NO_GRANT
    try:
        under = _operator_grant(signer)
        if under.parent is None:
            return valid_seconds, None
        revoked = _refused(revoked_words(_policy(), signer.get_did(), under.parent))
        if revoked is not None:
            return 0, revoked
        call = signer.sign(
            {"action": action, "target": target, "resource": resource, "amount": 0},
            valid_seconds=valid_seconds,
            parent_credential=under.parent,
            key_resolver=_policy().trust.keys.get,
            # A probe that is never handed out: the Ed25519 proof is enough.
            post_quantum=False,
        )
    except ValueError as exc:
        return 0, f"Error: {exc}{_which_grant(under)}"
    from vouch.timefmt import parse_protocol_time

    start, end = (parse_protocol_time(call[name]) for name in ("validFrom", "validUntil"))
    return int((end - start).total_seconds()), None


def _parent_argument(parent: Any) -> "tuple[Any, Optional[str]]":
    """``(the grant or grant chain, None)`` from a ``parent`` argument, else
    ``(None, what is wrong with it)``. Given means given: an empty one is
    refused, never read as "no parent"."""
    problem = "'parent' must be a grant or a list of grants."
    if GRANT_ENV in os.environ:
        return None, PARENT_NOT_TAKEN
    if not isinstance(parent, str) or not parent.strip():
        return None, problem
    try:
        value = _load_json(parent)
    except ValueError as exc:
        return None, f"{problem} This is not valid JSON ({exc})"
    return (value, None) if value and isinstance(value, (dict, list)) else (None, problem)


#: Why a call under a job card needs its arguments.
JOB_ARGUMENTS_NEEDED = (
    "this server signs under a job card, so give the call's arguments as 'arguments': "
    "a JSON object with exactly the ones the tool will run with, its defaults filled in"
)
#: Why a call under a job card names no resource of its own.
JOB_RESOURCE_GIVEN = (
    "under a job card the resource is made from 'arguments', so leave 'resource' out"
)
#: Why 'arguments' is refused when there is no job card.
JOB_ARGUMENTS_UNUSED = (
    "'arguments' is only for a call under a job card, and this server signs under none. "
    "Leave it out, and give the resource instead"
)


def _job_refusal(action: str, target: str, refusal: Dict[str, Any]) -> str:
    """The core's refusal of a job call, in its own words, as the JSON
    refusal every signing tool gives: ``code`` and ``help`` are added from
    the help table."""
    out = {"error": "refused", "reason": refusal.get("reason"), "action": action, "target": target}
    if refusal.get("detail"):
        out["detail"] = refusal["detail"]
    return json.dumps(out, separators=(",", ":"))


def _job_resource(
    grant: Any, action: str, target: str, resource: str, arguments: Optional[str]
) -> "tuple[str, Optional[str]]":
    """``(the resource to sign, None)``, else ``("", the answer that refuses)``.

    Under a job card the resource is ``job:<card id>/sha256:<hex>``, made
    from the arguments the tool will run with, as the core's ``toolCall``
    hands them to the tool. When the card is at hand, the core's job check
    runs first, so a call the card does not allow is never signed, and the
    refusal is the core's. Anywhere else it is ``resource`` (default: the
    target).
    """
    from vouch.autosign import _job_card_id, job_call_checked

    def error(problem: str) -> "tuple[str, Optional[str]]":
        return "", f"Error issuing Vouch Credential: {problem}"

    card_id = _job_card_id(grant) if grant is not None else None
    if card_id is None:
        if arguments is not None:
            return error(JOB_ARGUMENTS_UNUSED)
        return resource or target, None
    if arguments is None:
        return error(JOB_ARGUMENTS_NEEDED)
    if resource:
        return error(JOB_RESOURCE_GIVEN)
    try:
        given = _load_json(arguments)
    except ValueError as exc:
        return error(f"'arguments' is not valid JSON ({exc})")
    if not isinstance(given, dict):
        return error("'arguments' must be a JSON object: the names and values of the call")
    try:
        made, refusal = job_call_checked(card_id, grant, action, target, given)
    except ValueError as exc:
        # Arguments the core cannot name (two spellings of one name, a number
        # JSON cannot hold) cannot be the ones a credential signs.
        refusal = {"reason": "arguments do not match the credential", "detail": str(exc)}
    if refusal is not None:
        return "", _job_refusal(action, target, refusal)
    return made, None


@mcp.tool()
@_helped
def sign(
    action: str,
    target: str,
    resource: str = "",
    post_quantum: bool = True,
    valid_seconds: Optional[int] = None,
    parent: OptionalJsonText = None,
    amount: Optional[float] = None,
    arguments: OptionalJsonText = None,
) -> str:
    """Issue a Vouch Credential authorizing a single sensitive action.

    Call this before any authenticated request to an external service. The
    returned credential binds this agent's identity to this exact action and
    resource, so a downstream service can confirm the call was authorized.

    Args:
        action: The verb, e.g. 'read', 'write', 'execute', 'send'.
        target: The service or URL being called.
        resource: The specific object, e.g. 'customer:123'. Defaults to target.
            Signed exactly as given, so it can be the JCS text of a tool
            call's arguments.
        post_quantum: True by default: the credential carries a
            post-quantum proof set, an eddsa-jcs-2022 proof and an ML-DSA
            proof (mldsa44-jcs-2024), each checkable on its own, made with
            the saved post-quantum key. False signs with the Ed25519 key
            alone; verifiers then need requirePostQuantum false.
        valid_seconds: How long the credential stays valid, in seconds.
            Leave it out for the default of five minutes. At most
            signing.maxValidity (default 3600).
        parent: The grant this server's identity was handed, as JSON, or the
            grant chain (a list of grants, root first). Give it when the
            service asks for a grant from its owner. The action, target and
            resource must be inside it. Leave it out when the operator of this
            server set the grant (VOUCH_GRANT): it is then used by itself.
        amount: What this action spends, as a number. A grant with a spending
            cap (maxSpend) needs it on every action: 0 for one that spends
            nothing.
        arguments: Under a job card only: the tool call's arguments, as a JSON
            object. Give exactly the ones the tool will run with, its defaults
            filled in. The resource is made from them, so leave 'resource'
            out. A call the card does not allow is refused here, before
            anything is signed. See job_status for what is used so far.

    Signing needs policy rules that allow the action. Without
    one every request is refused, and the refusal carries a "fix": what the
    owner does to allow it. Show it to them. A call that a rule's "except"
    keeps closed is refused too. So is a call under a grant that lasts longer
    than credential.maxGrantLifetime. A refusal can also carry a "code", one
    fixed word to match on, and "help", what to do next.

    Returns:
        A compact JSON Vouch Credential to attach as a 'Vouch-Credential' header.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    requested = valid_seconds
    valid_seconds, problem = _lifetime(valid_seconds, _default_validity())
    if problem is not None:
        return problem
    under = NO_GRANT
    if parent is not None:
        given, problem = _parent_argument(parent)
        if problem is not None:
            return f"Error issuing Vouch Credential: {problem}"
        under = under._replace(parent=given)
    try:
        if parent is None:
            under = _operator_grant(signer)
        grant = under.parent
        spends = None if amount is None else check_amount(amount)
    except ValueError as exc:
        return f"Error issuing Vouch Credential: {exc}"

    resolved_resource, refused = _job_resource(grant, action, target, resource, arguments)
    if refused is not None:
        return refused

    # Consult the policy rules before signing. A credential is a statement this agent
    # authorised the action; if policy says it may not, there is nothing to
    # attest and no credential is issued. The refusal is structured so a caller
    # can tell it apart from a signing error.
    refusal = _signing_refusal(signer.get_did(), action, target, resolved_resource, parent=grant)
    if refusal is not None:
        return refusal

    intent: Dict[str, Any] = {"action": action, "target": target, "resource": resolved_resource}
    if spends is not None:
        intent["amount"] = spends
    try:
        if grant is not None:
            credential = signer.sign(
                intent,
                valid_seconds=valid_seconds,
                parent_credential=grant,
                key_resolver=_policy().trust.keys.get,
                post_quantum=bool(post_quantum),
            )
        elif post_quantum:
            credential = signer.sign_post_quantum(intent, valid_seconds=valid_seconds)
        elif requested is not None or valid_seconds != getattr(signer, "default_expiry", 300):
            # The caller chose how long this credential lasts, or the limit
            # is shorter than the default.
            credential = signer.sign(intent=intent, valid_seconds=valid_seconds, post_quantum=False)
        else:
            credential = sign_intent(
                action,
                target=target,
                resource=resolved_resource,
                signer=signer,
                extra=None if spends is None else {"amount": spends},
                publish=False,
                post_quantum=False,
            )
        return json.dumps(credential, separators=(",", ":"))
    except Exception as e:
        return f"Error issuing Vouch Credential: {e}{_which_grant(under)}"


@mcp.tool()
@_helped
def verify(
    credential_json: JsonText,
    public_key: OptionalJsonText = None,
    trusted_issuers: str = "",
    expected_action: str = "",
    expected_target: str = "",
    expected_resource: str = "",
) -> str:
    """Verify a Vouch Credential that another agent or service presented.

    This is the receiving side: given a credential (the JSON another party's
    sign produced), confirm the issuer is one this server trusts, then the
    signature, validity window, and intent binding. Any MCP client can call
    this without installing an SDK.

    Only trusted issuers verify: the policy's trust.issuers, trust.keys and
    trust.roots, and this server's own DID, or a
    credential whose delegation chain starts at a trusted root. Anyone can
    make a key and sign with it, so a valid signature from anyone else
    answers "UNTRUSTED ISSUER" and nothing about it is fetched or checked.

    Each short-lived credential (valid 12 hours or less) verifies once per
    server: this server remembers every such credential it accepts until it
    expires, so presenting the same one again answers "this credential was
    already used". Verify a credential when you
    are about to act on it, not as a preview.

    The issuer's key never comes from the caller. This server takes it from
    the issuer itself: a did:key encodes its key, a did:web issuer's key is
    read from its DID document, and for this server's own DID it uses its own
    key. A key that cannot be found means the credential is rejected.

    Args:
        credential_json: The credential as a JSON string.
        public_key: Optional Multikey or JWK. It is used only when the issuer
            is a did:key that encodes exactly this key, where it changes
            nothing. For any other issuer it is ignored, and the answer says
            so: the key comes from the issuer's DID document or this server's
            trust settings, never from this argument.
        trusted_issuers: Optional comma-separated DIDs that narrow this check.
            A credential is then accepted only when its issuer (or, for a
            delegated credential, the start of its chain) is trusted here and
            is also named in this list. It never adds an issuer this server
            does not already trust.
        expected_action: Optional; refuse unless intent.action is exactly this.
        expected_target: Optional; refuse unless intent.target is exactly this.
        expected_resource: Optional; refuse unless intent.resource is exactly
            this (it can be the JCS text of a call's arguments).

    Returns:
        A human-readable verdict: the issuer DID and authorized intent when
        valid, "UNTRUSTED ISSUER" for an issuer this server does not trust, or
        a rejection reason. A credential with no issuer DID is rejected as
        malformed. A delegation grant (an intent that names a delegatee) is
        checked as a grant: the verdict adds its delegatee and the line "This
        is a delegation grant to <delegatee>: it is not a credential for a
        call." A grant is rejected when any expected_* argument is given,
        because a grant never authorizes a call itself. A credential that
        names a parent grant (a sub-grant) adds the line "This is a
        sub-grant: verify it with its grant chain." A JSON list (such as a grant chain) is rejected with a
        line that says to pass one grant or one credential instead.
    """
    # The module-level verify() finds the issuer's key from its DID (or this
    # server's own key for its own DID) and fails closed: a key it cannot
    # find rejects the credential instead of passing it on its shape alone.
    from vouch import verify as verify_credential

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"REJECTED: not valid JSON ({e})"
    if isinstance(credential, list):
        # A grant chain, most likely: say what to pass instead.
        from vouch.delegation.grants import JSON_LIST_HINT

        return f"REJECTED: the credential must be a JSON object\n  {JSON_LIST_HINT}"
    if not isinstance(credential, dict):
        return "REJECTED: the credential must be a JSON object"

    # A credential with no issuer DID is malformed; there is no issuer to
    # trust or distrust.
    issuer = _claimed_issuer(credential)
    if issuer is None or not issuer.startswith("did:") or len(issuer) <= len("did:"):
        return "REJECTED: the credential is malformed (it names no issuer DID)"

    # Trust first: verifying may fetch the issuer's DID document or a status
    # list, and remembers the credential as used. Nothing is fetched,
    # checked or remembered for an issuer this server does not trust.
    if not _verify_trusts(issuer, credential, trusted_issuers):
        return _untrusted_issuer(issuer)

    # The intent the caller expects, on the claimed values first, so a
    # credential for some other call is refused without being used up.
    expected = {
        "action": expected_action,
        "target": expected_target,
        "resource": expected_resource,
    }
    subject = credential.get("credentialSubject")
    claimed_intent = subject.get("intent") if isinstance(subject, dict) else None
    # A grant (an intent that names a delegatee, read as vouch.verify and the
    # guard read it) hands authority on; it never authorizes a call itself.
    grant = _names_delegatee(credential)
    if grant and not is_grant_intent(claimed_intent):
        return f"REJECTED: {MALFORMED_GRANT}"
    if grant and any(expected.values()):
        return f"REJECTED: {GRANT_NOT_A_CALL}"
    mismatch = _intent_mismatch(claimed_intent, expected)
    if mismatch is not None:
        return mismatch

    _caller_key, key_note = _verify_key(issuer, public_key)
    note = f"\n  note: {key_note}" if key_note else ""
    try:
        # The policy decides the rest: its pinned keys (never the DID
        # document for a pinned DID), network.didResolution, the credential
        # limits (maxLifetime, requirePostQuantum, requireSuites) and checks.
        # The caller's key is never handed to the verifier: the issuer's key
        # comes from the policy's pins, the DID itself or its document, so a
        # caller cannot turn off what the policy requires of the issuer.
        outcome = verify_credential(
            # The text as received: the core reads it with its one strict
            # reader (a member named twice is refused).
            credential_json if isinstance(credential_json, str) else credential,
            key_resolver=_own_key_resolver(),
            policy=_verify_policy(),
            status_fetch=_status_fetch,
            # This tool answers whether a credential is genuine, a grant
            # included: a grant is checked as a grant, and the answer says so.
            as_grant=grant,
        )
    except Exception as e:
        # The error type only: an error message may carry fetched data.
        return f"REJECTED: verification error ({type(e).__name__}){note}"

    is_valid, passport = outcome
    if not is_valid or passport is None:
        said = _why_refused(outcome)
        if said:
            return f"REJECTED: {said}{note}"
        return f"REJECTED: signature, validity window, or schema check failed.{note}"

    intent = getattr(passport, "intent", {}) or {}
    issuer = getattr(passport, "issuer", None) or getattr(passport, "sub", "(unknown)")
    mismatch = _intent_mismatch(intent, expected)
    if mismatch is not None:
        return mismatch + note
    verdict = (
        "VERIFIED\n"
        f"  issuer:   {issuer}\n"
        f"  action:   {intent.get('action')}\n"
        f"  target:   {intent.get('target')}\n"
        f"  resource: {intent.get('resource')}"
    )
    if grant:
        delegatee = intent.get("delegatee")
        verdict += (
            f"\n  delegatee: {delegatee}"
            f"\n  This is a delegation grant to {delegatee}: it is not a credential for a call."
        )
    if getattr(passport, "parent_grant_digest", None) is not None:
        # A sub-grant (any digest, an empty string included) verifies on its
        # own; its chain is checked apart.
        from vouch.delegation.grants import SUB_GRANT_NOTE

        verdict += f"\n  {SUB_GRANT_NOTE}"
    return verdict + note


#: What the verify tool says for a grant when the caller names the call it
#: expects: a grant never authorizes a call itself.
GRANT_NOT_A_CALL = (
    "this is a delegation grant, not a credential for a call. The delegatee signs "
    "its own credential for each call: verify that one with expected_action, "
    "expected_target and expected_resource"
)

#: What the verify tool says for an intent that names a delegatee that is not
#: a DID.
MALFORMED_GRANT = "the credential is a malformed grant (its delegatee is not a DID)"

#: What the verify tool says when it does not use the caller's public_key.
KEY_NOT_USED_NOTE = (
    "the public_key given was not used. This server takes an issuer's key from "
    "the issuer's DID document or from its own trust settings, and uses "
    "public_key only for a did:key issuer that encodes exactly that key."
)


def _did_key_encodes(issuer: object, key: object) -> bool:
    """True when ``issuer`` is a did:key that encodes exactly ``key``."""
    if not isinstance(issuer, str) or not issuer.startswith("did:key:"):
        return False
    from vouch.verifier import _coerce_ed25519_public_key, _matching_did_key, _resolve_did_key

    try:
        given = _coerce_ed25519_public_key(key)
    except Exception:  # noqa: BLE001 - an unusable key encodes nothing
        return False
    encoded = _resolve_did_key(issuer)
    if given is None or encoded is None:
        return False
    return _matching_did_key(given, encoded) is not None


def _verify_key(issuer: str, public_key: Optional[str]) -> "tuple[Optional[str], Optional[str]]":
    """``(key to pass to the verifier, note)`` for the tools that check a
    credential from an issuer (verify, check_intent_freshness).

    The caller's key is passed on only when the issuer is a did:key that
    encodes exactly that key. Any other key is dropped, with a note saying so,
    and the issuer's key is found from the issuer itself.
    """
    if public_key is None or (isinstance(public_key, str) and not public_key.strip()):
        return None, None
    if _did_key_encodes(issuer, public_key):
        return public_key, None
    return None, KEY_NOT_USED_NOTE


#: What verify_authority_state and verify_disconnected_edge add when the key
#: they were given is not one the issuer's DID shows to be its own.
KEY_NOT_BOUND_LINE = (
    "the signature was checked under the given public_key only; that key was not "
    "checked against the issuer, so this does not show the issuer signed it"
)


def _same_key(given: Any, key: Any) -> bool:
    """Whether two Ed25519 keys are one. A did:key counts as the key in it."""
    from vouch.verifier import _resolve_did_key, _same_ed25519

    one, other = (
        _resolve_did_key(k.strip())
        if isinstance(k, str) and k.strip().startswith("did:key:")
        else k
        for k in (given, key)
    )
    return one is not None and other is not None and _same_ed25519(one, other)


def _is_key_of(did: str, key: Any) -> bool:
    """Whether ``key`` is the one the policy pins for ``did``, or the one a
    did:key ``did`` encodes."""
    return any(_same_key(key, pin.ed25519) for pin in _pins_of(did)) or (
        did.startswith("did:key:") and _same_key(key, did)
    )


@functools.lru_cache(maxsize=4096)
def _as_compared(did: str) -> str:
    """The one form of all the ways to write ``did``."""
    entry = json.dumps({"version": 1, "revoked": [{"did": did}]})
    found = refused_by(entry, {"issuer": did})
    return found[1] if found is not None and found[0] == "revoked_here:agent" else did


def _pins_of(*dids: Any) -> List[Any]:
    """The keys the policy pins for ``dids``, however each is written."""
    named = {_as_compared(did) for did in dids if isinstance(did, str)}
    return [pin for did, pin in _policy().trust.keys.items() if _as_compared(did) in named]


def _issuers_of(credential: Any) -> List[Any]:
    """Whom a credential names as its issuer (a live pass may name several)."""
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    named = issuer if isinstance(issuer, list) else [issuer]
    return [one.get("id") if isinstance(one, dict) else one for one in named]


def _against_the_pin(credential: Any, key: Any) -> Optional[str]:
    """Why ``key`` cannot be the key of who signed ``credential``: the policy
    pins keys for the issuers it names, and this is none of them. None when no
    pin says so."""
    from vouch.verifier import REASON_POLICY_KEY_NOT_PINNED

    pins = _pins_of(*_issuers_of(credential))
    if not pins or any(_same_key(key, pin.ed25519) for pin in pins):
        return None
    return REASON_POLICY_KEY_NOT_PINNED


def _held_to_the_pin(credential: Any, key: Any, mldsa: Any = None) -> "tuple[Any, Optional[str]]":
    """``(the credential to check, None)`` for a tool that is given the
    issuer's ``key`` (and perhaps its ``mldsa`` one) and checks one proof, or
    ``(.., why not)`` when the policy pins another key, or asks for a
    post-quantum proof that is not there or does not verify. Once a proof set
    is checked, its Ed25519 proof is left."""
    from vouch.policy import PinnedKey
    from vouch.verifier import REASON_POLICY_KEY_NOT_PINNED, _coerce_mldsa_public_key

    unpinned = _against_the_pin(credential, key)
    if unpinned is not None:
        return credential, unpinned
    policy = _policy()
    pin = next(iter(_pins_of(*_issuers_of(credential))), None)
    asked = policy.credential.require_post_quantum or policy.credential.require_suites
    if not asked and (pin is None or not (pin.mldsa or pin.slhdsa128)):
        return credential, None
    if mldsa and pin is not None and pin.mldsa:
        try:
            same = _coerce_mldsa_public_key(mldsa) == _coerce_mldsa_public_key(pin.mldsa)
        except (TypeError, ValueError):
            same = False
        if not same:
            return credential, REASON_POLICY_KEY_NOT_PINNED
    elif mldsa and pin is not None:
        return credential, "the policy pins no ML-DSA key for this issuer"
    elif mldsa:
        pin = PinnedKey(ed25519=key, mldsa=mldsa)
    refusal = _post_quantum_refusal(credential, pin)
    if refusal is not None or not isinstance(credential.get("proof"), list):
        return credential, refusal
    return dict(credential, proof=_ed25519_proof(credential)), None


def _ed25519_proof(credential: Dict[str, Any]) -> Any:
    """The credential's Ed25519 proof: the only one, or the one in its set."""
    proof = credential.get("proof")
    if not isinstance(proof, list):
        return proof
    return next(
        (p for p in proof if isinstance(p, dict) and p.get("cryptosuite") == "eddsa-jcs-2022"),
        None,
    )


def _own_key_resolver():
    """A ``did -> key`` resolver that knows only this server's own DID.

    It answers for a DID other than a did:key (which encodes its own key), so
    a credential this server signed under a did:web it has not published yet
    still verifies here. Every other DID is left to DID resolution.
    """
    own = resolve_signer()
    own_did = getattr(own, "did", None) if own is not None else None
    if not own_did or own_did.startswith("did:key:"):
        return None
    try:
        own_key = own.get_public_key_multikey()
    except Exception:  # noqa: BLE001 - no usable own key: resolve as usual
        return None

    def resolve(did: str) -> Optional[str]:
        return own_key if did == own_did else None

    return resolve


def _key_source() -> Any:
    """Where the tools that check a signature themselves find an issuer's
    key, as ``verify`` does: the key the policy pins (its only one), this
    server's own, the one a did:key carries, else the issuer's DID document,
    where network.didResolution and network.fetchHosts let them look."""
    from vouch.verifier import _KeySource, _webvh_record

    policy = _policy()
    pins = policy.trust.keys
    return _KeySource(
        trusted_keys={did: key.ed25519 for did, key in pins.items()},
        key_resolver=_own_key_resolver(),
        mldsa_key_resolver=lambda did: pins[did].mldsa if did in pins else None,
        slhdsa128_key_resolver=lambda did: pins[did].slhdsa128 if did in pins else None,
        allow_did_resolution=policy.network.did_resolution,
        fetch_budget_seconds=policy.network.fetch_budget,
        fetch_hosts=policy.network.fetch_hosts,
        webvh_record=_webvh_record(None),
    )


def _signed_by(issuer: str, status_list: Dict[str, Any], now: Any) -> bool:
    """Whether its issuer signed this status list, with every proof the
    policy requires. How old it may be is for the caller to judge."""
    from vouch import timefmt
    from vouch.verifier import _status_list_passes

    policy = _policy().credential
    return _status_list_passes(
        status_list,
        _key_source(),
        [issuer],
        timefmt.resolve_now(now),
        policy.clock_skew,
        policy.require_post_quantum,
        list(policy.require_suites or ()),
        any_window=True,
    )


def _status_fetch(url: str, **options: Any) -> Any:
    """Fetch a status list through the guarded fetcher (the status list
    module's, looked up on each call)."""
    from vouch.status import list as status_list_module

    return status_list_module._default_fetch(url, **options)


_status_fetch.shares_cache = True  # type: ignore[attr-defined]


def _verify_policy():
    """The policy the checking tools verify under: the server's policy,
    with this server's own DID trusted as an issuer (the tools accept it,
    see ``_tool_trusted_issuers``).

    Its rules are left out. In this server's policy they say what this
    server may sign, and a checking tool answers whether a credential is
    genuine and still good, whatever it is for. A caller who wants the
    target checked passes ``expected_target``."""
    import dataclasses

    from vouch.policy import RuleSet

    policy = dataclasses.replace(_policy(), rules=RuleSet())
    own = resolve_signer()
    own_did = getattr(own, "did", None) if own is not None else None
    trust = policy.trust
    if not own_did or own_did in trust.issuers or own_did in trust.keys:
        return policy
    return dataclasses.replace(
        policy, trust=dataclasses.replace(trust, issuers=tuple(trust.issuers) + (own_did,))
    )


def _named_issuers(explicit: object) -> Optional[set]:
    """The DIDs a caller named in ``trusted_issuers``, or None when it named
    none. A bare domain means its did:web, as in the policy's trust.roots."""
    if not isinstance(explicit, str) or not explicit.strip():
        return None
    from vouch.trusted_roots import TrustedRootError, normalize_root

    named = set()
    for raw in explicit.split(","):
        entry = raw.strip()
        if not entry:
            continue
        try:
            named.add(normalize_root(entry))
        except TrustedRootError:
            named.add(entry)
    return named


def _verify_trusts(issuer: Optional[str], credential: dict, explicit: str) -> bool:
    """True when ``verify`` may check a credential from ``issuer``.

    The trusted set is the policy's issuers, pinned keys and roots, and this
    server's DID. A credential with a delegation chain also counts when the
    chain starts at a trusted root (the verifier then checks the whole chain
    against those roots). An explicit list only narrows: the issuer, or the
    start of the chain, must be trusted here and also named in the list. It
    never adds trust.
    """
    if issuer is None:
        return False
    allowed = set(_tool_trusted_issuers())
    roots = set(_tool_trusted_roots() or [])
    named = _named_issuers(explicit)
    if named is not None:
        allowed &= named
        roots &= named
    if issuer in allowed:
        return True
    subject = credential.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    if isinstance(chain, list) and chain and isinstance(chain[0], dict):
        root = chain[0].get("issuer")
        return isinstance(root, str) and root in roots
    return False


def _untrusted_issuer(issuer: Optional[str]) -> str:
    from vouch.verifier import shown_did

    shown = shown_did(issuer) if issuer else "(unnamed)"
    return (
        f"UNTRUSTED ISSUER: {shown} is not a trusted issuer here, so the credential was "
        "not checked. Add it to trust.issuers in the policy (or trust.roots) to accept it."
    )


def _intent_mismatch(intent: object, expected: dict) -> Optional[str]:
    """A rejection when ``intent`` differs from a non-empty expected field."""
    intent = intent if isinstance(intent, dict) else {}
    for field in ("action", "target", "resource"):
        want = expected.get(field)
        if want and intent.get(field) != want:
            return f"REJECTED: intent.{field} is not the expected {field}"
    return None


@mcp.tool()
def create_session(
    purpose: str,
    valid_seconds: int = 3600,
    decay_lambda: float = 0.0005,
    initial_trust: float = 1.0,
) -> str:
    """Issue a trust-decaying live pass (Heartbeat Protocol).

    Unlike a plain long-lived credential, a live pass carries a trust
    value that decays over time (Trust Entropy). A verifier recomputes the
    current trust with compute_trust_at and can refuse a high-stakes action
    once trust falls below a threshold, unless the session is refreshed.

    Args:
        purpose: What the session is for, e.g. 'calendar_access'.
        valid_seconds: live_pass lifetime in seconds (default 3600, at most
            signing.maxValidity).
        decay_lambda: Trust decay rate per second (default 0.0005). It must
            be greater than 0 and at most 1, so trust always decays.
        initial_trust: Starting trust, from 0 to 1 (default 1.0).

    Issuing needs policy rules that allow this server's DID the
    action 'create_session' on target 'session' with the purpose as the
    resource.

    Returns:
        A compact JSON live pass with an eddsa-jcs-2022 proof.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    valid_seconds, problem = _lifetime(valid_seconds, 3600)
    if problem is not None:
        return problem
    problem = _session_values_problem(decay_lambda, initial_trust)
    if problem is not None:
        return problem
    call = ("create_session", "session", purpose)
    refusal = _signing_refusal(signer.get_did(), *call)
    if refusal is None:
        valid_seconds, refusal = _under_grant(signer, *call, valid_seconds)
    if refusal is not None:
        return refusal
    try:
        from vouch.crypto import data_integrity
        from vouch.credential import build_live_pass

        live_pass = build_live_pass(
            subject_did=signer.did,
            vitals_dids=[signer.did],
            decay_lambda=decay_lambda,
            initial_trust=initial_trust,
            max_ttl_seconds=valid_seconds,
            scope=[purpose],
            valid_seconds=valid_seconds,
        )
        proof = data_integrity.build_proof(
            live_pass,
            private_key=signer._raw_priv,
            verification_method=signer.verification_method_id(),
        )
        live_pass["proof"] = proof
        return json.dumps(live_pass, separators=(",", ":"))
    except Exception as e:
        return f"Error creating session: {e}"


#: The fastest trust decay create_session signs, per second. At this rate
#: trust falls to about a third of its start in one second.
MAX_DECAY_LAMBDA = 1.0


def _finite_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _session_values_problem(decay_lambda: object, initial_trust: object) -> Optional[str]:
    """The error for a decay rate or starting trust create_session must not
    sign, else None. Trust starts from 0 to 1 and always decays."""
    if not _finite_number(initial_trust) or not 0 <= float(initial_trust) <= 1:
        return "Error: initial_trust must be a number from 0 to 1."
    if not _finite_number(decay_lambda) or not 0 < float(decay_lambda) <= MAX_DECAY_LAMBDA:
        return (
            "Error: decay_lambda must be a number greater than 0 and at most "
            f"{MAX_DECAY_LAMBDA:g} (per second), so trust decays."
        )
    return None


@mcp.tool()
@_helped
def check_revocation(credential_json: JsonText) -> str:
    """Check whether a credential, a grant or a grant chain was taken back.

    Reads the BitstringStatusList entries (credentialStatus) of the credential
    and of every grant above it and, only when it starts at an issuer this
    server trusts (the policy's trust section, the trusted roots, or this
    server itself), verifies all of them, fetches the status lists through the
    guarded fetcher, checks that each list is signed by the right issuer and is
    inside its validity window, and reads the bits. Anything that cannot be
    checked is reported as UNAVAILABLE, never ACTIVE.

    Args:
        credential_json: The credential as a JSON string. A grant that was
            given under another grant comes as its whole chain: a JSON list,
            the first grant first, as ``delegate`` returns it.

    Returns:
        'ACTIVE', 'REVOKED', 'SUSPENDED', 'UNAVAILABLE', 'UNTRUSTED ISSUER',
        'INVALID', or a note that nothing in it is individually revocable
        (no credentialStatus attached).
    """
    try:
        given = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"Error: not valid JSON ({e})"
    chain = given if isinstance(given, list) else [given]
    if not chain or not all(isinstance(one, dict) for one in chain):
        return "Error: the credential must be a JSON object, or a list of grants"

    stopped = _stopped_here(*chain)
    if stopped is not None:
        answers = {"revoked_list_unavailable": "UNAVAILABLE", "malformed_credential": "INVALID"}
        return f"{answers.get(stopped[0], 'REVOKED')}: {stopped[1]}."

    first = _statement(chain[0])
    if len(chain) == 1 and first.get("parentGrantDigest") is not None:
        return (
            "UNAVAILABLE: this grant was given under another grant, which may have been taken "
            "back. Pass the whole grant chain, the first grant first."
        )
    # Trust first: nothing is fetched for an issuer this server does not trust.
    issuer = _chain_start(chain[0])
    if issuer is None or issuer not in _tool_trusted_issuers():
        return (
            "UNTRUSTED ISSUER: this server only checks credentials from issuers in "
            "trust.issuers or trust.roots in the policy."
        )
    broken = _broken_chain(chain) if len(chain) > 1 else None
    if broken is not None:
        return f"INVALID: {broken}, so its status was not trusted."
    if len(_status_lists(chain)) > MAX_STATUS_LISTS:
        return f"UNAVAILABLE: these grants name more than {MAX_STATUS_LISTS} status lists."

    # The first grant first. One that does not verify ends it: nobody vouches
    # for what is below it, so nothing is looked up for that.
    ends = time.monotonic() + _policy().network.fetch_budget
    found = []
    for number, one in enumerate(chain, 1):
        try:
            outcome = _with_status(
                one, start=issuer if number > 1 else None, budget=ends - time.monotonic()
            )
        except Exception:  # noqa: BLE001 - fixed answer; never echo what was fetched
            found.append("UNAVAILABLE")
            break
        if outcome[0]:
            continue
        reason = (outcome.reason or "").replace("delegation_", "", 1)
        answer = _STATUS_ANSWERS.get(reason)
        no_key = reason in (REASON_NO_KEY, "issuer_key_unresolved")
        if no_key and not outcome.key_not_listed and _looks_up_a_key(one):
            # Its site may be down, or the time for look-ups may be over.
            found.append("UNAVAILABLE")
            break
        if answer is None:
            why = _why_refused(outcome)
            why = f" ({why})" if why else ""
            return f"INVALID: the credential did not verify{why}, so its status was not trusted."
        found.append(f"{answer}: grant {number} of {len(chain)}" if len(chain) > 1 else answer)
        if answer == "REVOKED":
            break
    for answer in ("REVOKED", "SUSPENDED"):
        said = next((one for one in found if one.startswith(answer)), None)
        if said is not None:
            return said
    if found:
        return "UNAVAILABLE: revocation status could not be checked."
    if not any(one.get("credentialStatus") for one in _with_grants_above(chain)):
        return "NOT REVOCABLE: it verified, but it has no credentialStatus entry to look up."
    return "ACTIVE"


#: What a refusal over a status, the credential's or a grant's above it, is
#: called.
_STATUS_ANSWERS = {
    "revoked": "REVOKED",
    "suspended": "SUSPENDED",
    "status_unavailable": "UNAVAILABLE",
}


#: The most status lists one answer looks up, as a guard does for one call.
MAX_STATUS_LISTS = 32


def _status_lists(chain: List[Dict[str, Any]]) -> Set[str]:
    """The addresses of every status list these credentials name."""
    entries = []
    for one in _with_grants_above(chain):
        status = one.get("credentialStatus")
        entries += _dicts(status if isinstance(status, list) else [status])
    urls = (entry.get("statusListCredential") for entry in entries)
    return {url for url in urls if isinstance(url, str)}


def _looks_up_a_key(credential: Dict[str, Any]) -> bool:
    """Whether some issuer here publishes its key on a website."""
    issuers = [_claimed_issuer(one) for one in _with_grants_above([credential])]
    return any(did_host(did) is not None for did in issuers)


class _Unpinned:
    """The versions of did:webvh logs seen so far. A verification keeps those
    of its trusted roots for good; the issuers of a chain handed to a tool are
    not worth that."""

    def get(self, did: str) -> Any:
        return did_webvh.DEFAULT_RECORD.get(did)

    def put(self, did: str, version_id: str) -> None:
        did_webvh.DEFAULT_RECORD.put(did, version_id)


def _statement(credential: Dict[str, Any]) -> Dict[str, Any]:
    subject = credential.get("credentialSubject")
    return subject if isinstance(subject, dict) else {}


def _links(credential: Dict[str, Any]) -> List[Any]:
    chain = _statement(credential).get("delegationChain")
    return chain if isinstance(chain, list) else []


def _with_grants_above(chain: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The credentials, and the grants they carry in their own chains."""
    held = [link.get("parentCredential") for one in chain for link in _dicts(_links(one))]
    return [*chain, *_dicts(held)]


def _dicts(values: List[Any]) -> List[Dict[str, Any]]:
    return [value for value in values if isinstance(value, dict)]


def _chain_start(credential: Dict[str, Any]) -> Optional[str]:
    """Whose authority a credential starts from: the first issuer of the chain
    it carries when the policy lets such callers in, else its own issuer."""
    links = _links(credential)
    issuer = _claimed_issuer(credential)
    if links and issuer not in _tool_trusted_issuers() and _policy().trust.delegates_accepted:
        return _claimed_issuer(links[0])
    return issuer


def _broken_chain(chain: List[Dict[str, Any]]) -> Optional[str]:
    """Why these grants are not one chain, from the first one down, or None.
    Fixed words: the grants were not verified yet."""
    from vouch.delegation.grants import check_grant_chain

    for grant in chain:
        if not is_grant_intent(_statement(grant).get("intent")):
            return "a grant chain holds grants only"
    # What the last receiver may do. A grant that ends at a replica is a whole
    # chain, and only handing it on is not allowed.
    intent = {k: v for k, v in _statement(chain[-1])["intent"].items() if k != "delegatee"}
    try:
        check_grant_chain(chain, intent)
    except (ValueError, TypeError):
        return "these grants are not one chain, each given under the one before it"
    return None


def _with_status(credential: Dict[str, Any], *, start: Optional[str], budget: float) -> Any:
    """Verify one credential under this server's policy, its status included,
    with ``budget`` seconds left to fetch in. ``start`` is given for a grant
    below the first one of a chain, and says where that chain starts: such a
    grant was given by the receiver of the grant before it, whom no policy has
    to name."""
    import dataclasses

    from vouch import verify as verify_credential
    from vouch.policy import TrustPolicy

    policy = _verify_policy()
    # These checks exist to read the status, so the status check is on here
    # whatever checks.revocation says; every other policy setting (pinned
    # keys, DID resolution, credential limits) applies.
    checks = dataclasses.replace(policy.checks, revocation=True)
    limits, trust = policy.credential, policy.trust
    grant = is_grant_intent(_statement(credential).get("intent"))
    if grant:
        # A grant is no call: it may last long and leave out what it is for.
        checks = dataclasses.replace(checks, require_resource=False, chain="auto")
        limits = dataclasses.replace(limits, max_lifetime=float("inf"))
    if start is not None:
        trust = TrustPolicy(keys=trust.keys, allow_any_issuer=True)
    policy = dataclasses.replace(policy, checks=checks, credential=limits, trust=trust)
    return verify_credential(
        credential,
        as_grant=grant,
        key_resolver=_own_key_resolver(),
        policy=policy,
        check_status=True,
        status_fetch=_status_fetch,
        fetch_budget_seconds=max(0.0, budget),
        trusted_root=None if start is None else [start, _claimed_issuer(credential)],
        did_webvh_record=None if start is None else _Unpinned(),
        # Reading the status does not use the credential up.
        replay_store=False,
    )


@mcp.tool()
@_helped
def get_identity() -> str:
    """Return this agent's DID (Decentralized Identifier)."""
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    return f"Agent DID: {signer.did}"


#: What job_status says when this server signs under no job card.
NO_JOB_CARD = (
    "This server signs under no job card, so there are no job counts to show. "
    "A job card is the one grant an owner signs for a whole job (vouch job)."
)


def _card_at_hand(
    signer: Any, grant: Any, *, operator: bool
) -> "tuple[Optional[Dict[str, Any]], Optional[str]]":
    """``(the job card, None)`` from the grant this server signs under, else
    ``(None, why there is none to show)``. The card counts only when its
    owner's proof holds and the grant it hands down ends at this server. A
    card the caller passes (not the operator's) counts only when its owner is
    one this server's policy trusts, so a card made up to name another job's
    counter shows nothing of it."""
    from vouch.job._rules import card_id_of, job_of, rule

    chain = list(grant) if isinstance(grant, (list, tuple)) else [grant]
    card = chain[0] if chain and isinstance(chain[0], dict) else None
    if job_of(card) is None:
        granted = _intent_of(chain[-1]).get("resource")
        if isinstance(granted, str) and card_id_of(granted) is not None:
            return None, (
                "The grant this server signs under is below a job card, but the card itself is not "
                "here. Give the whole grant chain, the card first."
            )
        return None, NO_JOB_CARD
    if _intent_of(chain[-1]).get("delegatee") != signer.get_did():
        return None, "The grant this server signs under is not for this server's DID."
    try:
        # The owner's proofs: both, when the card names an ML-DSA key.
        issuer = rule("job.cardVerify", card=card)["owner"]
        holds = True
    except Exception:  # noqa: BLE001 - a card that cannot be checked is no card
        holds = False
    if not holds:
        return None, "The job card's signature does not check out, so it is not shown."
    if not operator and issuer not in set(_tool_trusted_roots() or []) | set(
        _policy_trusted_issuers()
    ):
        return None, (
            "The job card's owner is not one this server's policy trusts, so the card is not "
            "shown. The operator can add the owner to trust.roots, or set VOUCH_GRANT to the card."
        )
    return card, None


def _intent_of(grant: Any) -> Dict[str, Any]:
    subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return intent if isinstance(intent, dict) else {}


@mcp.tool()
@_helped
def job_status(parent: OptionalJsonText = None) -> str:
    """Show the job card this server signs under, in plain words: how much of
    each limited line is used, the helpers that called under it, and the
    calls that wait for the owner's yes.

    Only the card's owner can say yes to a waiting call (vouch job approve N)
    or stop the job (vouch revoke), on their own computer, with their own key.
    No tool here does either, since this server never holds the owner's key.

    Args:
        parent: The grant chain this server signs under (the job card first),
            as for sign. Leave it out when the operator of this server set
            the grant (VOUCH_GRANT).

    Returns:
        The card's title, the family, the counts and the open requests, one
        per line.
    """
    from vouch.job import FileJobStore
    from vouch.job._report import report_lines
    from vouch.job._rules import job_of

    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    if parent is not None:
        grant, problem = _parent_argument(parent)
        if problem is not None:
            return f"Error: {problem}"
    else:
        try:
            grant = _operator_grant(signer).parent
        except ValueError as exc:
            return f"Error: {exc}"
    if grant is None:
        return NO_JOB_CARD
    card, why = _card_at_hand(signer, grant, operator=parent is None)
    if card is None:
        return str(why)
    store_id = str((job_of(card).get("countedAt") or {}).get("store") or "")
    try:
        state = FileJobStore(store_id).read()
    except ValueError:
        return (
            f'The job card "{job_of(card).get("title", "")}" is counted at store {store_id}, '
            "which is not on this computer, so its counts cannot be shown here."
        )
    from vouch.delegation.grants import grant_digest

    stopped = bool(state.get("stopped")) or grant_digest(card) in (state.get("stoppedCards") or [])
    lines = report_lines(store_id, card, state, stopped=stopped)
    if any(not r.get("used") and not r.get("approved") for r in state.get("requests") or []):
        lines.append(
            "Only the owner can say yes to a waiting request, on their own computer: "
            "vouch job approve <number>"
        )
    return "\n".join(lines)


# Disconnected-edge / DTN trust surface (PAD-106 to PAD-124). These let an MCP
# client make offline-first trust decisions: the bounded-staleness revocation gate,
# and authenticity checks for the disconnected-edge credential types.

_DISCONNECTED_EDGE_TYPES = {
    "FreshnessToken",
    "ChannelGeometryPresenceAttestation",
    "EphemerisScopedGrantCredential",
    "RangeObservationCredential",
    "ProofOfLocationCredential",
    "BeamPresenceAttestation",
    "ConditionalRevocationCredential",
    "RevocationAccumulatorRoot",
    "ValiditySetRootCredential",
    "DistressAttestation",
    "TrustStateUpdate",
    "KeyContinuityPredelegation",
    "ContinuityApproval",
    "TimeQualityAttestation",
    "AutonomyDecaySchedule",
    "IntegrityRiskAttestation",
    "SharedPerceptionClaim",
    "InteractionAttestation",
    "BundleTrustCredential",
    "BundleCustodyTransfer",
}


@mcp.tool()
@_helped
def evaluate_freshness(
    tier: str = "critical",
    snapshot_json: OptionalJsonText = None,
    now_iso: Optional[str] = None,
) -> str:
    """Decide if a revocation snapshot is fresh enough for a disconnected action.

    Bounded-staleness revocation gate (PAD-106) for delay-tolerant / offline use:
    a verifier that cannot fetch a live status list weighs the age of the snapshot
    it holds against the consequence of the action, and fails closed when the view
    is too old. A routine beacon tolerates a 30-day-old snapshot; a critical
    maneuver does not (1-hour default budget).

    Args:
        tier: Consequence tier: 'routine', 'sensitive', or 'critical' (default).
            An unknown tier is treated as 'critical' (fail-closed).
        snapshot_json: The last-synced BitstringStatusListCredential as a JSON
            string, or omitted if no snapshot is held (allows only 'routine').
            It is used only when its issuer is trusted here
            (the policy's trust section, or this server) and its
            signature verifies; otherwise it counts as no snapshot.
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to
            now. A time earlier than this server's clock, or more than two
            minutes ahead of it, is ignored (and the answer says so) unless
            the operator started the server with --allow-caller-time.

    Returns:
        'ALLOW' or 'DENY' with the reason (snapshot age vs. the tier budget).
    """
    from vouch.status.list import evaluate_freshness as _eval

    snapshot = None
    if snapshot_json:
        try:
            snapshot = _load_json(snapshot_json)
        except json.JSONDecodeError as e:
            return f"Error: snapshot_json is not valid JSON ({e})"

    try:
        now, clock_note = _tool_clock(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"

    # A snapshot only counts when a trusted issuer signed it. Anything else is
    # treated as no snapshot at all (so only 'routine' can still be allowed).
    note = ""
    if snapshot is not None:
        issuer = _claimed_issuer(snapshot)
        if issuer is None or issuer not in _tool_trusted_issuers():
            snapshot, note = None, "the snapshot's issuer is not trusted, so it was not used"
        elif not _signed_by(issuer, snapshot, now):
            snapshot, note = (
                None,
                "the snapshot's signature does not check out the way the policy asks, so it was not used",
            )
        else:
            stopped = _stopped_here(snapshot)
            if stopped is not None:
                snapshot, note = None, f"{stopped[1]}, so the snapshot was not used"

    verdict = _eval(tier=tier, snapshot=snapshot, now=now)
    mark = "ALLOW" if verdict.allow else "DENY"
    reason = f"{verdict.reason} ({note})" if note else verdict.reason
    clock = f"\n  note: {clock_note}" if clock_note else ""
    return f"{mark} (tier={verdict.tier}): {reason}{clock}"


@mcp.tool()
@_helped
def check_intent_freshness(
    credential_json: JsonText,
    last_pulse: str,
    tier: str = "high",
    escrow_public_key: OptionalJsonText = None,
    public_key: OptionalJsonText = None,
    now_iso: Optional[str] = None,
) -> str:
    """Decide if a reasoned action's intent seal is fresh enough for its tier.

    Event-triggered intent recheck (the secondary seal). A heartbeat proves an
    agent is still running; it does not prove the agent's intent is current at the
    moment of a sensitive action. Someone who knows the pulse interval could time a
    sensitive action to land in the gap between two heartbeats, riding on an intent
    sealed earlier.

    The credential's own signature is checked first, under the issuer's own
    key: the key a did:key issuer encodes, the DID document of a did:web
    issuer this server trusts, or this server's own key for its own DID. For
    a sensitive tier the seal must be one an escrow witnessed: the
    escrow receipt must verify with ``escrow_public_key`` and name this agent,
    its deposit time must come after the last heartbeat boundary and recently
    enough, and the action's time must be the verifier's current time.

    Args:
        credential_json: A ReasonedActionCredential as a JSON string, carrying
            an escrow receipt in its justification block.
        last_pulse: The most recent heartbeat boundary as 'YYYY-MM-DDTHH:MM:SSZ'.
        tier: Consequence tier: 'routine', 'low', 'medium', 'high' (default), or
            'critical'. Routine, low, and medium do not require a fresh seal.
        escrow_public_key: The escrow's Ed25519 key (Multikey or JWK). Required
            for 'high' and 'critical'.
        public_key: Optional Multikey or JWK. It is used only when the issuer
            is a did:key that encodes exactly this key. For any other issuer
            it is ignored, and the answer says so, as in ``verify``.
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to
            now. A time earlier than this server's clock, or more than two
            minutes ahead of it, is ignored (and the answer says so) unless
            the operator started the server with --allow-caller-time.

    Returns:
        'FRESH' when the seal is current for the tier, 'STALE' with the stable
        reason string (for example 'intent_seal_stale:...'), or 'REJECTED' when
        the credential does not verify.
    """
    from vouch.heartbeat.intent import (
        TIER_CRITICAL,
        TIER_HIGH,
        TIER_LOW,
        TIER_MEDIUM,
        TIER_ROUTINE,
        verify_intent_freshness,
    )
    from vouch.profiles.reasoning import ReasonedActionError, check_reasoned_action

    tiers = {
        "routine": TIER_ROUTINE,
        "low": TIER_LOW,
        "medium": TIER_MEDIUM,
        "high": TIER_HIGH,
        "critical": TIER_CRITICAL,
    }
    # A tier name this tool does not know is the strictest one.
    tier_value = tiers.get(tier.lower(), TIER_CRITICAL)

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"Error: credential_json is not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "Error: the credential must be a JSON object"
    try:
        now, clock_note = _tool_clock(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"

    issuer = _claimed_issuer(credential)
    # The Ed25519 proof of a set names the key; the post-quantum ones are
    # checked below with the policy's pinned keys.
    ed_member = _ed25519_proof(credential)
    vm = ed_member.get("verificationMethod") if isinstance(ed_member, dict) else None
    if issuer is None or not isinstance(vm, str):
        return "REJECTED: invalid_proof"
    # Trust first, for every issuer, a did:key included: a did:key carries
    # its own key, so anyone can make one. Nothing is checked or fetched for
    # an issuer this server does not trust.
    if issuer not in _tool_trusted_issuers():
        return _untrusted_issuer(issuer)
    stopped = _stopped_here(credential)
    if stopped is not None:
        return f"REJECTED: {stopped[1]}"
    # The agent's key comes from the issuer, never from the caller: the
    # caller's key counts only for a did:key that encodes exactly that key.
    agent_key, key_note = _verify_key(issuer, public_key)
    note = f"\n  note: {key_note}" if key_note else ""
    if clock_note:
        note += f"\n  note: {clock_note}"
    if agent_key is None:
        agent_key = _key_source().keys(issuer, vm, None).ed25519
        if agent_key is None:
            return f"REJECTED: {NO_ISSUER_KEY}{note}"

    pq_refusal = _post_quantum_refusal(credential, _policy().trust.keys.get(issuer))
    if pq_refusal is not None:
        return _answer(f"REJECTED (tier={tier}): {pq_refusal}{note}", pq_refusal)
    escrow_refusal = _escrow_refusal(escrow_public_key, issuer, credential)
    if escrow_refusal is not None:
        return _answer(f"REJECTED (tier={tier}): {escrow_refusal}{note}", escrow_refusal)
    # The reasoned-action checks read the Ed25519 proof; a proof set's
    # post-quantum members were checked above. The escrow's receipt needs
    # the ML-DSA proof of the key its pin names, which the policy's
    # post-quantum rule needs it to have.
    credential = dict(credential, proof=ed_member)
    escrow_mldsa = _escrow_mldsa(escrow_public_key)
    if escrow_mldsa is None and escrow_public_key and _policy().credential.require_post_quantum:
        refusal = "the escrow's ML-DSA key is not pinned: pin it in trust.keys"
        return _answer(f"REJECTED (tier={tier}): {refusal}{note}", refusal)

    try:
        reason = check_reasoned_action(
            credential,
            agent_key,
            escrow_public_key=escrow_public_key,
            escrow_mldsa_public_key=escrow_mldsa,
            require_post_quantum=False,
            require_escrow=tier_value >= TIER_HIGH,
            now=now,
        )
        if reason is not None:
            return _answer(f"REJECTED (tier={tier}): {reason}{note}", reason)
        reason = verify_intent_freshness(
            credential,
            tier_value,
            last_pulse,
            escrow_public_key=escrow_public_key,
            escrow_mldsa_public_key=escrow_mldsa,
            require_post_quantum=False,
            now=now,
        )
    except (ReasonedActionError, ValueError):
        return "Error: last_pulse must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"
    if reason is None:
        return f"FRESH (tier={tier}): intent seal is current for this action{note}"
    return _answer(f"STALE (tier={tier}): {reason}{note}", reason)


def _post_quantum_refusal(credential: dict, pinned: Any) -> Optional[str]:
    """The policy's post-quantum rules: requirePostQuantum, requireSuites, and
    the issuer's ``pinned`` post-quantum keys, whose proofs are then required
    and checked. None when they are met."""
    from vouch.crypto import data_integrity_hybrid as hybrid
    from vouch.verifier import (
        _coerce_ed25519_public_key,
        _coerce_mldsa_public_key,
        _coerce_slhdsa128_public_key,
    )

    policy = _policy()
    required = set(policy.credential.require_suites or ())
    if pinned is not None and pinned.mldsa:
        pinned_ml = _coerce_mldsa_public_key(pinned.mldsa)
        required.add(
            hybrid.mldsa_suite_of_public(pinned_ml) if pinned_ml else hybrid.CRYPTOSUITE_MLDSA44
        )
    if pinned is not None and pinned.slhdsa128:
        required.add(hybrid.CRYPTOSUITE_SLHDSA128)
    proof = credential.get("proof")
    if not isinstance(proof, list):
        if policy.credential.require_post_quantum or required - {"eddsa-jcs-2022"}:
            return "a post-quantum proof is required"
        return None
    suites = hybrid.proof_suites(credential)
    if not suites:
        return "the proof is not a proof set"
    if any(s not in suites for s in required):
        return "the credential's proofs do not include a required cryptosuite"
    if pinned is None:
        return "a proof set needs the issuer's post-quantum keys pinned in trust.keys"
    try:
        ok = hybrid.verify_proof_set(
            credential,
            ed25519_public_key=_coerce_ed25519_public_key(pinned.ed25519),
            mldsa_public_key=_coerce_mldsa_public_key(pinned.mldsa) if pinned.mldsa else None,
            slhdsa128_public_key=(
                _coerce_slhdsa128_public_key(pinned.slhdsa128) if pinned.slhdsa128 else None
            ),
        )
    except (ValueError, TypeError):
        ok = False
    return None if ok else "the signature does not verify"


def _escrow_refusal(
    escrow_public_key: Optional[str], issuer: str, credential: Dict[str, Any]
) -> Optional[str]:
    """An escrow key must be one the policy pins for a party other than the
    agent: an agent never witnesses its own intent seal."""
    if escrow_public_key is None or (
        isinstance(escrow_public_key, str) and not escrow_public_key.strip()
    ):
        return None
    from vouch.guard._freshness import escrow_revoked
    from vouch.verifier import _same_ed25519

    if _is_key_of(issuer, escrow_public_key):
        return "the escrow key is the agent's own key: an agent cannot witness its own seal"
    pins = _policy().trust.keys
    if any(_same_ed25519(escrow_public_key, key.ed25519) for key in pins.values()):
        # Nor does one this server stopped count as a witness.
        if escrow_revoked(credential, escrow_public_key, pins, _revoked_text()):
            return "this server revoked the escrow this key belongs to"
        return None
    return "the escrow key is not one the policy trusts: pin the escrow's key in trust.keys"


def _escrow_mldsa(escrow_public_key: Optional[str]) -> Optional[str]:
    """The ML-DSA key the policy pins next to this escrow key, if any."""
    if not escrow_public_key:
        return None
    from vouch.verifier import _same_ed25519

    for key in _policy().trust.keys.values():
        if key.mldsa and _same_ed25519(escrow_public_key, key.ed25519):
            return key.mldsa
    return None


#: Why check_intent_freshness has no key for the credential's issuer.
NO_ISSUER_KEY = (
    "no key for this issuer: the key comes from a did:key issuer, or from the "
    "DID document of a did:web issuer this server trusts"
)


@mcp.tool()
def verify_disconnected_edge(
    credential_json: JsonText, public_key: JsonText, issuer_did: Optional[str] = None
) -> str:
    """Authenticate a disconnected-edge (DTN) credential and bind it to its issuer.

    Verifies the eddsa-jcs-2022 proof of any disconnected-edge credential type
    (PAD-106 to PAD-124): freshness tokens, channel-geometry presence,
    ephemeris-scoped grants, dead-man and accumulator revocation, distress and
    trust-state updates, time-quality, autonomy schedules, integrity risk,
    perception claims, DTN bundle custody, and more. The proof must use
    proofPurpose assertionMethod and a key of the issuer DID, and the key must
    belong to that issuer: for a did:key issuer it is the key inside the DID;
    for any other issuer pass `issuer_did` too, and the key is accepted only
    for that DID. Any validFrom / validUntil the credential carries must hold
    now. This confirms authenticity and returns the credential's type, its
    verified issuer, and its subject; the geometry, epoch-gap, region, and
    staleness *predicates* are applied by the holder with its own local state
    (position, epoch, clock), so they are not evaluated here.

    Only for a did:key issuer is the key checked against the issuer (the key
    the DID encodes). For any other issuer the key is taken for the
    `issuer_did` you name and is not checked against that DID's document, so
    you must already know it is the issuer's key; the answer says so.

    Args:
        credential_json: The disconnected-edge credential as a JSON string.
        public_key: The issuer's Ed25519 public key (Multikey or JWK).
        issuer_did: The DID this key belongs to. Required for a non-did:key
            issuer.

    Returns:
        'VERIFIED' with the credential type, verified issuer and subject, or a
        rejection reason. A 'key:' line says when the key was not checked
        against the issuer.
    """
    from vouch.profiles.robotics._verify import WINDOW_IF_PRESENT, verify_robotics_credential

    try:
        credential = _load_json(credential_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"REJECTED: not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "REJECTED: the credential must be a JSON object."

    type_field = credential.get("type") or []
    if isinstance(type_field, str):
        types = [type_field]
    elif isinstance(type_field, list):
        types = [t for t in type_field if isinstance(t, str)]
    else:
        types = []
    edge_type = next((t for t in types if t in _DISCONNECTED_EDGE_TYPES), None)
    if edge_type is None:
        return (
            "REJECTED: not a disconnected-edge credential type. Use 'verify' for "
            "general Vouch credentials."
        )

    signed, refusal = _held_to_the_pin(credential, public_key)
    if refusal is not None:
        return f"REJECTED: {refusal}"
    keys: Any = {issuer_did: public_key} if issuer_did else public_key
    # The post-quantum proof was checked above against the policy and its pins;
    # what is left to check here is the Ed25519 proof.
    res = verify_robotics_credential(
        signed, keys, edge_type, window=WINDOW_IF_PRESENT, require_post_quantum=False
    )
    if not res.ok:
        return f"REJECTED: {res.reason}"
    stopped = _stopped_here(credential)
    if stopped is not None:
        return f"REJECTED: {stopped[1]}"

    verdict = (
        "VERIFIED\n"
        f"  type:    {edge_type}\n"
        f"  issuer:  {res.issuer} (bound to the proof and key)\n"
        f"  subject: {json.dumps(res.subject, separators=(',', ':'))}\n"
        "  note:    authenticity only; apply freshness/geometry/region predicates "
        "with your local state."
    )
    if not _did_key_encodes(_claimed_issuer(credential), public_key):
        verdict += f"\n  key:     {KEY_NOT_BOUND_LINE}."
    return verdict


# Key-hygiene and DID tools. These back the two capabilities README.md
# advertises out of the box ("scan for leaked keys" and "decode DIDs") but the
# server did not previously expose.


@mcp.tool()
def scan(text: JsonText) -> str:
    """Scan text for leaked Vouch private keys and other key material.

    Run this over anything about to leave a trust boundary -- a diff, a log
    line, a chat message, a file the agent is about to paste or commit -- to
    catch an Ed25519 private JWK, a private Multikey, an identity or key file,
    a PEM signing key, a post-quantum private key, a recovery share, a seed
    env var, or a DID document that embeds a private key, before it is
    exposed. The answer never repeats any part of a key.

    Args:
        text: The text to scan (source, config, log output, message body).

    Returns:
        'CLEAN' when nothing sensitive is found, or a list of findings with
        their kind, severity, line, short hash, and remediation. The hash is
        left out when guesses could be checked against it.
    """
    from vouch.tools.scan import scan_text

    try:
        findings = scan_text(text)
    except Exception as e:
        return f"Error scanning: {type(e).__name__}"

    if not findings:
        return "CLEAN: no leaked key material detected."

    lines = [f"LEAK RISK: {len(findings)} finding(s)."]
    for f in findings:
        known_as = f" ({f.matched_hash})" if f.matched_hash else ""
        lines.append(
            f"  [{f.severity.name}] {f.kind.name} at line {f.line}{known_as}: "
            f"{f.description} -- {f.remediation}"
        )
    return "\n".join(lines)


@mcp.tool()
def decode_did(key: str) -> str:
    """Decode a DID key or Multikey and report its algorithm.

    Accepts a ``did:key:z...`` identifier or a bare ``z...`` Multikey and
    reports the key algorithm and raw public-key size. Use it to inspect an
    identifier before trusting it -- for example to confirm a peer's key is an
    Ed25519 (``ed25519-pub``) key and not an unexpected algorithm.

    Args:
        key: A ``did:key:z...`` DID or a bare ``z...`` Multikey string.

    Returns:
        The decoded algorithm and public-key length, or a rejection reason.
    """
    from vouch.crypto.multikey import decode

    multikey = key.strip()
    if multikey.startswith("did:key:"):
        multikey = multikey[len("did:key:") :]
    # did:key can carry a fragment (did:key:z...#z...); the identifier is the
    # part before the fragment.
    multikey = multikey.split("#", 1)[0]

    try:
        algorithm, raw = decode(multikey)
    except Exception as e:
        return f"REJECTED: not a valid Multikey ({e})"

    return (
        "DECODED\n"
        f"  algorithm: {algorithm}\n"
        f"  key bytes: {len(raw)}\n"
        f"  multikey:  {multikey[:16]}...{multikey[-6:]}"
    )


# Authority tools: narrowed sub-delegation and the capability/permission gate.

#: Why delegate refuses when the policy does not turn grants on (the signing
#: sidecar's words).
GRANTS_NOT_ALLOWED = (
    "a delegation is a grant of authority; the policy does not let this server issue "
    "grants (set signing.allowGrants to allow it)"
)


@mcp.tool()
@_helped
def delegate(
    action: str,
    target: str,
    resource: str,
    to: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    reputation_score: Optional[int] = None,
    parent: OptionalJsonText = None,
    max_spend: Optional[float] = None,
) -> str:
    """Issue a narrowed delegation grant to another agent.

    The principal (this server's identity) authorizes ``action`` on
    ``target``/``resource`` and hands the grant to a sub-agent. Every action the
    sub-agent signs is chained under this grant and can only *narrow* the
    authority, never widen it (Specification 9.3). Use this to give a worker
    agent exactly one scoped capability with an optional expiry.

    Args:
        action: The verb being delegated, e.g. 'charge', 'read', 'send'.
        target: The service or URL the grant applies to.
        resource: The specific object the grant is scoped to.
        to: Optional DID of the intended sub-agent (audience binding). The
            rules must allow this DID the same action (see below).
        valid_seconds: Optional lifetime of the grant in seconds, at most
            signing.maxValidity, and at most credential.maxGrantLifetime when
            the policy sets it.
        reputation_score: Optional reputation score that this server (the
            issuer) states about itself on the grant. It is the issuer's own
            claim; nothing checks it, and it does not limit the sub-agent.
        parent: Optional JSON of a grant this server's identity was handed, or
            the grant chain it was handed (a list of grants, root first). With
            it, the new grant is a sub-grant that names its parent by digest,
            and ``to`` is required. An empty string is refused; leave it out
            for a root grant, and when the operator of this server set the
            grant (VOUCH_GRANT): it is then used by itself.
        max_spend: Optional most that one action under the grant may spend.
            The sub-agent then states what each action spends, as ``amount``.

    Grants are off unless the policy sets ``signing.allowGrants``, as for
    the signing sidecar. This server only hands on authority its policy rules give
    its own DID: the rules must allow ``action`` on ``target`` for
    ``resource`` and for everything under it, because a grant for a resource
    also covers what is under it. That takes a rule whose resource ends in
    ``**`` (for example ``resource/**``); a one-level ``resource/*`` is not
    enough. With ``to``, the rules must allow that DID the same: the server
    hands a grant only to a delegatee the rules already allow to do it.

    Returns:
        A compact JSON delegation grant to pass to the sub-agent as its
        parent. Made under a grant, a compact JSON grant chain (a list of
        grants, root first) to hand on instead.
    """
    # The same rule as the signing sidecar: a grant hands on authority, so
    # it is issued only when the policy turns grants on.
    if not _policy().signing.allow_grants:
        refusal = {
            "error": "refused",
            "reason": GRANTS_NOT_ALLOWED,
            "action": action,
            "target": target,
            "resource": resource,
            "fix": f'set "signing": {{"allowGrants": true}} in the policy ({_policy().source})',
        }
        return json.dumps(refusal, separators=(",", ":"))
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    requested = valid_seconds
    valid_seconds, problem = _lifetime(valid_seconds, _default_validity())
    if problem is not None:
        return problem
    grant_limit = _policy().credential.max_grant_lifetime
    if grant_limit is not None and requested is None:
        # The default is cut to the limit; a longer one asked for is refused.
        valid_seconds = min(valid_seconds, int(grant_limit))
    if grant_limit is not None and valid_seconds > grant_limit:
        # A server that holds grants to this limit makes none longer.
        return (
            f"Error: a grant may last at most {int(grant_limit)} seconds on this server "
            "(credential.maxGrantLifetime in its policy)."
        )
    under = NO_GRANT
    try:
        from vouch import delegate as _delegate
        from vouch import grant_chain as _grant_chain

        if parent is not None:
            given, problem = _parent_argument(parent)
            if problem is not None:
                return f"Error issuing delegation: {problem}"
            under = under._replace(parent=given)
        else:
            under = _operator_grant(signer)
        parent_value = under.parent
        if parent_value is not None and not to:
            return "Error issuing delegation: 'to' is required for a grant made under another."
        if to and not _is_did(to):
            return "Error issuing delegation: 'to' must be a DID."

        # Hand on only what the rules give this server's own DID, for the
        # resource and everything under it (a grant covers both).
        refusal = _signing_refusal(
            signer.get_did(), action, target, resource, subtree=True, parent=parent_value
        )
        if refusal is not None:
            return refusal
        # And only to a delegatee the rules allow the same.
        if to:
            refusal = _delegatee_refusal(to, action, target, resource)
            if refusal is not None:
                return refusal

        if parent_value is not None:
            # Check its signatures with the keys this server's policy pins.
            signer._grant_key_resolver = _policy().trust.keys.get
        grant = _delegate(
            action=action,
            target=target,
            resource=resource,
            to=to,
            signer=signer,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            parent_credential=parent_value,
            max_spend=max_spend,
        )
        if grant is None:
            return "Error: delegation could not be issued."
        if parent_value is not None:
            return json.dumps(_grant_chain(parent_value, grant), separators=(",", ":"))
        return json.dumps(grant, separators=(",", ":"))
    except Exception as e:
        return f"Error issuing delegation: {e}{_which_grant(under)}"


@mcp.tool()
@_helped
def check_action(
    action: str,
    target: str,
    resource: str,
    did: str,
) -> str:
    """Decide whether a DID may take one action on one resource (the policy rules).

    A pure authorization check against this server's rules file. It matches on
    the same three fields a Vouch Credential binds in ``credentialSubject.intent``,
    so the policy asks exactly the question the evidence answers.

    Reads the policy's rules. Without a policy the rules
    holds no authority and everything is denied.

    What a rule's "except" list covers is denied, whatever other rules allow.

    Args:
        action: The verb being gated, e.g. 'read_file'. Matched exactly.
        target: The service or surface, e.g. 'filesystem'. Matched exactly.
        resource: The specific object, e.g. 'reports/q3.txt'. Glob-matched:
            '*' is one path segment, '**' is any depth.
        did: The DID asking to act.

    Returns:
        'ALLOW' or 'DENY' with the reason. Reasons are stable strings:
        'no matching rule', 'resource outside scope', 'unknown did',
        'invalid resource', 'malformed rules'.
    """
    own = resolve_signer()
    is_own = own is not None and own.get_did() == did
    grant = None
    if own is not None and is_own:
        try:
            grant = _operator_grant(own).parent
        except ValueError as exc:
            return f"DENY: {exc}"
    revoked = revoked_words(_policy(), did, grant)
    if revoked is not None:
        return f"DENY: {revoked}"
    # For this server's own DID: the answer its signing tools give. For
    # another DID: the guard's answer for a caller with no grant.
    rules = _policy().signer_rules(did) if is_own else _shield().rules
    chain: Tuple[str, ...] = ()
    if grant is not None and rules.has_excepts:
        try:
            chain = grant_chain_dids(grant)
        except (TypeError, ValueError) as exc:
            return f"DENY: {exc}"
    if is_own and _policy().signing.allow_any_action:
        hit = rules.fence_hit(did, action, target, resource, chain)
        if hit is None:
            return f"ALLOW: {action} on {resource} (signing.allowAnyAction)."
        decision = RuleDecision(False, REASON_RESOURCE_OUTSIDE_SCOPE, fence=hit[0])
    else:
        decision = rules.check(did, action, target, resource, chain)
    # Said for another DID when the policy has an except. Whether it has one
    # shows anyway, as only then does a refusal come with no command.
    under_grant = (
        " A caller under a grant is also held to the excepts of the DIDs in that grant."
        if not is_own and rules.has_excepts
        else ""
    )
    if decision.allow:
        return f"ALLOW: {action} on {resource} (rule {decision.rule_id}).{under_grant}"
    fix = _rules_fix(decision.reason, did, action, target, resource, own_did=is_own)
    if fix:
        return f"DENY: {decision.reason}. {fix[0].upper()}{fix[1:]}"
    return f"DENY: {decision.reason}"


def _load_aat_gate():
    """Build the AAT gate from --aat-chain, or return a reason it is off.

    Returns ``(gate, None)`` on success or ``(None, reason)`` on failure.
    Any failure is fail-closed: no gate means no AAT-sourced authority, and
    ``check_action_aat`` denies rather than falling back to something laxer.
    """
    if "result" in _aat_gate_cache:
        return _aat_gate_cache["result"]

    if not _AAT_CHAIN:
        result = (None, "--aat-chain is not set")
        _aat_gate_cache["result"] = result
        return result
    if not _AAT_ROOT_KEY:
        result = (None, "--aat-root-key is not set")
        _aat_gate_cache["result"] = result
        return result

    try:
        from integrations.aat import AatGate, verify_chain_file
    except ImportError as exc:
        result = (None, f"AAT adapter unavailable ({exc})")
        _aat_gate_cache["result"] = result
        return result

    try:
        with open(_AAT_ROOT_KEY, encoding="utf-8") as handle:
            root_pem = handle.read()
    except (OSError, ValueError) as exc:
        result = (None, f"AAT root key could not be loaded ({type(exc).__name__})")
        _aat_gate_cache["result"] = result
        return result

    try:
        # An integrations.aat without the expected_root parameter cannot pin
        # the root; the call then fails, and so does the gate.
        chain = verify_chain_file(_AAT_CHAIN, expected_root=root_pem)
    except Exception as exc:
        result = (None, f"AAT chain did not verify: {type(exc).__name__}: {exc}")
        _aat_gate_cache["result"] = result
        return result

    holder_key = None
    if _AAT_HOLDER_KEY:
        try:
            from tenuo import SigningKey

            holder_key = SigningKey.from_pem(open(_AAT_HOLDER_KEY).read())
        except Exception as exc:
            result = (None, f"AAT holder key could not be loaded: {exc}")
            _aat_gate_cache["result"] = result
            return result

    result = (AatGate(chain, holder_key=holder_key), None)
    _aat_gate_cache["result"] = result
    return result


@mcp.tool()
@_helped
def check_action_aat(tool: str, args_json: JsonText = "{}") -> str:
    """Decide whether an AAT delegation chain permits a tool call (the AAT rules).

    The counterpart to ``check_action`` for deployments that carry authority as
    an Attenuating Authorization Token chain. Rules come from the verified
    chain's **leaf** -- the authority after all narrowing -- rather than from a
    static capability grant.

    Unlike ``check_action``, this evaluates the call's *arguments* too: an AAT
    leaf can restrict ``path`` to ``reports/*``, and a call outside that is
    denied even though the tool itself is permitted.

    Requires ``--aat-chain`` to point at a chain file and
    ``--aat-root-key`` at the root public key (PEM) the chain must start
    at. Denies if either is unset or if the chain does not verify -- there is
    no lax fallback.

    Precedence: when a static allow-list is also in force, both must allow.
    An AAT chain narrows what this server will do; it never widens it.

    Args:
        tool: The tool name being gated, e.g. 'read_file'.
        args_json: The call's arguments as a JSON object, e.g.
            '{"path": "reports/q3.txt"}'.

    Returns:
        'ALLOW' or 'DENY' with the reason.
    """
    gate, reason = _load_aat_gate()
    if gate is None:
        return f"DENY: AAT authority is not available ({reason})."

    try:
        args = _load_json(args_json) if args_json else {}
    except json.JSONDecodeError as e:
        return f"Error: args_json is not valid JSON ({e})"
    if not isinstance(args, dict):
        return "Error: args_json must be a JSON object"

    decision = gate.check(tool, args)
    if decision.allowed:
        return (
            f"ALLOW: '{tool}' is permitted by AAT leaf {decision.leaf_jti} "
            f"(chain root {decision.root_jti})."
        )
    # The reason names the tool the caller asked for, and the table has no
    # help for these denials, so the answer is never searched for help.
    return _answer(f"DENY: {decision.reason}")


# Trust-over-time and transparency tools.


@mcp.tool()
@_helped
def check_trust(
    live_pass_json: JsonText,
    threshold: float = 0.5,
    now_iso: Optional[str] = None,
    vitals_public_key: OptionalJsonText = None,
) -> str:
    """Recompute a live pass's live trust and compare it to a threshold.

    A live pass's trust decays over time (Trust Entropy). Before honoring
    a high-stakes action, recompute the *current* trust and refuse if it has
    fallen below the threshold you require -- unless the session is refreshed.
    Pair this with create_session, which issues the live pass.

    The live pass must also be authentic and current: its proof must verify and
    it must be inside its validity window, otherwise the answer is DENY with a
    reason, whatever its trust value. So is the answer for an agent this server
    stopped (``vouch revoke``).

    Args:
        live_pass_json: The live pass (from create_session) as a JSON string.
        threshold: Minimum trust in [0, 1] the action requires (default 0.5).
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to
            now. A time earlier than this server's clock, or more than two
            minutes ahead of it, is ignored (and the answer says so) unless
            the operator started the server with --allow-caller-time.
        vitals_public_key: The issuing vitals service's Ed25519 key (Multikey or
            JWK). Defaults to this server's own key, which verifies live passes
            issued by this server's create_session. A live pass checked against
            a key given here is refused as self-issued when that key is the
            live pass subject's own key.

    Returns:
        'ALLOW' or 'DENY' with the current trust, threshold, and elapsed age.
    """
    from vouch.heartbeat.trust import evaluate_trust
    from vouch.heartbeat.live_pass import verify_live_pass

    try:
        live_pass = _load_json(live_pass_json)
    except json.JSONDecodeError as e:
        return f"Error: live_pass_json is not valid JSON ({e})"

    try:
        at_time, clock_note = _tool_clock(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"
    clock = f"\n  note:      {clock_note}" if clock_note else ""

    key = vitals_public_key
    own_live_passes = key is None
    own = resolve_signer()
    subject_key = None
    if own_live_passes:
        key = own.get_public_key_multikey() if own is not None else None
    elif own is not None:
        # A live pass about this server's own agent, checked against a key the
        # caller named, must not be signed with this agent's own key, under
        # whatever DID its proof names.
        subject = live_pass.get("credentialSubject") if isinstance(live_pass, dict) else None
        if isinstance(subject, dict) and subject.get("id") == own.did:
            subject_key = own.get_public_key_multikey()
    # This server's create_session vouches for its own sessions, so with no
    # key given it checks a live pass it issued itself. A live pass checked
    # against someone else's key must come from a separate vitals service: its
    # issuer is not its subject, and the key it verifies under is not the
    # subject's own key (for a did:key subject, the key its DID carries).
    unpinned = None if own_live_passes else _against_the_pin(live_pass, key)
    if unpinned is not None:
        return f"DENY\n  reason:    {unpinned}{clock}"
    live_pass_ok, live_pass_reason = verify_live_pass(
        live_pass,
        key,
        at_time=at_time,
        allow_self_issued=own_live_passes,
        subject_public_key=subject_key,
    )
    if not live_pass_ok:
        if live_pass_reason.startswith("live_pass_malformed:"):
            # The rest repeats what an unchecked live pass says.
            live_pass_reason = "live_pass_malformed"
        return f"DENY\n  reason:    {live_pass_reason}{clock}"
    # A live pass may name several vitals services as its issuers.
    signed_by = _issuers_of(live_pass)
    subject_did = live_pass["credentialSubject"].get("id")
    if not _is_did(subject_did):
        return f"DENY\n  reason:    live_pass_malformed{clock}"
    # A stopped vitals service does not count, and the others still do. This answer
    # rests on the one whose key was given, when it can be told who that is.
    counted = [did for did in signed_by if isinstance(did, str) and _is_key_of(did, key)]
    # Nor does a live pass made on the word of a stopped authority.
    authority = live_pass["credentialSubject"].get("authorityIssuer")
    stopped = _stopped_here(subject_did, authority, *(counted or signed_by))
    if stopped is not None:
        return f"DENY\n  reason:    {stopped[1]}{clock}"

    try:
        result = evaluate_trust(live_pass, threshold=threshold, at_time=at_time)
    except Exception as e:
        return f"Error evaluating trust: {e}"

    mark = "ALLOW" if result.passed else "DENY"
    return (
        f"{mark}\n"
        f"  trust:     {result.trust:.4f}\n"
        f"  threshold: {result.threshold}\n"
        f"  elapsed:   {result.elapsed_seconds:.0f}s{clock}"
    )


@mcp.tool()
def disclose_ai_origin(content_hash: str, content_ref: Optional[str] = None) -> str:
    """Sign a disclosure that a piece of content is AI-generated.

    Issues a Vouch Credential attesting that this agent produced the content
    identified by ``content_hash``. Attach it alongside generated text, images,
    or code so any downstream party can verify the AI-origin claim
    cryptographically rather than trusting an unsigned label.

    Args:
        content_hash: A content digest, e.g. 'sha256:ab12...'.
        content_ref: Optional locator for the content (URL or path). Defaults to
            the generic label 'ai-generated-content'.

    Signing needs policy rules that allow this server's DID
    the action 'disclose' on the target (``content_ref``, or
    'ai-generated-content') for the content hash.

    Returns:
        A compact JSON Vouch Credential disclosing AI origin.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    target = content_ref or "ai-generated-content"
    valid_seconds, problem = _lifetime(None, _default_validity())
    if problem is not None:
        return problem
    under = NO_GRANT
    try:
        under = _operator_grant(signer)
        refusal = _signing_refusal(
            signer.get_did(), "disclose", target, content_hash, parent=under.parent
        )
        if refusal is not None:
            return refusal
        intent = {"action": "disclose", "target": target, "resource": content_hash}
        if under.parent is not None:
            intent["amount"] = 0  # a grant with a cap wants to know what it spends
        credential = signer.sign(
            intent=intent,
            valid_seconds=valid_seconds,
            parent_credential=under.parent,
            key_resolver=_policy().trust.keys.get,
        )
        return json.dumps(credential, separators=(",", ":"))
    except Exception as e:
        return f"Error signing disclosure: {e}{_which_grant(under)}"


# Authority Freshness tools. Time-decay trust answers "how long ago was this
# trust established". These answer "has the authority changed state since", by
# publishing a signed monotonic epoch and refusing a live pass minted under an
# older one when the action's consequence tier calls for it.


def _canonical_subject(did: str) -> str:
    """One spelling for each did:web subject, so the rules check and the epoch
    record see one subject however it is written: the host in lower case and
    a default port (``%3A443``) left out. Any other DID is kept as it is.

    Raises:
        ValueError: a did:web this cannot put in one spelling: not a valid
            did:web, or a path segment with a percent-escape.
    """
    if not did.startswith("did:web:"):
        return did
    from vouch.did import web as did_web

    try:
        host, port, segments = did_web.parse_did_web(did)
    except ValueError as e:
        raise ValueError(f"is not a usable did:web identifier ({e})") from None
    if any("%" in segment for segment in segments):
        raise ValueError(
            "is a did:web with a percent-escape in its path; write the path without one"
        )
    out = "did:web:" + host.lower()
    if port is not None and port != 443:
        out += f"%3A{port}"
    return out + "".join(":" + segment for segment in segments)


@mcp.tool()
def create_authority_state(
    authority_epoch: int,
    status: str = "active",
    valid_seconds: int = 300,
    subject_did: Optional[str] = None,
) -> str:
    """Publish this authority's current epoch and status as a signed credential.

    An AuthorityState credential carries a monotonic ``authorityEpoch`` counter
    and a status. Bump the epoch on every authority-relevant transition (a
    mandate suspended, an incident opened, a key exposure, a revocation) and
    publish a fresh state. Verifiers that track the highest epoch they have seen
    can then refuse a live pass minted under an older epoch.

    Args:
        authority_epoch: The monotonic epoch counter, a whole number from 0 to
            2**53 - 1. Once this server has published a state for a subject,
            the next epoch for it must be greater than the last one, and at
            most the last one plus freshness.authorityEpochMaxStep (default 1).
            When the server runs as a command, the last epoch is kept in a file in
            that folder and survives a restart. Without it, it is kept in
            memory, so the first state for a subject after a start is bounded
            only by the range.
        status: One of 'active', 'suspended', 'incident', 'exposure_breached',
            or 'revoked'. Default 'active', the only status under which a
            state-freshness action may proceed.
        valid_seconds: Validity window of the published state in seconds
            (default 300, at most signing.maxValidity).
        subject_did: The DID the state is about. Defaults to this server's DID,
            an authority publishing its own state. A did:web subject is
            written one way (host in lower case, no default port 443) before
            the rules are checked and the epoch is recorded, and one with a
            percent-escape in its path is refused.

    Publishing needs policy rules that allow this server's DID
    the action 'create_authority_state' on target 'authority-state' for the
    resource '<subject DID>/<status>'. For example 'did:web:example.com/*'
    allows every status for that subject, and 'did:web:example.com/suspended'
    allows only suspending it.

    Returns:
        A compact JSON AuthorityState credential with an eddsa-jcs-2022 proof.
    """
    from vouch.status.authority import VALID_AUTHORITY_STATUSES

    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    valid_seconds, problem = _lifetime(valid_seconds, 300)
    if problem is not None:
        return problem
    if (
        isinstance(authority_epoch, bool)
        or not isinstance(authority_epoch, int)
        or not 0 <= authority_epoch <= MAX_AUTHORITY_EPOCH
    ):
        return f"Error: authority_epoch must be a whole number from 0 to {MAX_AUTHORITY_EPOCH}."
    if status not in VALID_AUTHORITY_STATUSES:
        return "Error: status must be one of " + ", ".join(VALID_AUTHORITY_STATUSES) + "."
    if subject_did and not _is_did(subject_did):
        return "Error: subject_did must be a DID."
    if subject_did:
        try:
            subject_did = _canonical_subject(subject_did)
        except ValueError as e:
            return f"Error: subject_did {e}."
    max_step = _authority_epoch_max_step()
    subject = subject_did or signer.did
    call = ("create_authority_state", "authority-state", f"{subject}/{status}")
    refusal = _signing_refusal(signer.get_did(), *call)
    if refusal is None:
        valid_seconds, refusal = _under_grant(signer, *call, valid_seconds)
    if refusal is not None:
        return refusal
    key = (signer.get_did(), subject)
    folder = _state_dir()
    try:
        if folder is not None:
            _prepare_state_dir(folder)
        with _epochs_locked(folder):
            # With a state folder the file is the record, read under the lock
            # every time; without one, the in-memory record.
            epochs = _read_epochs_file(folder) if folder is not None else _authority_epochs
            last = epochs.get(key)
            if last is not None and authority_epoch <= last:
                return (
                    f"Error: authority_epoch must be greater than {last}, the last epoch this "
                    f"server published for {subject}."
                )
            if last is not None and authority_epoch > last + max_step:
                return (
                    f"Error: authority_epoch may be at most {last + max_step}: the last epoch "
                    f"this server published for {subject} ({last}) plus "
                    f"freshness.authorityEpochMaxStep ({max_step})."
                )
            try:
                from vouch.status.authority import sign_authority_state

                credential = sign_authority_state(
                    signer,
                    authority_epoch,
                    status=status,
                    valid_seconds=valid_seconds,
                    subject_did=subject_did,
                )
            except Exception as e:
                return f"Error publishing authority state: {e}"
            # The state is handed out only once its epoch is on record.
            if folder is not None:
                updated = dict(epochs)
                updated[key] = authority_epoch
                _write_epochs_file(folder, updated)
            else:
                _authority_epochs[key] = authority_epoch
    except _StateError as e:
        return f"Error: {e}; nothing was published."
    except OSError as e:
        return (
            f"Error: the authority epoch could not be saved in {_STATE_LABEL} "
            f"({type(e).__name__}); nothing was published."
        )
    return json.dumps(credential, separators=(",", ":"))


#: The largest epoch create_authority_state signs: the largest integer every
#: language binding reads exactly from JSON.
MAX_AUTHORITY_EPOCH = 2**53 - 1

#: The last epoch this server published, per (issuer DID, subject DID), when
#: the tools run without a state folder (as a library). Kept in memory.
_authority_epochs: dict = {}
_authority_epochs_lock = threading.Lock()

#: How messages name the folder where the server keeps state across restarts.
_STATE_LABEL = "the MCP state folder ($VOUCH_DIR/mcp)"
_EPOCHS_FILE = "authority-epochs.json"
_EPOCHS_LOCK_FILE = "authority-epochs.lock"
_MAX_STATE_BYTES = 1024 * 1024

#: What is logged when the tools run without a state folder.
EPOCHS_IN_MEMORY_NOTE = (
    "create_authority_state keeps the last epoch it published in memory, so it resets on restart."
)


class _StateError(Exception):
    """The state folder or a file in it cannot be used safely."""


def _state_dir() -> Optional[str]:
    """The state folder, as an absolute path, or None (in memory)."""
    return path_as_found(_STATE_DIR) if _STATE_DIR else None


def _prepare_state_dir(folder: str) -> None:
    """Create the state folder (owner-only) if it is missing, then check it.

    Raises:
        _StateError: it is not a directory, or (on POSIX) it belongs to another
            user or other users can write to it.
    """
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        info = os.stat(folder)
    except OSError as e:
        raise _StateError(f"the MCP state folder ({folder}) cannot be used ({type(e).__name__})")
    if not stat.S_ISDIR(info.st_mode):
        raise _StateError(f"the MCP state folder ({folder}) is not a directory")
    if os.name == "posix":
        if info.st_uid != os.getuid():
            raise _StateError(f"the MCP state folder ({folder}) belongs to another user")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise _StateError(
                f"the MCP state folder ({folder}) can be changed by other users "
                f"(run: chmod 700 {folder})"
            )


@contextlib.contextmanager
def _epochs_locked(folder: Optional[str]) -> Iterator[None]:
    """Hold the epoch lock: the in-process lock, and with a state folder also
    an advisory lock on a file in it, so two servers sharing the folder take
    turns."""
    with _authority_epochs_lock:
        if folder is None:
            yield
            return
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(folder, _EPOCHS_LOCK_FILE), flags, 0o600)
        try:
            try:
                import fcntl
            except ImportError:  # pragma: no cover - not POSIX
                fcntl = None
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _read_epochs_file(folder: str) -> dict:
    """The saved record, ``{(issuer, subject): epoch}``; empty when there is
    no file yet.

    The file is opened without following a link and checked on the open
    handle: a regular file, owned by this user, not writable by others, at
    most 1 MiB, in the shape this server writes.

    Raises:
        _StateError: the file cannot be used. Nothing is signed then.
    """
    path = os.path.join(folder, _EPOCHS_FILE)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {}
    except OSError:
        raise _StateError(f"{path} cannot be opened (is it a link?)")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _StateError(f"{path} is not a regular file")
        if os.name == "posix":
            if info.st_uid != os.getuid():
                raise _StateError(f"{path} belongs to another user")
            if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise _StateError(f"{path} can be changed by other users (run: chmod 600 {path})")
        if info.st_size > _MAX_STATE_BYTES:
            raise _StateError(f"{path} is too large")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(_MAX_STATE_BYTES + 1)
    except OSError:
        raise _StateError(f"{path} cannot be read")
    finally:
        if fd >= 0:
            os.close(fd)
    epochs = _parse_epochs(data)
    if epochs is None:
        raise _StateError(f"{path} is not a record this server wrote")
    return epochs


def _parse_epochs(data: bytes) -> Optional[dict]:
    """``{(issuer, subject): epoch}`` from the file's bytes, or None when they
    are not exactly the shape :func:`_write_epochs_file` writes."""
    try:
        document = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or document.get("version") != 1:
        return None
    entries = document.get("epochs")
    if set(document) != {"version", "epochs"} or not isinstance(entries, list):
        return None
    epochs: dict = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"issuer", "subject", "epoch"}:
            return None
        issuer, subject, epoch = entry["issuer"], entry["subject"], entry["epoch"]
        if not (isinstance(issuer, str) and issuer and isinstance(subject, str) and subject):
            return None
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            return None
        if not 0 <= epoch <= MAX_AUTHORITY_EPOCH or (issuer, subject) in epochs:
            return None
        epochs[(issuer, subject)] = epoch
    return epochs


def _write_epochs_file(folder: str, epochs: dict) -> None:
    """Replace the saved record in one step: write an owner-only temporary
    file in the same folder, flush it to disk, then rename it over the file.

    Raises:
        OSError: the record could not be written; the old file is untouched.
    """
    entries = [
        {"issuer": issuer, "subject": subject, "epoch": epoch}
        for (issuer, subject), epoch in sorted(epochs.items())
    ]
    body = json.dumps({"version": 1, "epochs": entries}, separators=(",", ":"), sort_keys=True)
    path = os.path.join(folder, _EPOCHS_FILE)
    temporary = os.path.join(folder, f".{_EPOCHS_FILE}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    if os.name == "posix":
        # The rename itself reaches the disk with the folder's entry.
        with contextlib.suppress(OSError):
            dir_fd = os.open(folder, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)


def _check_config_at_startup() -> None:
    """At startup: load the policy and refuse to start on one that cannot be
    used, saying in one line per problem what to fix.

    Checked: the policy file is found and loads (every problem at once), and
    its rules name this server's DID (or a ``"*"`` block), unless
    ``signing.allowAnyAction`` is set, since otherwise every signing tool
    would refuse.

    Raises:
        PolicyError: the policy cannot be used.
    """
    from vouch.exceptions import PolicyError
    from vouch.policy import check_signer, load_policy

    _policy_cache.clear()
    if _POLICY_PATH and not os.path.lexists(_POLICY_PATH):
        raise PolicyError(
            f"it reads what it may sign from {_POLICY_PATH}, and there is no such file. To make "
            f"it: vouch policy init {shlex.quote(_POLICY_PATH)} --signer --action ACTION (what "
            "it may sign for, such as send_email)." + _folder_policy_note(_POLICY_GIVEN, os.environ)
        )
    policy = load_policy(_POLICY_PATH)
    revoked = RevokedList.of(policy)
    if revoked is not None:
        revoked.at_start()  # one that cannot be used stops the start
    _policy_cache["policy"] = policy
    _policy_cache["loaded"] = True
    own = resolve_signer()
    if own is not None and getattr(own, "did", None):
        check_signer(policy, own.did)


def _check_state_at_startup() -> None:
    """At startup: check the state folder and the saved record, and refuse to
    start when either cannot be used safely.

    Raises:
        SystemExit: the state folder or its record cannot be used.
    """
    folder = _state_dir()
    if folder is None:
        logger.info(EPOCHS_IN_MEMORY_NOTE)
        return
    try:
        _prepare_state_dir(folder)
        with _epochs_locked(folder):
            _read_epochs_file(folder)
    except _StateError as e:
        raise SystemExit(f"vouch-mcp-signer will not start: {e}.")
    except OSError as e:
        raise SystemExit(
            f"vouch-mcp-signer will not start: the MCP state folder ({folder}) cannot be used "
            f"({type(e).__name__})."
        )


def _authority_epoch_max_step() -> int:
    """How far one published epoch may move past the last one
    (``freshness.authorityEpochMaxStep``, default 1)."""
    return int(_policy().freshness.authority_epoch_max_step)


@mcp.tool()
def verify_authority_state(
    credential_json: JsonText, public_key: JsonText, issuer_did: Optional[str] = None
) -> str:
    """Verify an AuthorityState credential an authority published.

    Confirms the eddsa-jcs-2022 proof under the key you give, that the proof
    names a key of the issuer's DID for assertionMethod, that the validity
    window covers now, and that the epoch and status are well formed. On
    success it reports the epoch and status, which is what a verifier records
    as the highest epoch it has seen for that authority.

    The key is used as you give it. Only for a did:key issuer is it checked
    against the issuer (the key the DID encodes); for any other issuer the
    answer says the key was not checked against the issuer, so you must
    already know it is the authority's key.

    Args:
        credential_json: The AuthorityState credential as a JSON string.
        public_key: The issuing authority's Ed25519 public key (Multikey or JWK).
        issuer_did: The DID that key belongs to. Give it: the state must then
            name that issuer, so a state signed by one authority cannot pass
            as another's. A did:key issuer is always checked against its own
            key.

    Returns:
        'VERIFIED' with the issuer, subject, epoch, and status, or a rejection
        reason. A 'key:' line says when the key was not checked against the
        issuer.
    """
    from vouch.status.authority import verify_authority_state as _verify_authority_state

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"REJECTED: not valid JSON ({e})"

    signed, refusal = _held_to_the_pin(credential, public_key)
    if refusal is not None:
        return f"REJECTED: {refusal}"
    try:
        is_valid, passport = _verify_authority_state(signed, public_key, issuer_did=issuer_did)
    except Exception as e:
        return f"REJECTED: verification error ({e})"

    if not is_valid or passport is None:
        return "REJECTED: signature, issuer binding, validity window, or state shape check failed."
    stopped = _stopped_here(passport.subject_did, credential)
    if stopped is not None:
        return f"REJECTED: {stopped[1]}"

    verdict = (
        "VERIFIED\n"
        f"  issuer:  {passport.issuer_did}\n"
        f"  subject: {passport.subject_did}\n"
        f"  epoch:   {passport.authority_epoch}\n"
        f"  status:  {passport.status}\n"
        f"  valid:   {passport.valid_from.isoformat()} to {passport.valid_until.isoformat()}"
    )
    if not _did_key_encodes(passport.issuer_did, public_key):
        verdict += f"\n  key:     {KEY_NOT_BOUND_LINE}."
    return verdict


@mcp.tool()
def check_authority_freshness(
    tier: str = "critical",
    live_pass_epoch: Optional[int] = None,
    last_seen_epoch: Optional[int] = None,
    current_status: Optional[str] = None,
    live_cosign_ok: bool = False,
) -> str:
    """Decide whether an action passes the Authority Freshness gate.

    Compares the epoch a live pass was minted under against the highest
    epoch this verifier has learned for the authority, and weighs the result
    against the action's consequence tier:

    - 'routine': time-decay trust only, so this gate always allows.
    - 'sensitive': the epoch comparison, applied locally against the epoch the
      verifier already holds. No network call at action time.
    - 'critical': the epoch comparison plus a live M-of-N quorum co-sign read at
      action time. Verify that co-sign separately and pass the outcome in as
      live_cosign_ok; this tool does not fetch or check one itself.

    This is the authority-state judgement alone. Fold it in with identity,
    revocation, and time-decay trust before honoring an action.

    Args:
        tier: Consequence tier: 'routine', 'sensitive', or 'critical' (default).
            An unknown tier is treated as 'critical' (fail-closed).
        live_pass_epoch: The authorityEpoch the caller's live pass was
            minted under. Omit if the live pass carries no epoch.
        last_seen_epoch: The highest epoch this verifier has learned for the
            authority. Omit if it has never seen one.
        current_status: The authority's current status if known, from a verified
            AuthorityState. Any value other than 'active' fails closed on a tier
            that enforces state freshness.
        live_cosign_ok: For the 'critical' tier: whether a live quorum co-sign
            was supplied and verified fresh. False fails closed on that tier.

    Returns:
        'ALLOW' or 'DENY' with the tier and a stable reason code, for example
        'authority_epoch_stale:seen=7,live_pass=5'.
    """
    from vouch.status.authority import evaluate_authority_freshness

    try:
        verdict = evaluate_authority_freshness(
            tier=tier,
            live_pass_epoch=live_pass_epoch,
            last_seen_epoch=last_seen_epoch,
            current_status=current_status,
            live_cosign_ok=live_cosign_ok,
        )
    except Exception as e:
        return f"Error evaluating authority freshness: {e}"

    mark = "ALLOW" if verdict.allow else "DENY"
    return f"{mark} (tier={verdict.tier}): {verdict.reason}"


# Accountability tools: reputation scoring and post-hoc attribution.


@mcp.tool()
async def reputation(did: str, events_json: JsonText) -> str:
    """Compute an agent's reputation score from a history of outcomes.

    Replays a sequence of recorded outcomes for ``did`` and returns the current
    reputation score and success rate. Use it to weigh how much to trust a peer
    agent that has a track record, or to gate a sensitive action on a minimum
    standing.

    Args:
        did: The DID whose reputation to compute.
        events_json: A JSON array of events, each
            '{"outcome":"success"|"failure","reason":"..."}', or a
            '{"boost"|"slash": <amount>, "reason":"..."}' adjustment.

    Returns:
        The computed score, total actions, and success rate.
    """
    try:
        events = _load_json(events_json)
    except json.JSONDecodeError as e:
        return f"Error: events_json is not valid JSON ({e})"
    if not isinstance(events, list):
        return "Error: events_json must be a JSON array."

    try:
        from vouch.profiles.reputation.engine import MemoryReputationStore, ReputationEngine

        engine = ReputationEngine(store=MemoryReputationStore())
        for event in events:
            reason = event.get("reason", "")
            if "boost" in event:
                await engine.boost(did, int(event["boost"]), reason or "boost")
            elif "slash" in event:
                await engine.slash(did, int(event["slash"]), reason or "slash")
            elif event.get("outcome") == "failure":
                await engine.record_failure(did, reason or "Action failed")
            else:
                await engine.record_success(did, reason or "Action completed")
        score = await engine.get_score(did)
    except Exception as e:
        return f"Error computing reputation: {e}"

    return (
        "REPUTATION\n"
        f"  did:           {score.did}\n"
        f"  score:         {score.score}\n"
        f"  total actions: {score.total_actions}\n"
        f"  success rate:  {score.success_rate:.2%}"
    )


@mcp.tool()
def attribute(manifest_json: JsonText, path: Optional[str] = None) -> str:
    """Attribute authorship from a signed attribution manifest.

    Given an attribution manifest (which records, per file, what a human wrote
    versus what an AI agent generated), summarize the human/AI/pre-existing
    split across the whole manifest, or -- when ``path`` is given -- report the
    per-region authorship of that one file.

    Args:
        manifest_json: The attribution manifest as a JSON string.
        path: Optional file path to blame; omit for a whole-manifest summary.

    Returns:
        A per-file blame breakdown, or a manifest-wide authorship summary.
    """
    from vouch.profiles.media.attribution import blame, summarize

    try:
        manifest = _load_json(manifest_json)
    except json.JSONDecodeError as e:
        return f"Error: manifest_json is not valid JSON ({e})"

    try:
        if path:
            regions = blame(manifest, path)
            if not regions:
                return f"No attribution recorded for '{path}'."
            lines = [f"BLAME {path}:"]
            for r in regions:
                lines.append(f"  {json.dumps(r, separators=(',', ':'))}")
            return "\n".join(lines)
        summary = summarize(manifest)
        return "SUMMARY\n" + json.dumps(summary, indent=2)
    except Exception as e:
        return f"Error attributing: {e}"


# Robotics tools: the verify-side surface of the vouch.profiles.robotics primitives.


@mcp.tool()
def robot_check_action(
    scope_json: JsonText,
    action_json: JsonText,
    issuer_public_key: JsonText,
    issuer_did: Optional[str] = None,
    robot_did: Optional[str] = None,
) -> str:
    """Check a robot's proposed physical action against its signed capability scope.

    The pre-actuation gate of the VLA accountability loop. The scope must come
    from a signed PhysicalCapabilityScope credential, which is verified first:
    the proof must be bound to its issuer (the key inside a did:key issuer, or
    `issuer_public_key` for `issuer_did` otherwise), the credential must be in
    date, its scope well-formed with no unknown dimension, and (when given) for
    `robot_did`. Then the proposed action is checked: an over-speed motion near
    a human or a move outside an allowed zone is denied with the exact reason.

    The action must be a JSON object with only the keys forceN, speedMps,
    nearHumans, zone and timeHm. Numbers must be finite (NaN and Infinity are
    refused), nearHumans must be true, false or null, and timeHm must be "HH:MM".
    Anything else is refused rather than ignored. The action must give every
    value the scope limits (forceN for a force cap, speedMps for a speed cap,
    zone for allowed zones, timeHm for shift windows); a value left out is
    denied as field_missing. Leaving out nearHumans (or null) counts as a person near,
    so the lower near-human speed cap applies; send "nearHumans": false to
    say no person is near.

    Args:
        scope_json: The signed PhysicalCapabilityScope credential as JSON.
        action_json: The proposed action as JSON, e.g. '{"forceN":20,
            "speedMps":0.3,"nearHumans":true,"zone":"cell-3"}'.
        issuer_public_key: The scope issuer's Ed25519 public key (JWK or Multikey).
        issuer_did: The issuer DID the key belongs to. Required for a
            non-did:key issuer.
        robot_did: When given, the scope must be granted to this robot.

    Returns:
        'ALLOW' when the action is inside the verified scope, 'DENY' with the
        reasons, or 'REJECTED' when the scope credential or the action is unusable.
    ALLOW and DENY name the verified issuer of the scope.

    Trust model: this tool trusts the key the caller supplies. It proves the
    scope was signed by the holder of that key, never that the holder may
    grant this robot anything. Anyone can mint a did:key and sign a scope for
    itself, so ALLOW is only as good as the caller's choice of
    `issuer_public_key`: pass the key of an authority you already trust (from
    your own configuration), never a key that arrived with the scope.
    """
    from vouch.profiles.robotics import PhysicalAction, check_physical_action
    from vouch.profiles.robotics._verify import issuer_id
    from vouch.profiles.robotics.capability import (
        scope_problems,
        verify_physical_scope_credential,
    )

    def _no_constants(name: str):
        raise ValueError(f"{name} is not allowed")

    try:
        credential = _load_json(scope_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: scope_json is not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "REJECTED: the scope must be a signed PhysicalCapabilityScope credential."
    signed, refusal = _held_to_the_pin(credential, issuer_public_key)
    if refusal is not None:
        return f"REJECTED: {refusal}"
    keys: Any = {issuer_did: issuer_public_key} if issuer_did else issuer_public_key
    # The post-quantum proof was checked above against the policy and its pins.
    ok, scope = verify_physical_scope_credential(
        signed, keys, subject_did=robot_did, require_post_quantum=False
    )
    if not ok or scope is None:
        text = (
            "REJECTED: the scope credential does not verify (signature, issuer, date, "
            "robot, a malformed or unknown scope field, or a scope that sets no limit)."
        )
        # The credential has not verified, so its member names are the
        # sender's words: count them, never repeat them.
        problems = scope_problems(_statement(credential).get("physicalScope"))
        unknown = [p for p in problems if p.startswith("scope_malformed: unknown member")]
        known = [p for p in problems if p not in unknown]
        if unknown:
            known.insert(0, f"the scope has {len(unknown)} member(s) the check does not know")
        if known:
            text += " The scope: " + "; ".join(known) + "."
        return text
    robot = _statement(credential).get("id")
    if not _is_did(robot):
        return "REJECTED: the scope does not name one robot by its DID."
    stopped = _stopped_here(robot, credential)
    if stopped is not None:
        return f"DENY: {stopped[1]}"

    try:
        raw = _load_json(action_json, parse_constant=_no_constants)
    except _NameGivenTwice as e:
        return f"REJECTED: action_json names {json.dumps(e.name)[:80]} twice"
    except (ValueError, RecursionError) as e:
        return f"REJECTED: action_json is not valid strict JSON ({e})"
    if not isinstance(raw, dict):
        return "REJECTED: action_json must be a JSON object"
    unknown = set(raw) - {"forceN", "speedMps", "nearHumans", "zone", "timeHm"}
    if unknown:
        return f"REJECTED: unknown action field(s): {', '.join(sorted(unknown))}"
    # Leaving nearHumans out, or sending null, counts as a person being near,
    # the same as the JSON calls; any other value must be true or false.
    near = raw.get("nearHumans")
    if near is not None and type(near) is not bool:
        return "REJECTED: nearHumans must be true, false or null"

    action = PhysicalAction(
        force_n=raw.get("forceN"),
        speed_mps=raw.get("speedMps"),
        near_humans=near,
        zone=raw.get("zone"),
        time_hm=raw.get("timeHm"),
    )
    result = check_physical_action(scope, action)
    granted_by = issuer_id(credential.get("issuer"))
    if result.ok:
        return (
            "ALLOW: the action is inside the physical capability scope signed by "
            f"{granted_by} (trusted because you supplied its key)."
        )
    return f"DENY (scope signed by {granted_by}): " + "; ".join(result.reasons)


@mcp.tool()
def robot_check_conformance(
    credentials_json: JsonText, profile_id: str, robot_did: Optional[str] = None
) -> str:
    """Check a robot's credentials against a regulatory conformance profile.

    The evidence-pack check: given the credentials a robot presents (a JSON
    array) and a built-in profile id (eu-ai-act-high-risk, iso-10218,
    iso-ts-15066, eu-machinery-2023-1230, or ul-3300), report per clause
    whether the set satisfies the regulation, CONFORMS or the exact gaps.
    The caller is expected to have verified the credentials' signatures; this
    checks structure and coverage.

    Args:
        credentials_json: A JSON array of the robot's credentials.
        profile_id: One of the built-in profile ids listed above.
        robot_did: The robot the report is about. When given, only
            credentials whose subject is this robot count, so another robot's
            credential mixed into the array cannot fill a gap.

    Returns:
        'CONFORMS' or 'GAPS' with the satisfied count, how well-sourced the
        profile's clause references are, and one line per requirement clause.
    """
    from vouch.profiles.robotics import check_conformance

    try:
        credentials = _load_json(credentials_json)
    except json.JSONDecodeError as e:
        return f"Error: credentials_json is not valid JSON ({e})"
    if not isinstance(credentials, list):
        return "Error: credentials_json must be a JSON array of credentials"

    try:
        report = check_conformance(credentials, profile_id, robot_did=robot_did)
    except Exception as e:
        return f"Error checking conformance: {e}"

    verdict = "CONFORMS" if report["conforms"] else "GAPS"
    lines = [
        f"{verdict}: {report['satisfiedCount']}/{report['totalCount']} requirements "
        f"of {report['regime']} ({report['profileId']})."
    ]
    # CONFORMS means the evidence covers the clauses this profile maps, which is
    # weaker than compliance with the regulation. Reporting how well-sourced the
    # clause references are keeps a model from overstating the result.
    citations = report.get("citations") or {}
    summary = ", ".join(
        f"{citations[status]} {status}"
        for status in ("descriptive", "unverified-secondary", "verified-primary")
        if citations.get(status)
    )
    if summary:
        lines.append(f"Clause citations: {summary}.")
    for req in report["requirements"]:
        mark = "satisfied" if req["satisfied"] else "GAP"
        lines.append(f"  [{mark}] {req['clause']}: {req['title']}")
    return "\n".join(lines)


@mcp.tool()
def robot_verify_conformance_attestation(
    attestation_json: JsonText, issuer_public_key_jwk: JsonText, issuer_did: Optional[str] = None
) -> str:
    """Verify a signed robot conformance attestation offline.

    Checks the assessor's proof over a RobotConformanceAttestation, bound to
    the issuer (proofPurpose assertionMethod, a key of the issuer DID, and the
    key inside a did:key issuer, or the key given for `issuer_did` otherwise),
    that it is in date, and that the embedded report matches its bound digest
    and summary, so a tampered report (for example a flipped 'conforms') is
    rejected.

    Args:
        attestation_json: The RobotConformanceAttestation credential as JSON.
        issuer_public_key_jwk: The assessor's Ed25519 public key as a JWK JSON
            string.
        issuer_did: The assessor DID the key belongs to. Required for a
            non-did:key assessor.

    Returns:
        'VALID' with the profile and verdict, or 'INVALID'.
    """
    from vouch.profiles.robotics import verify_conformance_attestation

    try:
        attestation = _load_json(attestation_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: attestation_json is not valid JSON ({e})"
    if not isinstance(attestation, dict):
        return "INVALID: the attestation must be a JSON object."

    signed, refusal = _held_to_the_pin(attestation, issuer_public_key_jwk)
    if refusal is not None:
        return f"INVALID: {refusal}."
    keys: Any = {issuer_did: issuer_public_key_jwk} if issuer_did else issuer_public_key_jwk
    try:
        # The post-quantum proof was checked above against the policy and its pins.
        ok, subject = verify_conformance_attestation(signed, keys, require_post_quantum=False)
    except Exception as e:
        return f"Error verifying attestation: {e}"
    if not ok or subject is None:
        return (
            "INVALID: the attestation does not verify (wrong key or issuer, out of date, "
            "tampered report, or wrong type)."
        )
    stopped = _stopped_here(attestation)
    if stopped is not None:
        return f"INVALID: {stopped[1]}."
    verdict = "conforms" if subject.get("conforms") else "does not conform"
    return (
        f"VALID: {subject.get('id')} {verdict} to {subject.get('regime')} "
        f"({subject.get('profileId')}), {subject.get('satisfiedCount')}/{subject.get('totalCount')} "
        f"requirements, report digest {subject.get('reportDigest')}."
    )


@mcp.tool()
def robot_verify_credential(
    credential_json: JsonText,
    ed25519_public_key_jwk: JsonText,
    mldsa_public_key: OptionalJsonText = None,
    issuer_did: Optional[str] = None,
) -> str:
    """Check a robot credential's signature, bound to its issuer, classical or post-quantum.

    The provenance-on-load check of the VLA accountability loop. It confirms
    who signed a vouch.profiles.robotics credential and that it is in date:

    - every proof uses proofPurpose assertionMethod and a verification method
      of the issuer DID;
    - the key belongs to that issuer: for a did:key issuer it is the key inside
      the DID (any other key is refused); for any other issuer pass
      `issuer_did`, and the key is accepted only for that DID;
    - the proof (or post-quantum proof set) verifies under that key;
    - any validFrom / validUntil is a strict time and holds now.

    It does not apply the rules of a particular credential type (a kill
    switch's authority list, a chain's links, a quorum's threshold). Use the
    type's own verify function for those. A post-quantum credential requires
    the ML-DSA public key. A classical (Ed25519-only) credential is refused
    unless the policy sets credential.requirePostQuantum to false, and is
    then checked without an ML-DSA key.

    Trust model: VALID means the holder of the key you supplied signed the
    credential, and the reply names that verified issuer. It does not mean the
    issuer is entitled to make the claim: a freshly minted did:key can sign
    anything about itself. Decide whether to trust the named issuer from your
    own configuration, never from the credential.

    Args:
        credential_json: The robot credential as JSON.
        ed25519_public_key_jwk: The issuer's Ed25519 public key as a JWK JSON
            string (or a Multikey).
        mldsa_public_key: Optional ML-DSA-44 public key (multikey string)
            for a post-quantum proof set.
        issuer_did: The DID the key belongs to. Required for a non-did:key
            issuer.

    Returns:
        'VALID' with the credential type and verified issuer, or 'INVALID'.
    """
    from vouch.profiles.robotics import verify_robot_credential
    from vouch.profiles.robotics._verify import issuer_id
    from vouch.verifier import shown_did

    try:
        credential = _load_json(credential_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: credential_json is not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "INVALID: the credential must be a JSON object."

    signed, refusal = _held_to_the_pin(credential, ed25519_public_key_jwk, mldsa_public_key)
    if refusal is not None:
        return f"INVALID: {refusal}."
    keys: Any = {issuer_did: ed25519_public_key_jwk} if issuer_did else ed25519_public_key_jwk
    try:
        # A set that was checked above is not checked again. Otherwise the
        # policy decides whether an Ed25519-only credential is refused
        # (credential.requirePostQuantum, true by default since 5.0).
        checked = signed is not credential
        given = None if checked else mldsa_public_key
        required = not checked and _policy().credential.require_post_quantum
        ok = verify_robot_credential(
            signed, keys, mldsa_public_key=given, require_post_quantum=required
        )
    except Exception as e:
        return f"Error verifying credential: {e}"

    if not ok:
        return (
            "INVALID: the credential does not verify as signed by its issuer under the supplied "
            "key(s), or is out of date."
        )
    stopped = _stopped_here(credential)
    if stopped is not None:
        return f"INVALID: {stopped[1]}."
    types = credential.get("type") or []
    names = [types] if isinstance(types, str) else types if isinstance(types, list) else []
    label = next(
        (
            t
            for t in names
            if t != "VerifiableCredential" and re.fullmatch(r"[A-Za-z0-9]{1,64}", str(t))
        ),
        "credential",
    )
    issuer = shown_did(issuer_id(credential.get("issuer")))
    return f"VALID: the {label} was signed by its issuer {issuer} and is in date."


# Pacing tools: the verify-side surface of the vouch.profiles.pacing rules.

#: The longest wait-proof chain pacing_check_advancement redoes, unless whoever
#: runs the server sets another in VOUCH_MCP_PACING_MAX_STEPS. The chain is
#: redone on the server's event loop, so this bounds how long one untrusted
#: record can hold the server (about a fifth of a second here).
PACING_MAX_STEPS = 1_000_000
PACING_MAX_STEPS_ENV = "VOUCH_MCP_PACING_MAX_STEPS"


def _pacing_max_steps() -> int:
    """The operator's limit on a redone chain: a whole number above zero."""
    text = os.environ.get(PACING_MAX_STEPS_ENV, "").strip()
    if not text:
        return PACING_MAX_STEPS
    if not re.fullmatch(r"[1-9][0-9]{0,17}", text):
        raise ValueError(f"{PACING_MAX_STEPS_ENV} must be a whole number above zero")
    return int(text)


def _pacing_record(credential: Dict[str, Any], key: Any, mldsa: Any = None) -> "tuple[Any, ...]":
    """``(the record to check, its proof rule, None)``, or ``(.., .., why not)``.

    When the policy says credential.requirePostQuantum, or has keys or suites
    that ask for a second signature, it decides. A set it had checked
    (:func:`_held_to_the_pin`) comes back with its Ed25519 proof alone, and is
    not checked for the second one again. Otherwise the record is read as
    ``vouch.profiles.pacing`` reads it by default.
    """
    from vouch.crypto.data_integrity import CRYPTOSUITE_ID

    rules = _policy().credential
    pin = next(iter(_pins_of(*_issuers_of(credential))), None)
    decides = (
        rules.post_quantum_stated
        or set(rules.require_suites) - {CRYPTOSUITE_ID}
        or (pin is not None and (pin.mldsa or pin.slhdsa128))
    )
    if decides:
        signed, refusal = _held_to_the_pin(credential, key, mldsa)
        if refusal is not None or signed is not credential:
            return signed, {"mldsa_keys": None, "require_post_quantum": False}, refusal
        required: Optional[bool] = rules.require_post_quantum
    else:
        refusal = _against_the_pin(credential, key)
        if refusal is None and mldsa and pin is not None:
            refusal = "the policy pins no ML-DSA key for this issuer"
        if refusal is not None:
            return credential, {}, refusal
        required = None
    known = None
    if mldsa:
        issuer = credential.get("issuer")
        if not isinstance(issuer, str):
            return credential, {}, "the record names no issuer"
        known = {issuer: mldsa}
    return credential, {"mldsa_keys": known, "require_post_quantum": required}, None


def _pacing_reasons(reasons: List[str]) -> str:
    """The reasons in one line, with what to give when an ML-DSA key is missing."""
    from vouch.profiles.pacing._common import (
        REASON_MLDSA_KEY_MISSING,
        REASON_POST_QUANTUM_REQUIRED,
    )

    plain = {
        REASON_MLDSA_KEY_MISSING: "the record has two signatures, so give its signer's ML-DSA key",
        REASON_POST_QUANTUM_REQUIRED: "the record has one signature, and two are asked for",
    }
    return "; ".join(f"{why} ({plain[why]})" if why in plain else why for why in reasons)


def _on_one_signature(*rules: Dict[str, Any]) -> str:
    """What an answer adds when a record was taken on one signature."""
    if all(rule["require_post_quantum"] is not None or rule["mldsa_keys"] for rule in rules):
        return ""
    return (
        " Only one signature (Ed25519) of a record was checked: give its signer's ML-DSA key "
        "to check both."
    )


@mcp.tool()
def pacing_check_advancement(
    credential_json: JsonText,
    operator_public_key: JsonText,
    log_root: str,
    registration_digest: str,
    expected_increment: Optional[float] = None,
    parameters: OptionalJsonText = None,
    operator_mldsa_public_key: OptionalJsonText = None,
) -> str:
    """Check that a step up in capability waited as long as it had to.

    A step up in capability must wait a set time, proven by a chain of hashes
    anyone can redo. This checks the operator's signed advancement record and
    the wait proof: the signatures, that the increment matches the recorded
    measurements, that the wait is long enough for it, that the chain started
    from this log root and registration, and that the chain redoes correctly.
    Redoing the chain takes time that grows with the length of the wait, so the
    server refuses a chain longer than its limit before any hashing. Whoever
    runs the server sets that limit (VOUCH_MCP_PACING_MAX_STEPS, one million
    steps by default). A caller cannot raise it.

    Args:
        credential_json: The signed advancement record as JSON.
        operator_public_key: The operator's Ed25519 public key as a JWK JSON
            string or a Multikey.
        log_root: The shared log root the wait had to start from.
        registration_digest: The digest of this step's own registration.
        expected_increment: The capability increment you measured or trust.
            When given, the record must declare the same one.
        parameters: The wait rules everyone agreed on, as a JSON object
            (baseSteps, stepsPerUnit, exponent, maxSteps). Leave out what
            matches the defaults. The record must have used the same ones.
        operator_mldsa_public_key: The operator's ML-DSA public key (a "u"
            Multikey). With it, both signatures are checked. A record with
            two signatures needs it, unless the policy pins the key.

    Returns:
        'ALLOW' when the record passes, or 'DENY' with the reasons.

    Trust model: this tool trusts the keys the caller supplies. ALLOW means the
    holder of those keys signed the record and the wait proof holds. The
    measurements are the operator's own, so pass `expected_increment` from an
    evaluation you trust, and take the keys, `log_root`, `registration_digest`
    and `parameters` from your own sources, never from the record. The record's
    dates are not checked.
    """
    from vouch.profiles.pacing.fuse import check_advancement

    try:
        credential = _load_json(credential_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: credential_json is not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "DENY: the advancement record must be a JSON object."
    try:
        agreed = None if parameters is None else _load_json(parameters)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: parameters is not valid JSON ({e})"
    if agreed is not None and not isinstance(agreed, dict):
        return "DENY: parameters must be a JSON object."

    try:
        max_steps = _pacing_max_steps()
        signed, rule, refusal = _pacing_record(
            credential, operator_public_key, operator_mldsa_public_key
        )
        if refusal is not None:
            return f"DENY: {refusal}"
        subject = signed.get("credentialSubject")
        steps = subject.get("requiredSteps") if isinstance(subject, dict) else None
        if isinstance(steps, int) and not isinstance(steps, bool) and steps > max_steps:
            return (
                f"DENY: the wait proof asks for {steps} steps, more than this server's limit of "
                f"{max_steps}. Whoever runs the server can raise {PACING_MAX_STEPS_ENV}."
            )
        reasons = check_advancement(
            signed,
            operator_public_key,
            log_root=log_root,
            registration_digest=registration_digest,
            parameters=agreed,
            expected_increment=expected_increment,
            **rule,
        )
    except Exception as e:
        return f"Error checking advancement: {e}"
    if reasons:
        return "DENY: " + _pacing_reasons(reasons)
    stopped = _stopped_here(credential)
    if stopped is not None:
        return f"DENY: {stopped[1]}"
    return (
        "ALLOW: the advancement record is signed with the key you supplied and its wait "
        f"proof holds.{_on_one_signature(rule)}"
    )


@mcp.tool()
def pacing_verify_threshold(
    reveal_json: JsonText,
    policy_json: JsonText,
    operator_public_key: JsonText,
    operator_mldsa_public_key: OptionalJsonText = None,
) -> str:
    """Check an opened safety threshold against the operator's signed commitment.

    An operator commits to its safety thresholds before any testing and can
    later open one while the rest stay hidden. This checks that the opened
    threshold really is one of the committed set.

    Args:
        reveal_json: The opened threshold, with its blinding value and
            inclusion proof, as JSON.
        policy_json: The operator's signed policy commitment as JSON.
        operator_public_key: The operator's Ed25519 public key as a JWK JSON
            string or a Multikey.
        operator_mldsa_public_key: The operator's ML-DSA public key (a "u"
            Multikey). With it, both signatures are checked. A record with
            two signatures needs it, unless the policy pins the key.

    Returns:
        'VALID' with the threshold's name, comparison, value and consequence,
        or 'INVALID' with the reasons.

    Trust model: this tool trusts the keys the caller supplies. VALID means the
    holder of those keys committed to a set that holds this threshold. It does
    not show when the commitment was made, or that it is the one in force now.
    Take the keys from your own configuration, never from the policy. The
    record's dates are not checked.
    """
    from vouch.profiles.pacing.redline import verify_open

    try:
        reveal = _load_json(reveal_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: reveal_json is not valid JSON ({e})"
    try:
        policy = _load_json(policy_json)
    except (json.JSONDecodeError, RecursionError) as e:
        return f"Error: policy_json is not valid JSON ({e})"
    if not isinstance(reveal, dict) or not isinstance(policy, dict):
        return "INVALID: the opened threshold and the policy must each be a JSON object."

    try:
        signed, rule, refusal = _pacing_record(
            policy, operator_public_key, operator_mldsa_public_key
        )
        if refusal is not None:
            return f"INVALID: {refusal}."
        reasons = verify_open(reveal, signed, operator_public_key, **rule)
    except Exception as e:
        return f"Error checking threshold: {e}"
    if reasons:
        return "INVALID: " + _pacing_reasons(reasons)
    stopped = _stopped_here(policy)
    if stopped is not None:
        return f"INVALID: {stopped[1]}."
    threshold = reveal["threshold"]
    shown = ", ".join(
        f"{field} {json.dumps(threshold.get(field))}"
        for field in ("name", "comparison", "value", "consequence")
    )
    said = f"VALID: the opened threshold is in the signed commitment: {shown}."
    return said + _on_one_signature(rule)


class _NotCounted(Exception):
    """Why the review receipts do not back an authorization."""


def _recounted(
    subject: Dict[str, Any], given: Dict[str, Any], figures: "tuple[float, float, float]"
) -> "tuple[float, int, List[Dict[str, Any]]]":
    """The review measure added up again from the receipts the authorization
    names, how many there are, and the rule each was read by. ``given`` holds the caller's receipts,
    reviewers' keys, artifacts and period.

    Raises:
        _NotCounted: A receipt is missing or does not verify, or together they
            fall short of what the authorization needs or states.
    """
    from vouch.profiles.pacing._common import Proofs
    from vouch.profiles.pacing.oversight import RECEIPT_TYPE, accumulate, check_ratio

    receipts, mldsa_keys = given["receipts"], given["mldsa_keys"]
    keys = {did: _as_text(key) for did, key in given["keys"].items()}
    named = subject.get("receipts")
    if not isinstance(named, list) or not all(isinstance(nonce, str) for nonce in named):
        raise _NotCounted("the authorization does not list its receipts")
    held: List[Dict[str, Any]] = []
    read: List[Dict[str, Any]] = []
    for receipt in receipts:
        if not isinstance(receipt, dict) or not isinstance(receipt.get("credentialSubject"), dict):
            raise _NotCounted("each receipt must be a signed record")
        nonce = receipt["credentialSubject"].get("id")
        if nonce not in named:
            continue
        reviewer = receipt.get("issuer")
        if not isinstance(reviewer, str) or reviewer not in keys:
            raise _NotCounted(f"no key was given for the reviewer of receipt {_quoted(nonce)}")
        signed, rule, refusal = _pacing_record(receipt, keys[reviewer], mldsa_keys.get(reviewer))
        if refusal is not None:
            raise _NotCounted(f"receipt {_quoted(nonce)}: {refusal}")
        refusal = Proofs(**rule).refusal(signed, keys[reviewer], RECEIPT_TYPE)
        if refusal is not None:
            raise _NotCounted(f"receipt {_quoted(nonce)}: {_pacing_reasons([refusal])}")
        stopped = _stopped_here(receipt)
        if stopped is not None:
            raise _NotCounted(f"receipt {_quoted(nonce)}: {stopped[1]}")
        read.append(rule)
        held.append(signed)
    found = accumulate(
        held,
        step_artifacts=given["artifacts"],
        period=given["period"],
        public_keys=keys,
        # Each receipt's signatures were checked above.
        require_post_quantum=False,
    )
    if found.reasons or found.skipped:
        why = "; ".join(sorted(set(found.reasons + found.skipped)))
        raise _NotCounted(f"a review receipt does not count for this step: {why}")
    missing = sorted(set(named) - set(found.receipts_used))
    if missing:
        raise _NotCounted(f"receipt {_quoted(missing[0])} is named but was not given")
    oversight, compute, ratio = figures
    short = check_ratio(
        compute_measure=compute,
        accumulation=found,
        ratio=ratio,
        class_floors=subject.get("classFloors"),
    )
    if short:
        raise _NotCounted("the review receipts add up to too little: " + "; ".join(short))
    if oversight > found.total + 1e-9:
        raise _NotCounted(
            f"the authorization states an oversight measure of {oversight}, and its receipts "
            f"add up to {found.total}"
        )
    return found.total, len(found.receipts_used), read


def _quoted(value: Any) -> str:
    """A name from a record, short and on one line."""
    return json.dumps(str(value)[:120])


@mcp.tool()
def pacing_verify_oversight(
    authorization_json: JsonText,
    operator_public_key: JsonText,
    expected_ratio: Optional[float] = None,
    expected_step: Optional[str] = None,
    receipts_json: OptionalJsonText = None,
    reviewer_public_keys: OptionalJsonText = None,
    step_artifacts: Optional[List[str]] = None,
    period: Optional[str] = None,
    operator_mldsa_public_key: OptionalJsonText = None,
    reviewer_mldsa_public_keys: OptionalJsonText = None,
    operator_figures_only: bool = False,
) -> str:
    """Check that enough human review stands behind one step of machine work.

    This checks the operator's signed authorization for the step. Then it
    checks each reviewer's signed receipt that the authorization names, adds
    the review measure up again from them, and compares it with what the
    required ratio asks for. The receipts, the reviewers' keys, the step's
    artifacts and the period are needed for that, and without them the answer
    is INVALID. To check only the figures the operator wrote, and not the
    reviews behind them, set `operator_figures_only`; the reply then says so.

    Args:
        authorization_json: The signed oversight authorization as JSON.
        operator_public_key: The operator's Ed25519 public key as a JWK JSON
            string or a Multikey.
        expected_ratio: The ratio you require. When given, the authorization
            must state the same one.
        expected_step: The step you are asking about. When given, an
            authorization for another step is refused.
        receipts_json: The reviewers' signed receipts, as a JSON list.
        reviewer_public_keys: Each reviewer's Ed25519 public key, as a JSON
            object from DID to key.
        step_artifacts: The digests of the artifacts this step uses. A receipt
            counts only when it covers one of them.
        period: The period the reviews belong to, such as "2026-Q4".
        operator_mldsa_public_key: The operator's ML-DSA public key (a "u"
            Multikey). With it, both signatures are checked. A record with
            two signatures needs it, unless the policy pins the key.
        reviewer_mldsa_public_keys: Each reviewer's ML-DSA public key, as a
            JSON object from DID to key, used as the operator's is.
        operator_figures_only: Check only the operator's own figures. The
            reviews behind them are then not checked.

    Returns:
        'VALID' with the step, the oversight measure, compute measure and
        required ratio, or 'INVALID' with the reasons.

    Trust model: this tool trusts the keys the caller supplies. The operator
    writes the ratio, so pass `expected_ratio` and `expected_step` from your
    own configuration, and take every key from there too. The receipts are
    weighed with the default weights. VALID does not show that the same reviews
    were not used for another step. The record's dates are not checked.
    """
    from vouch.profiles.pacing._common import subject_of
    from vouch.profiles.pacing.oversight import authorization_figures, verify_authorization

    given: Dict[str, Any] = {}
    for name, text in (
        ("authorization_json", authorization_json),
        ("receipts_json", receipts_json),
        ("reviewer_public_keys", reviewer_public_keys),
        ("reviewer_mldsa_public_keys", reviewer_mldsa_public_keys),
    ):
        try:
            given[name] = None if text is None else _load_json(text)
        except (json.JSONDecodeError, RecursionError) as e:
            return f"Error: {name} is not valid JSON ({e})"
    authorization, receipts = given["authorization_json"], given["receipts_json"]
    if not isinstance(authorization, dict):
        return "INVALID: the authorization must be a JSON object."
    if operator_figures_only and receipts is not None:
        return "INVALID: give the receipts or set operator_figures_only, not both."
    if not operator_figures_only:
        needed = {
            "receipts_json": isinstance(receipts, list),
            "reviewer_public_keys": isinstance(given["reviewer_public_keys"], dict),
            "step_artifacts": bool(step_artifacts),
            "period": bool(period),
        }
        lacking = [name for name, there in needed.items() if not there]
        if lacking:
            return (
                "INVALID: the reviews behind this step cannot be checked without "
                f"{', '.join(lacking)}. To check only the operator's own figures, set "
                "operator_figures_only to true."
            )
        if not isinstance(given["reviewer_mldsa_public_keys"], (dict, type(None))):
            return "INVALID: reviewer_mldsa_public_keys must be a JSON object."

    try:
        signed, rule, refusal = _pacing_record(
            authorization, operator_public_key, operator_mldsa_public_key
        )
        if refusal is not None:
            return f"INVALID: {refusal}."
        reasons = verify_authorization(
            signed,
            operator_public_key,
            expected_ratio=expected_ratio,
            expected_step=expected_step,
            **rule,
        )
        subject = subject_of(signed)
        step = _quoted(subject.get("id"))
        if reasons:
            for_step = f" (this authorization is for step {step})" if expected_step else ""
            return "INVALID: " + _pacing_reasons(reasons) + for_step
        figures = authorization_figures(subject)
        if figures is None:  # verify_authorization has already refused this case
            return "INVALID: oversight_ratio_not_met"
        oversight, compute, ratio = figures
        if operator_figures_only:
            answer = (
                f"VALID for the operator's own figures only: for step {step} it states an "
                f"oversight measure of {oversight}, which meets the required ratio {ratio} for "
                f"compute measure {compute}. The reviews behind that figure were not checked."
            ) + _on_one_signature(rule)
        else:
            total, count, read = _recounted(
                subject,
                {
                    "receipts": receipts,
                    "keys": given["reviewer_public_keys"],
                    "mldsa_keys": given["reviewer_mldsa_public_keys"] or {},
                    "artifacts": step_artifacts,
                    "period": period,
                },
                figures,
            )
            answer = (
                f"VALID: for step {step}, {count} signed review receipts add up to an oversight "
                f"measure of {total}, which meets the required ratio {ratio} for compute "
                f"measure {compute}."
            ) + _on_one_signature(rule, *read)
    except _NotCounted as e:
        return f"INVALID: {e}."
    except Exception as e:
        return f"Error checking oversight: {e}"
    stopped = _stopped_here(authorization)
    if stopped is not None:
        return f"INVALID: {stopped[1]}."
    return answer


#: What the server logs when its HTTP transport listens beyond this machine.
HTTP_EXPOSED_WARNING = (
    "vouch-mcp-signer is serving HTTP on {host}:{port}, which is not a loopback address. "
    "The HTTP transport has no authentication of its own: anyone who can reach this "
    "port can call every tool, the signing tools included. Put it behind a proxy that "
    "authenticates callers, or set VOUCH_MCP_HOST=127.0.0.1."
)


def _is_loopback(host: str) -> bool:
    """True when ``host`` is a loopback address or ``localhost``."""
    import ipaddress

    name = host.strip().strip("[]").lower()
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _warn_if_http_exposed(host: str, port: int) -> bool:
    """Log a warning when the HTTP transport listens on a non-loopback host.

    Returns:
        True when it warned.
    """
    if _is_loopback(host):
        return False
    logger.warning(HTTP_EXPOSED_WARNING.format(host=host, port=port))
    return True


def _keep_arguments_out_of_errors() -> None:
    """An argument a tool cannot read is named in the error, and its value is
    left out: it can hold a key."""
    for tool in mcp._tool_manager.list_tools():
        model = getattr(getattr(tool, "fn_metadata", None), "arg_model", None)
        if model is not None and not model.model_config.get("hide_input_in_errors"):
            model.model_config["hide_input_in_errors"] = True
            model.model_rebuild(force=True)


_keep_arguments_out_of_errors()


def _signed(answer: str) -> bool:
    """True for an answer that is a signed document, such as a credential, or
    a list of them, such as a grant chain: it carries what the caller asked
    to sign, and changing it would break it."""
    if not answer.startswith(("{", "[")):
        return False
    try:
        document = json.loads(answer)
    except (ValueError, RecursionError):
        return False
    if isinstance(document, list):
        return bool(document) and all(
            isinstance(item, dict) and "proof" in item for item in document
        )
    return isinstance(document, dict) and "proof" in document


def _hiding_keys(fn: Callable[..., Any]) -> Callable[..., Any]:
    """``fn``, with every private key in its answer or its error shown as
    ``[hidden]``: a key in any form the scan knows, and any bare key in an
    argument, on its own or inside it, as in a path or a web address. A
    signed document is returned as it is."""
    from vouch.tools.scan.finders import bare_keys_in
    from vouch.tools.scan.finders import hide_keys as hide

    def bare_keys(args: Any, kwargs: Dict[str, Any]) -> List[str]:
        return bare_keys_in(list(args) + list(kwargs.values()))

    def hidden_error(error: Exception, bare: List[str]) -> Optional[Exception]:
        shown = hide(str(error), bare)
        if shown == str(error):
            return None
        try:
            return type(error)(shown)
        except Exception:
            return ValueError(shown)

    def shown(answer: Any, bare: List[str]) -> Any:
        if isinstance(answer, str) and not _signed(answer):
            return hide(answer, bare)
        return answer

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def run_async(*args: Any, **kwargs: Any) -> Any:
            bare = bare_keys(args, kwargs)
            try:
                answer = await fn(*args, **kwargs)
            except Exception as error:
                hidden = hidden_error(error, bare)
                if hidden is None:
                    raise
                raise hidden from None
            return shown(answer, bare)

        return run_async

    @functools.wraps(fn)
    def run(*args: Any, **kwargs: Any) -> Any:
        bare = bare_keys(args, kwargs)
        try:
            answer = fn(*args, **kwargs)
        except Exception as error:
            hidden = hidden_error(error, bare)
            if hidden is None:
                raise
            raise hidden from None
        return shown(answer, bare)

    return run


def _keep_keys_out_of_answers() -> None:
    """A key a caller pasted into an argument is not repeated in an answer:
    every tool's answer is shown with its keys hidden. The ``scan`` tool's
    answer holds no key to begin with."""
    for tool in mcp._tool_manager.list_tools():
        if not getattr(tool.fn, "_hides_keys", False):
            tool.fn = _hiding_keys(tool.fn)
            tool.fn._hides_keys = True  # type: ignore[attr-defined]


_keep_keys_out_of_answers()

#: The settings whose values a message may repeat, such as a path.
_TYPED_SETTINGS = ("VOUCH_DID", "VOUCH_KEY", "VOUCH_GRANT", "VOUCH_POLICY", "VOUCH_DIR")


def main(argv: Optional[List[str]] = None) -> None:
    """Entry point of ``vouch-mcp-signer`` and ``vouch mcp-signer``; see
    :func:`_main`. A configuration error ends the process with one line per
    problem on stderr (``--traceback`` shows the traceback)."""
    from vouch.exceptions import PolicyError
    from vouch.tools.scan.finders import keys_hidden_on_stderr

    args = list(sys.argv[1:] if argv is None else argv)
    # A key pasted into a setting by mistake is not repeated in a message or
    # a log line: MCP clients keep the server's error stream in their logs.
    typed = args + [os.environ.get(name, "") for name in _TYPED_SETTINGS]
    with keys_hidden_on_stderr(typed):
        try:
            _main(args)
        except PolicyError as exc:
            if "--traceback" in args:
                raise
            print(f"Vouch Protocol: the MCP server cannot start: {exc}", file=sys.stderr)
            if exc.help and sys.stderr is not None:
                print(f"{HELP_PREFIX}{exc.help}", file=sys.stderr)
            raise SystemExit(2) from None


def _main(argv: Optional[List[str]] = None) -> None:
    """Entry point. Transport is selected by VOUCH_MCP_TRANSPORT.

    - 'stdio' (default): for local clients like Claude Desktop and Cursor.
    - 'http' / 'streamable-http': for remote / hosted deployments. It has no
      authentication of its own, so it listens on 127.0.0.1 by default, and
      the server logs a warning when VOUCH_MCP_HOST is anything else.
    - 'sse': the HTTP+SSE transport, deprecated by the MCP specification;
      kept for existing clients during the deprecation window. Use
      Streamable HTTP for anything new. It carries the same warning.

    ``--policy`` names the policy file (else VOUCH_POLICY, else
    ``$VOUCH_DIR/policy.json``; never one in the working folder). The server
    will not start without one.

    create_authority_state keeps the last epoch it published in
    ``$VOUCH_DIR/mcp``, so it survives a restart. The server creates the
    folder owner-only if it is missing, and will not start when the folder or
    its record cannot be used safely (on POSIX: owned by another user, or
    writable by others).

    ``--aat-chain`` points at an AAT delegation chain; ``check_action_aat``
    then sources its rules from that chain's leaf, once ``--aat-root-key``
    names the root public key it must start at.
    """
    global \
        _AAT_CHAIN, \
        _AAT_HOLDER_KEY, \
        _AAT_ROOT_KEY, \
        _POLICY_PATH, \
        _POLICY_GIVEN, \
        _ALLOW_CALLER_TIME
    global _STATE_DIR

    import argparse

    from vouch.policy import vouch_dir

    parser = argparse.ArgumentParser(
        prog="vouch-mcp-signer", description="Vouch Protocol MCP signer server."
    )
    parser.add_argument(
        "--policy",
        metavar="PATH",
        default=None,
        help=(
            "The policy file (default: VOUCH_POLICY, else your own policy, "
            "$VOUCH_DIR/policy.json; a vouch-policy.json in the working folder is never read)."
        ),
    )
    parser.add_argument(
        "--allow-caller-time",
        dest="allow_caller_time",
        action="store_true",
        help="Let a tool caller's now_iso stand even when it is far from this server's clock.",
    )
    parser.add_argument(
        "--traceback",
        action="store_true",
        help="Show the full traceback when the server cannot start.",
    )
    parser.add_argument(
        "--aat-chain",
        metavar="PATH",
        default=None,
        help="Path to an AAT delegation chain. Rules are then sourced from the chain's leaf.",
    )
    parser.add_argument(
        "--aat-holder-key",
        metavar="PATH",
        default=None,
        help=(
            "Path to the PEM holder key matching the AAT leaf, used to mint "
            "proof-of-possession locally."
        ),
    )
    parser.add_argument(
        "--aat-root-key",
        metavar="PATH",
        default=None,
        help="Path to the PEM root public key the AAT chain must start at. Without it the "
        "AAT gate denies.",
    )
    args, _ = parser.parse_known_args(argv)

    _POLICY_PATH = _startup_policy_path(args.policy, os.environ)
    _POLICY_GIVEN = args.policy
    _ALLOW_CALLER_TIME = bool(args.allow_caller_time)
    _AAT_CHAIN = args.aat_chain
    _AAT_HOLDER_KEY = args.aat_holder_key
    _AAT_ROOT_KEY = args.aat_root_key
    _STATE_DIR = os.path.join(vouch_dir(), "mcp")
    _aat_gate_cache.clear()
    _check_config_at_startup()
    if _POLICY_PATH and sys.stderr is not None:
        # On standard error: standard output carries the MCP messages.
        print(policy_start_line(_POLICY_PATH, args.policy, os.environ), file=sys.stderr)
    _check_state_at_startup()
    _check_grant_at_startup()

    transport = os.getenv("VOUCH_MCP_TRANSPORT", "stdio").lower().replace("_", "-")
    if transport in ("http", "streamable-http", "sse"):
        _warn_if_http_exposed(_HOST, _PORT)
    if transport in ("http", "streamable-http"):
        if _MCP_SDK_V2:
            mcp.run(transport="streamable-http", host=_HOST, port=_PORT)
        else:
            mcp.run(transport="streamable-http")
    elif transport == "sse":
        if _MCP_SDK_V2:
            mcp.run(transport="sse", host=_HOST, port=_PORT)
        else:
            mcp.run(transport="sse")
    else:
        mcp.run()


if __name__ == "__main__":
    main()
