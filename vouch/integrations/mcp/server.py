"""
Vouch Protocol MCP Server.

A Model Context Protocol server, built on the official MCP Python SDK,
that lets MCP-compatible clients (Claude Desktop, Cursor, agent
frameworks in any language) both *issue* and *verify* Vouch Credentials.

Works with both major lines of the official SDK: mcp 1.x (protocol
revisions up to 2025-11-25, FastMCP class) and mcp 2.x (the stateless
2026-07-28 revision, MCPServer class). All tools here are stateless
request/response functions, and session vouchers are explicit signed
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
    create_session     Issue a trust-decaying session voucher (Heartbeat).
    check_revocation   Check a credential's BitstringStatusList entry.
    get_identity       Return this agent's DID.
    evaluate_freshness Bounded-staleness revocation gate for offline/DTN use.
    verify_disconnected_edge  Authenticate a disconnected-edge (DTN) credential.
    scan               Scan text for leaked private keys and key material.
    decode_did         Decode a DID key / Multikey and report its algorithm.
    delegate           Issue a narrowed sub-delegation grant to another agent.
    check_action       Decide if a DID may act on a resource (Shield rules).
    check_action_aat   Decide if an AAT delegation chain permits a tool call.
    check_trust        Recompute a session voucher's decayed trust vs a threshold.
    disclose_ai_origin Sign a disclosure that content is AI-generated.
    create_authority_state    Publish this authority's signed epoch and status.
    verify_authority_state    Verify an AuthorityState credential someone published.
    check_authority_freshness Apply the Authority Freshness gate to an action.
    reputation         Compute an agent's reputation score from its outcomes.
    attribute          Attribute authorship from a signed attribution manifest.

The sign tool signs only what the Shield rules file (VOUCH_RULES) allows. With
no rules file it signs nothing, and its reply says how to add one.

Run (stdio, for Claude Desktop / Cursor):
    VOUCH_PRIVATE_KEY=... VOUCH_DID=... vouch-mcp

Run (Streamable HTTP, for remote / hosted use):
    VOUCH_MCP_TRANSPORT=http VOUCH_MCP_HOST=0.0.0.0 VOUCH_MCP_PORT=8080 \
        VOUCH_PRIVATE_KEY=... VOUCH_DID=... vouch-mcp

Run (with Shield rules, so the server refuses to sign what policy forbids):
    VOUCH_RULES=rules.yaml VOUCH_PRIVATE_KEY=... VOUCH_DID=... vouch-mcp

Run (sourcing authority from an AAT delegation chain):
    VOUCH_PRIVATE_KEY=... VOUCH_DID=... vouch-mcp --aat-chain leaf.json
"""

from __future__ import annotations

import json
import os
from typing import Optional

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
        raise SystemExit(
            "The Vouch MCP server requires the MCP SDK. Install it with:\n"
            "    pip install 'vouch-protocol[mcp]'\n"
            "or\n"
            "    pip install mcp\n"
            f"(import error: {exc})"
        )

from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    identity_problem,
    resolve_signer,
    sign_intent,
)

_HOST = os.getenv("VOUCH_MCP_HOST", "127.0.0.1")
_PORT = int(os.getenv("VOUCH_MCP_PORT", "8080"))

# Optional AAT delegation source. When VOUCH_AAT_CHAIN points at a verified
# Attenuating Authorization Token chain, ``check_action_aat`` sources its rules
# from that chain's leaf. See integrations/aat/README.md.
_AAT_CHAIN = os.getenv("VOUCH_AAT_CHAIN")
_AAT_HOLDER_KEY = os.getenv("VOUCH_AAT_HOLDER_KEY")
_aat_gate_cache: dict = {}

# Shield rules. Without a rules file Shield holds no authority and denies all.
_RULES_PATH = os.getenv("VOUCH_RULES")
_shield_cache: dict = {}

_NO_IDENTITY = (
    "Error: no Vouch identity configured. Set VOUCH_PRIVATE_KEY and VOUCH_DID, or run 'vouch init'."
)


def _no_identity_message() -> str:
    """Why this server has no identity to sign with, and what to do. With
    nothing saved at all, the answer also names the environment settings an
    MCP client can pass instead."""
    problem = identity_problem()
    if problem and problem != NO_IDENTITY_PROBLEM:
        return f"Error: {problem}."
    return _NO_IDENTITY


def _rules_example(did: str, action: str, target: str, resource: str) -> str:
    """A minimal rules file that allows exactly this one action, as JSON."""
    return json.dumps(
        {
            "version": 2,
            "deny_default": True,
            "rules": [
                {
                    "did": did,
                    "allow": [{"action": action, "target": target, "resource": resource}],
                }
            ],
        },
        separators=(",", ":"),
    )


def _rules_fix(
    decision, did: str, action: str, target: str, resource: str, *, own_did: bool = False
) -> Optional[str]:
    """What to do about a refusal that comes from the rules setup rather than
    the rules themselves, or None.

    With no rules file the server signs nothing (deny by default), so the fix
    names VOUCH_RULES and gives a minimal file for this action. A rules file
    that could not be loaded gives its cause, for example that YAML rules need
    PyYAML. With ``own_did`` (the sign tool), a rules file with no rules for
    the DID this server signs as names that DID and the entry to add.
    """
    from vouch.shield.rules import REASON_MALFORMED_RULES, REASON_UNKNOWN_DID

    if not _RULES_PATH:
        return (
            "no rules file is set, so this server signs nothing: set VOUCH_RULES to a rules "
            "file; minimal JSON example: " + _rules_example(did, action, target, resource)
        )
    if decision.reason == REASON_MALFORMED_RULES:
        cause = _shield().rules.malformed_reason
        if cause:
            return cause
    if decision.reason == REASON_UNKNOWN_DID and own_did:
        return (
            f"the rules file ({_RULES_PATH}) has no rules for {did}, the DID this server "
            "signs as: add an entry for it; minimal JSON example: "
            + _rules_example(did, action, target, resource)
        )
    return None


def _shield():
    """The server's Shield, built once from VOUCH_RULES."""
    if "shield" not in _shield_cache:
        from vouch.shield import Shield, ShieldConfig

        _shield_cache["shield"] = Shield(
            ShieldConfig(rules_path=_RULES_PATH, require_signature=False)
        )
    return _shield_cache["shield"]


def _tool_trusted_roots() -> Optional[list]:
    """The trusted starting points for a delegation chain: VOUCH_TRUSTED_ROOTS or
    the saved list (``vouch trust``), else VOUCH_TRUSTED_ISSUERS. None when
    nothing is configured, in which case a chained credential is refused."""
    from vouch.trusted_roots import TrustedRootError, default_roots, normalize_root

    roots = default_roots()
    if roots:
        return list(roots)
    issuers = []
    for raw in os.getenv("VOUCH_TRUSTED_ISSUERS", "").split(","):
        if raw.strip():
            try:
                issuers.append(normalize_root(raw.strip()))
            except TrustedRootError:
                continue
    return issuers or None


def _tool_trusted_issuers() -> frozenset:
    """Issuers the status and freshness tools will fetch anything for:
    VOUCH_TRUSTED_ISSUERS, the trusted roots, and this server's own DID."""
    trusted = set(_tool_trusted_roots() or [])
    own = resolve_signer()
    if own is not None and getattr(own, "did", None):
        trusted.add(own.did)
    return frozenset(trusted)


def _claimed_issuer(credential: object) -> Optional[str]:
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


def _load_json(text: str):
    """``json.loads`` that refuses deeply nested text before parsing it.

    Raises:
        json.JSONDecodeError: the text is not JSON, or nests too deeply for the
            verify code to walk.
    """
    from vouch.keys import _json_too_deep
    from vouch.nesting import MAX_NESTING

    if _json_too_deep(text, MAX_NESTING):
        raise json.JSONDecodeError("nested too deeply", text if isinstance(text, str) else "", 0)
    try:
        return json.loads(text)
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


if _MCP_SDK_V2:
    # mcp>=2.0 takes host/port per transport at run() time, not here.
    mcp = _ServerClass("vouch")
else:
    mcp = _ServerClass("vouch", host=_HOST, port=_PORT)


@mcp.tool()
def sign(
    action: str,
    target: str,
    resource: Optional[str] = None,
    post_quantum: bool = False,
    valid_seconds: Optional[int] = None,
) -> str:
    """Issue a Vouch Credential authorizing a single sensitive action.

    Call this before any authenticated request to an external service. The
    returned credential binds this agent's identity to this exact action and
    resource, so a downstream service can confirm the call was authorized.

    Args:
        action: The verb, e.g. 'read', 'write', 'execute', 'send'.
        target: The service or URL being called.
        resource: The specific object, e.g. 'customer:123'. Defaults to target.
        post_quantum: If true, sign under the hybrid post-quantum profile
            (hybrid-eddsa-mldsa44-jcs-2026) for regulated deployments.
            Requires the server to have 'vouch-protocol[pq]' installed.
        valid_seconds: How long the credential stays valid, in seconds.
            Leave it out for the default of five minutes.

    Signing needs a rules file (VOUCH_RULES) that allows the action. Without
    one every request is refused, and the refusal carries a "fix" with a
    minimal rules file for the action asked for.

    Returns:
        A compact JSON Vouch Credential to attach as a 'Vouch-Credential' header.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    resolved_resource = resource or target
    if valid_seconds is not None and (
        isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds < 1
    ):
        return "Error: valid_seconds must be a whole number of seconds, at least 1."

    # Consult Shield before signing. A credential is a statement this agent
    # authorised the action; if policy says it may not, there is nothing to
    # attest and no credential is issued. The refusal is structured so a caller
    # can tell it apart from a signing error.
    decision = _shield().check(
        signer.get_did(), action=action, target=target, resource=resolved_resource
    )
    if not decision.allow:
        refusal = {
            "error": "refused",
            "reason": decision.reason,
            "action": action,
            "target": target,
            "resource": resolved_resource,
        }
        fix = _rules_fix(
            decision, signer.get_did(), action, target, resolved_resource, own_did=True
        )
        if fix:
            refusal["fix"] = fix
        return json.dumps(refusal, separators=(",", ":"))

    intent = {"action": action, "target": target, "resource": resolved_resource}
    try:
        if post_quantum:
            credential = signer.sign_hybrid(intent, valid_seconds=valid_seconds)
        elif valid_seconds is not None:
            # The caller chose how long this credential lasts.
            credential = signer.sign(intent=intent, valid_seconds=valid_seconds)
        else:
            credential = sign_intent(
                action,
                target=target,
                resource=resolved_resource,
                signer=signer,
                publish=False,
            )
        return json.dumps(credential, separators=(",", ":"))
    except Exception as e:
        return f"Error issuing Vouch Credential: {e}"


@mcp.tool()
def verify(credential_json: str, public_key: Optional[str] = None) -> str:
    """Verify a Vouch Credential that another agent or service presented.

    This is the receiving side: given a credential (the JSON another party's
    sign produced), confirm the signature, validity window, and intent
    binding. Any MCP client can call this without installing an SDK.

    Each short-lived credential (valid 12 hours or less) verifies once per
    server: this server remembers every such credential it accepts until it
    expires, so presenting the same one again answers "this credential was
    already used". Verify a credential when you
    are about to act on it, not as a preview.

    Args:
        credential_json: The credential as a JSON string.
        public_key: Optional Multikey public key of the issuer. If omitted,
            the issuer's DID is resolved to fetch its key (did:key offline,
            did:web over the network). If the key cannot be obtained, the
            credential is rejected rather than accepted.

    Returns:
        A human-readable verdict: the issuer DID and authorized intent when
        valid, or a rejection reason. A credential that names a parent grant
        (a sub-grant) adds the line "This is a sub-grant: verify it with its
        grant chain." A JSON list (such as a grant chain) is rejected with a
        line that says to pass one grant or one credential instead.
    """
    # Use the module-level resolver-enabled verify(). When no public_key is
    # supplied it resolves the issuer's key from the credential's DID and
    # checks the signature. Critically, it fails closed: an unresolvable key
    # yields (False, None), so a forged or tampered credential is rejected
    # instead of passing on structural checks alone. (The static
    # Verifier.verify skips the signature check entirely when given no key.)
    from vouch import verify as verify_credential

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"REJECTED: not valid JSON ({e})"
    if isinstance(credential, list):
        # A grant chain, most likely: say what to pass instead.
        from vouch.grant_chain import JSON_LIST_HINT

        return f"REJECTED: the credential must be a JSON object\n  {JSON_LIST_HINT}"
    if not isinstance(credential, dict):
        return "REJECTED: the credential must be a JSON object"

    # Trust first: verifying may fetch the issuer's DID document (no key given
    # for a did:web issuer) or a status list. Nothing is fetched for an issuer
    # this server does not trust.
    issuer = _claimed_issuer(credential)
    needs_fetch = "credentialStatus" in credential or (
        public_key is None and not (issuer or "").startswith("did:key:")
    )
    if needs_fetch and (issuer is None or issuer not in _tool_trusted_issuers()):
        return (
            "REJECTED: the issuer is not trusted here, so nothing was fetched. Pass "
            "public_key, or add the issuer to VOUCH_TRUSTED_ISSUERS."
        )

    try:
        outcome = verify_credential(
            credential, public_key=public_key, trusted_roots=_tool_trusted_roots()
        )
    except Exception as e:
        # The error type only: an error message may carry fetched data.
        return f"REJECTED: verification error ({type(e).__name__})"

    is_valid, passport = outcome
    if not is_valid or passport is None:
        reason = getattr(outcome, "reason", None)
        if reason:
            return f"REJECTED: {reason}"
        return "REJECTED: signature, validity window, or schema check failed."

    intent = getattr(passport, "intent", {}) or {}
    issuer = getattr(passport, "iss", None) or getattr(passport, "sub", "(unknown)")
    verdict = (
        "VERIFIED\n"
        f"  issuer:   {issuer}\n"
        f"  action:   {intent.get('action')}\n"
        f"  target:   {intent.get('target')}\n"
        f"  resource: {intent.get('resource')}"
    )
    if getattr(passport, "parent_grant_digest", None) is not None:
        # A sub-grant (any digest, an empty string included) verifies on its
        # own; its chain is checked apart.
        from vouch.grant_chain import SUB_GRANT_NOTE

        verdict += f"\n  {SUB_GRANT_NOTE}"
    return verdict


@mcp.tool()
def create_session(
    purpose: str,
    valid_seconds: int = 3600,
    decay_lambda: float = 0.0005,
    initial_trust: float = 1.0,
) -> str:
    """Issue a trust-decaying session voucher (Heartbeat Protocol).

    Unlike a plain long-lived credential, a session voucher carries a trust
    value that decays over time (Trust Entropy). A verifier recomputes the
    current trust with compute_trust_at and can refuse a high-stakes action
    once trust falls below a threshold, unless the session is refreshed.

    Args:
        purpose: What the session is for, e.g. 'calendar_access'.
        valid_seconds: Voucher lifetime in seconds (default 3600).
        decay_lambda: Trust decay rate per second (default 0.0005).
        initial_trust: Starting trust in [0, 1] (default 1.0).

    Returns:
        A compact JSON session voucher with an eddsa-jcs-2022 proof.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    try:
        from vouch import data_integrity
        from vouch.vc import build_session_voucher

        voucher = build_session_voucher(
            subject_did=signer.did,
            validator_dids=[signer.did],
            decay_lambda=decay_lambda,
            initial_trust=initial_trust,
            max_ttl_seconds=valid_seconds,
            scope=[purpose],
            valid_seconds=valid_seconds,
        )
        proof = data_integrity.build_proof(
            voucher,
            private_key=signer._raw_priv,
            verification_method=signer.verification_method_id(),
        )
        voucher["proof"] = proof
        return json.dumps(voucher, separators=(",", ":"))
    except Exception as e:
        return f"Error creating session: {e}"


@mcp.tool()
def check_revocation(credential_json: str) -> str:
    """Check whether a credential has been revoked via its status list.

    Reads the credential's BitstringStatusList entry (credentialStatus) and,
    only for an issuer this server trusts (VOUCH_TRUSTED_ISSUERS, the trusted
    roots, or this server itself), verifies the credential, fetches the status
    list through the guarded fetcher, checks that the list is signed by the
    credential's issuer and is inside its validity window, and reads the bit.
    Anything that cannot be checked is reported as UNAVAILABLE, never ACTIVE.

    Args:
        credential_json: The credential as a JSON string.

    Returns:
        'ACTIVE', 'REVOKED', 'SUSPENDED', 'UNAVAILABLE', 'UNTRUSTED ISSUER',
        'INVALID', or a note that the credential is not individually revocable
        (no credentialStatus attached).
    """
    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError:
        return "Error: not valid JSON"
    if not isinstance(credential, dict):
        return "Error: the credential must be a JSON object"

    if "credentialStatus" not in credential:
        return "NOT REVOCABLE: credential has no credentialStatus entry."

    # Trust first: nothing is fetched for an issuer this server does not trust.
    issuer = _claimed_issuer(credential)
    if issuer is None or issuer not in _tool_trusted_issuers():
        return (
            "UNTRUSTED ISSUER: this server only checks credentials from issuers in "
            "VOUCH_TRUSTED_ISSUERS or the trusted roots."
        )

    try:
        from vouch.verifier import Verifier

        outcome = Verifier(allow_did_resolution=True).check_vouch_credential(
            credential, trusted_roots=_tool_trusted_roots(), check_status=True
        )
    except Exception:  # noqa: BLE001 - fixed answer; never echo what was fetched
        return "UNAVAILABLE: revocation status could not be checked."
    is_valid, _passport = outcome
    if is_valid:
        return "ACTIVE"
    reason = getattr(outcome, "reason", None)
    if reason == "revoked":
        return "REVOKED"
    if reason == "suspended":
        return "SUSPENDED"
    if reason == "status_unavailable":
        return "UNAVAILABLE: revocation status could not be checked."
    return "INVALID: the credential did not verify, so its status was not trusted."


@mcp.tool()
def get_identity() -> str:
    """Return this agent's DID (Decentralized Identifier)."""
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    return f"Agent DID: {signer.did}"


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
def evaluate_freshness(
    tier: str = "critical",
    snapshot_json: Optional[str] = None,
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
            (VOUCH_TRUSTED_ISSUERS, the trusted roots, or this server) and its
            signature verifies; otherwise it counts as no snapshot.
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to now.

    Returns:
        'ALLOW' or 'DENY' with the reason (snapshot age vs. the tier budget).
    """
    from vouch.status_list import evaluate_freshness as _eval

    from vouch.status_list import verify_status_list_signature

    snapshot = None
    if snapshot_json:
        try:
            snapshot = _load_json(snapshot_json)
        except json.JSONDecodeError as e:
            return f"Error: snapshot_json is not valid JSON ({e})"

    try:
        now = _parse_now(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"

    # A snapshot only counts when a trusted issuer signed it. Anything else is
    # treated as no snapshot at all (so only 'routine' can still be allowed).
    note = ""
    if snapshot is not None:
        issuer = _claimed_issuer(snapshot)
        if issuer is None or issuer not in _tool_trusted_issuers():
            snapshot, note = None, "the snapshot's issuer is not trusted, so it was not used"
        elif not verify_status_list_signature(snapshot, now=now):
            snapshot, note = None, "the snapshot is not signed by its issuer, so it was not used"

    verdict = _eval(tier=tier, snapshot=snapshot, now=now)
    mark = "ALLOW" if verdict.allow else "DENY"
    reason = f"{verdict.reason} ({note})" if note else verdict.reason
    return f"{mark} (tier={verdict.tier}): {reason}"


@mcp.tool()
def check_intent_freshness(
    credential_json: str,
    last_pulse: str,
    tier: str = "high",
    escrow_public_key: Optional[str] = None,
    public_key: Optional[str] = None,
    now_iso: Optional[str] = None,
) -> str:
    """Decide if a reasoned action's intent seal is fresh enough for its tier.

    Event-triggered intent recheck (the secondary seal). A heartbeat proves an
    agent is still running; it does not prove the agent's intent is current at the
    moment of a sensitive action. Someone who knows the pulse interval could time a
    sensitive action to land in the gap between two heartbeats, riding on an intent
    sealed earlier.

    The credential's own signature is checked first (with ``public_key``, or
    the key of a did:key issuer, or the DID document of a trusted did:web
    issuer). For a sensitive tier the seal must be one an escrow witnessed: the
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
        public_key: The agent's Ed25519 key (Multikey or JWK). Optional for a
            did:key issuer or a trusted did:web issuer.
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to now.

    Returns:
        'FRESH' when the seal is current for the tier, 'STALE' with the stable
        reason string (for example 'intent_seal_stale:...'), or 'REJECTED' when
        the credential does not verify.
    """
    from vouch.intent_recheck import (
        TIER_CRITICAL,
        TIER_HIGH,
        TIER_LOW,
        TIER_MEDIUM,
        TIER_ROUTINE,
        verify_intent_freshness,
    )
    from vouch.reasoning import ReasonedActionError, check_reasoned_action

    tiers = {
        "routine": TIER_ROUTINE,
        "low": TIER_LOW,
        "medium": TIER_MEDIUM,
        "high": TIER_HIGH,
        "critical": TIER_CRITICAL,
    }
    tier_value = tiers.get(tier.lower(), TIER_HIGH)

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"Error: credential_json is not valid JSON ({e})"
    if not isinstance(credential, dict):
        return "Error: the credential must be a JSON object"
    try:
        now = _parse_now(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"

    agent_key = public_key
    if agent_key is None:
        issuer = _claimed_issuer(credential)
        proof = credential.get("proof")
        vm = proof.get("verificationMethod") if isinstance(proof, dict) else None
        if issuer is None or not isinstance(vm, str):
            return "REJECTED: invalid_proof"
        # Nothing is fetched for a did:web issuer this server does not trust.
        if not issuer.startswith("did:key:") and issuer not in _tool_trusted_issuers():
            return "REJECTED: no key for this issuer (pass public_key)"
        from vouch.status_list import default_key_resolver

        agent_key = default_key_resolver(issuer, vm)
        if agent_key is None:
            return "REJECTED: no key for this issuer (pass public_key)"

    try:
        reason = check_reasoned_action(
            credential,
            agent_key,
            escrow_public_key=escrow_public_key,
            require_escrow=tier_value >= TIER_HIGH,
            now=now,
        )
        if reason is not None:
            return f"REJECTED (tier={tier}): {reason}"
        reason = verify_intent_freshness(
            credential, tier_value, last_pulse, escrow_public_key=escrow_public_key, now=now
        )
    except (ReasonedActionError, ValueError):
        return "Error: last_pulse must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"
    if reason is None:
        return f"FRESH (tier={tier}): intent seal is current for this action"
    return f"STALE (tier={tier}): {reason}"


@mcp.tool()
def verify_disconnected_edge(credential_json: str, public_key: str) -> str:
    """Authenticate a disconnected-edge (DTN) credential's signature.

    Verifies the eddsa-jcs-2022 proof of any disconnected-edge credential type
    (PAD-106 to PAD-124): freshness tokens, channel-geometry presence,
    ephemeris-scoped grants, dead-man and accumulator revocation, distress and
    trust-state updates, time-quality, autonomy schedules, integrity risk,
    perception claims, DTN bundle custody, and more. This confirms authenticity
    and returns the credential's type and subject; the geometry, epoch-gap, region,
    and staleness *predicates* are applied by the holder with its own local state
    (position, epoch, clock), so they are not evaluated here.

    Args:
        credential_json: The disconnected-edge credential as a JSON string.
        public_key: The issuer's Ed25519 public key (Multikey or JWK).

    Returns:
        'VERIFIED' with the credential type and subject, or a rejection reason.
    """
    from vouch import data_integrity
    from vouch.verifier import _coerce_ed25519_public_key

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"REJECTED: not valid JSON ({e})"

    type_field = credential.get("type") or []
    types = [type_field] if isinstance(type_field, str) else list(type_field)
    edge_type = next((t for t in types if t in _DISCONNECTED_EDGE_TYPES), None)
    if edge_type is None:
        return (
            "REJECTED: not a disconnected-edge credential type. Use 'verify' for "
            "general Vouch credentials."
        )

    try:
        key = _coerce_ed25519_public_key(public_key)
        if key is None or not data_integrity.verify_proof(credential, key):
            return "REJECTED: signature or proof check failed."
    except Exception as e:
        return f"REJECTED: verification error ({e})"

    subject = credential.get("credentialSubject", {})
    return (
        "VERIFIED\n"
        f"  type:    {edge_type}\n"
        f"  issuer:  {credential.get('issuer', '(unknown)')}\n"
        f"  subject: {json.dumps(subject, separators=(',', ':'))}\n"
        "  note:    authenticity only; apply freshness/geometry/region predicates "
        "with your local state."
    )


# Key-hygiene and DID tools. These back the two capabilities README.md
# advertises out of the box ("scan for leaked keys" and "decode DIDs") but the
# server did not previously expose.


@mcp.tool()
def scan(text: str) -> str:
    """Scan text for leaked Vouch private keys and other key material.

    Run this over anything about to leave a trust boundary -- a diff, a log
    line, a chat message, a file the agent is about to paste or commit -- to
    catch an Ed25519 private JWK, a private multibase key, a hybrid
    post-quantum secret, a seed env var, or a DID document that embeds a
    private key, before it is exposed.

    Args:
        text: The text to scan (source, config, log output, message body).

    Returns:
        'CLEAN' when nothing sensitive is found, or a list of findings with
        their kind, severity, line, and remediation.
    """
    from vouch.scan import scan_text

    try:
        findings = scan_text(text)
    except Exception as e:
        return f"Error scanning: {e}"

    if not findings:
        return "CLEAN: no leaked key material detected."

    lines = [f"LEAK RISK: {len(findings)} finding(s)."]
    for f in findings:
        lines.append(
            f"  [{f.severity.name}] {f.kind.name} at line {f.line}: "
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
    from vouch.multikey import decode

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


@mcp.tool()
def delegate(
    action: str,
    target: str,
    resource: str,
    to: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    reputation_score: Optional[int] = None,
    parent: Optional[str] = None,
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
        to: Optional DID of the intended sub-agent (audience binding).
        valid_seconds: Optional lifetime of the grant in seconds.
        reputation_score: Optional reputation score that this server (the
            issuer) states about itself on the grant. It is the issuer's own
            claim; nothing checks it, and it does not limit the sub-agent.
        parent: Optional JSON of a grant this server's identity was handed, or
            the grant chain it was handed (a list of grants, root first). With
            it, the new grant is a sub-grant that names its parent by digest,
            and ``to`` is required. An empty string is refused; leave it out
            for a root grant.

    Returns:
        A compact JSON delegation grant to pass to the sub-agent as its
        parent. With ``parent``, a compact JSON grant chain (a list of
        grants, root first) to hand on instead.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    try:
        from vouch import delegate as _delegate
        from vouch import grant_chain as _grant_chain

        parent_value = None
        if parent is not None:
            # Given means given: an empty parent is refused, never read as
            # "no parent" (which would issue a root grant instead).
            if not isinstance(parent, str) or not parent.strip():
                return "Error issuing delegation: 'parent' must be a grant or a list of grants."
            if not to:
                return "Error issuing delegation: 'to' is required when 'parent' is given."
            parent_value = _load_json(parent)
            if not isinstance(parent_value, (dict, list)):
                return "Error issuing delegation: 'parent' must be a grant or a list of grants."

        grant = _delegate(
            action=action,
            target=target,
            resource=resource,
            to=to,
            signer=signer,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            parent=parent_value,
        )
        if grant is None:
            return "Error: delegation could not be issued."
        if parent_value is not None:
            return json.dumps(_grant_chain(parent_value, grant), separators=(",", ":"))
        return json.dumps(grant, separators=(",", ":"))
    except Exception as e:
        return f"Error issuing delegation: {e}"


@mcp.tool()
def check_action(
    action: str,
    target: str,
    resource: str,
    did: str,
) -> str:
    """Decide whether a DID may take one action on one resource (Shield).

    A pure authorization check against this server's rules file. It matches on
    the same three fields a Vouch Credential binds in ``credentialSubject.intent``,
    so the policy asks exactly the question the evidence answers.

    Requires VOUCH_RULES to point at a Shield rules file. Without it Shield
    holds no authority and everything is denied.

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
    decision = _shield().check(did, action=action, target=target, resource=resource)
    if decision.allow:
        return f"ALLOW: {action} on {resource} (rule {decision.rule_id})."
    fix = _rules_fix(decision, did, action, target, resource)
    if fix:
        return f"DENY: {decision.reason}. {fix[0].upper()}{fix[1:]}"
    return f"DENY: {decision.reason}"


def _load_aat_gate():
    """Build the AAT gate from VOUCH_AAT_CHAIN, or return a reason it is off.

    Returns ``(gate, None)`` on success or ``(None, reason)`` on failure.
    Any failure is fail-closed: no gate means no AAT-sourced authority, and
    ``check_action_aat`` denies rather than falling back to something laxer.
    """
    if "result" in _aat_gate_cache:
        return _aat_gate_cache["result"]

    if not _AAT_CHAIN:
        result = (None, "VOUCH_AAT_CHAIN is not set")
        _aat_gate_cache["result"] = result
        return result

    try:
        from integrations.aat import AatGate, verify_chain_file
    except ImportError as exc:
        result = (None, f"AAT adapter unavailable ({exc})")
        _aat_gate_cache["result"] = result
        return result

    try:
        chain = verify_chain_file(_AAT_CHAIN)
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
def check_action_aat(tool: str, args_json: str = "{}") -> str:
    """Decide whether an AAT delegation chain permits a tool call (Shield).

    The counterpart to ``check_action`` for deployments that carry authority as
    an Attenuating Authorization Token chain. Rules come from the verified
    chain's **leaf** -- the authority after all narrowing -- rather than from a
    static capability grant.

    Unlike ``check_action``, this evaluates the call's *arguments* too: an AAT
    leaf can restrict ``path`` to ``reports/*``, and a call outside that is
    denied even though the tool itself is permitted.

    Requires ``VOUCH_AAT_CHAIN`` to point at a chain file. Denies if it is
    unset or if the chain does not verify -- there is no lax fallback.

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
    return f"DENY: {decision.reason}"


# Trust-over-time and transparency tools.


@mcp.tool()
def check_trust(
    voucher_json: str,
    threshold: float = 0.5,
    now_iso: Optional[str] = None,
    validator_public_key: Optional[str] = None,
) -> str:
    """Recompute a session voucher's live trust and compare it to a threshold.

    A session voucher's trust decays over time (Trust Entropy). Before honoring
    a high-stakes action, recompute the *current* trust and refuse if it has
    fallen below the threshold you require -- unless the session is refreshed.
    Pair this with create_session, which issues the voucher.

    The voucher must also be authentic and current: its proof must verify and
    it must be inside its validity window, otherwise the answer is DENY with a
    reason, whatever its trust value.

    Args:
        voucher_json: The session voucher (from create_session) as a JSON string.
        threshold: Minimum trust in [0, 1] the action requires (default 0.5).
        now_iso: The verifier's clock as 'YYYY-MM-DDTHH:MM:SSZ'. Defaults to now.
        validator_public_key: The issuing validator's Ed25519 key (Multikey or
            JWK). Defaults to this server's own key, which verifies vouchers
            issued by this server's create_session.

    Returns:
        'ALLOW' or 'DENY' with the current trust, threshold, and elapsed age.
    """
    from vouch.trust_entropy import evaluate_trust, verify_session_voucher

    try:
        voucher = _load_json(voucher_json)
    except json.JSONDecodeError as e:
        return f"Error: voucher_json is not valid JSON ({e})"

    try:
        at_time = _parse_now(now_iso)
    except ValueError:
        return "Error: now_iso must be a time like 'YYYY-MM-DDTHH:MM:SSZ'"

    key = validator_public_key
    if key is None:
        own = resolve_signer()
        key = own.get_public_key_multikey() if own is not None else None
    voucher_ok, voucher_reason = verify_session_voucher(voucher, key, at_time=at_time)
    if not voucher_ok:
        return f"DENY\n  reason:    {voucher_reason}"

    try:
        result = evaluate_trust(voucher, threshold=threshold, at_time=at_time)
    except Exception as e:
        return f"Error evaluating trust: {e}"

    mark = "ALLOW" if result.passed else "DENY"
    return (
        f"{mark}\n"
        f"  trust:     {result.trust:.4f}\n"
        f"  threshold: {result.threshold}\n"
        f"  elapsed:   {result.elapsed_seconds:.0f}s"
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

    Returns:
        A compact JSON Vouch Credential disclosing AI origin.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    try:
        credential = sign_intent(
            "disclose",
            target=content_ref or "ai-generated-content",
            resource=content_hash,
            signer=signer,
            publish=False,
        )
        return json.dumps(credential, separators=(",", ":"))
    except Exception as e:
        return f"Error signing disclosure: {e}"


# Authority Freshness tools. Time-decay trust answers "how long ago was this
# trust established". These answer "has the authority changed state since", by
# publishing a signed monotonic epoch and refusing a voucher minted under an
# older one when the action's consequence tier calls for it.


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
    can then refuse a session voucher minted under an older epoch.

    Args:
        authority_epoch: The monotonic epoch counter, a non-negative integer.
            It must strictly increase on every authority-relevant transition.
        status: One of 'active', 'suspended', 'incident', 'exposure_breached',
            or 'revoked'. Default 'active', the only status under which a
            state-freshness action may proceed.
        valid_seconds: Validity window of the published state in seconds
            (default 300).
        subject_did: The DID the state is about. Defaults to this server's DID,
            an authority publishing its own state.

    Returns:
        A compact JSON AuthorityState credential with an eddsa-jcs-2022 proof.
    """
    signer = resolve_signer()
    if signer is None:
        return _no_identity_message()
    try:
        from vouch.authority_state import sign_authority_state

        credential = sign_authority_state(
            signer,
            authority_epoch,
            status=status,
            valid_seconds=valid_seconds,
            subject_did=subject_did,
        )
        return json.dumps(credential, separators=(",", ":"))
    except Exception as e:
        return f"Error publishing authority state: {e}"


@mcp.tool()
def verify_authority_state(credential_json: str, public_key: str) -> str:
    """Verify an AuthorityState credential an authority published.

    Confirms the eddsa-jcs-2022 proof, that the signing key belongs to the
    issuer, that the validity window covers now, and that the epoch and status
    are well formed. On success it reports the epoch and status, which is what
    a verifier records as the highest epoch it has seen for that authority.

    Args:
        credential_json: The AuthorityState credential as a JSON string.
        public_key: The issuing authority's Ed25519 public key (Multikey or JWK).

    Returns:
        'VERIFIED' with the issuer, subject, epoch, and status, or a rejection
        reason.
    """
    from vouch.authority_state import verify_authority_state as _verify_authority_state

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"REJECTED: not valid JSON ({e})"

    try:
        is_valid, passport = _verify_authority_state(credential, public_key)
    except Exception as e:
        return f"REJECTED: verification error ({e})"

    if not is_valid or passport is None:
        return "REJECTED: signature, issuer binding, validity window, or state shape check failed."

    return (
        "VERIFIED\n"
        f"  issuer:  {passport.issuer_did}\n"
        f"  subject: {passport.subject_did}\n"
        f"  epoch:   {passport.authority_epoch}\n"
        f"  status:  {passport.status}\n"
        f"  valid:   {passport.valid_from.isoformat()} to {passport.valid_until.isoformat()}"
    )


@mcp.tool()
def check_authority_freshness(
    tier: str = "critical",
    voucher_epoch: Optional[int] = None,
    last_seen_epoch: Optional[int] = None,
    current_status: Optional[str] = None,
    live_cosign_ok: bool = False,
) -> str:
    """Decide whether an action passes the Authority Freshness gate.

    Compares the epoch a session voucher was minted under against the highest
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
        voucher_epoch: The authorityEpoch the caller's session voucher was
            minted under. Omit if the voucher carries no epoch.
        last_seen_epoch: The highest epoch this verifier has learned for the
            authority. Omit if it has never seen one.
        current_status: The authority's current status if known, from a verified
            AuthorityState. Any value other than 'active' fails closed on a tier
            that enforces state freshness.
        live_cosign_ok: For the 'critical' tier: whether a live quorum co-sign
            was supplied and verified fresh. False fails closed on that tier.

    Returns:
        'ALLOW' or 'DENY' with the tier and a stable reason code, for example
        'authority_epoch_stale:seen=7,voucher=5'.
    """
    from vouch.authority_state import evaluate_authority_freshness

    try:
        verdict = evaluate_authority_freshness(
            tier=tier,
            voucher_epoch=voucher_epoch,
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
async def reputation(did: str, events_json: str) -> str:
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
        from vouch.reputation import MemoryReputationStore, ReputationEngine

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
def attribute(manifest_json: str, path: Optional[str] = None) -> str:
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
    from vouch.attribution import blame, summarize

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


# Robotics tools: the verify-side surface of the vouch.robotics primitives.


@mcp.tool()
def robot_check_action(scope_json: str, action_json: str) -> str:
    """Check a robot's proposed physical action against its capability scope.

    The pre-actuation gate of the VLA accountability loop: given the
    physicalScope from a signed PhysicalCapabilityScope credential and a
    proposed action, decide deterministically whether the action stays inside
    the envelope. An over-speed motion near a human or a move outside an
    allowed zone is denied with the exact reason.

    Args:
        scope_json: The physicalScope object as JSON (or a whole
            PhysicalCapabilityScope credential; its credentialSubject
            .physicalScope is used), e.g. '{"maxForceN":80,"maxSpeedMps":1.5,
            "maxSpeedNearHumansMps":0.5,"allowedZones":["cell-3"]}'.
        action_json: The proposed action as JSON, e.g. '{"forceN":20,
            "speedMps":0.3,"nearHumans":true,"zone":"cell-3"}'.

    Returns:
        'ALLOW' when the action is inside the scope, or 'DENY' with the
        reasons (which limits were exceeded).
    """
    from vouch.robotics import PhysicalAction, check_physical_action

    try:
        scope = _load_json(scope_json)
    except json.JSONDecodeError as e:
        return f"Error: scope_json is not valid JSON ({e})"
    if isinstance(scope, dict) and "physicalScope" in scope.get("credentialSubject", {}):
        scope = scope["credentialSubject"]["physicalScope"]
    try:
        raw = _load_json(action_json)
    except json.JSONDecodeError as e:
        return f"Error: action_json is not valid JSON ({e})"
    if not isinstance(raw, dict):
        return "Error: action_json must be a JSON object"

    action = PhysicalAction(
        force_n=raw.get("forceN", raw.get("force_n")),
        speed_mps=raw.get("speedMps", raw.get("speed_mps")),
        near_humans=bool(raw.get("nearHumans", raw.get("near_humans", False))),
        zone=raw.get("zone"),
        time_hm=raw.get("timeHm", raw.get("time_hm")),
    )
    try:
        result = check_physical_action(scope, action)
    except Exception as e:
        return f"Error checking action: {e}"
    if result.ok:
        return "ALLOW: the action is inside the physical capability scope."
    return "DENY: " + "; ".join(result.reasons)


@mcp.tool()
def robot_check_conformance(credentials_json: str, profile_id: str) -> str:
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

    Returns:
        'CONFORMS' or 'GAPS' with the satisfied count, how well-sourced the
        profile's clause references are, and one line per requirement clause.
    """
    from vouch.robotics import check_conformance

    try:
        credentials = _load_json(credentials_json)
    except json.JSONDecodeError as e:
        return f"Error: credentials_json is not valid JSON ({e})"
    if not isinstance(credentials, list):
        return "Error: credentials_json must be a JSON array of credentials"

    try:
        report = check_conformance(credentials, profile_id)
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
def robot_verify_conformance_attestation(attestation_json: str, issuer_public_key_jwk: str) -> str:
    """Verify a signed robot conformance attestation offline.

    Checks the assessor's proof over a RobotConformanceAttestation and that the
    embedded report matches its bound digest, so a tampered report (for
    example a flipped 'conforms') is rejected.

    Args:
        attestation_json: The RobotConformanceAttestation credential as JSON.
        issuer_public_key_jwk: The assessor's Ed25519 public key as a JWK JSON
            string.

    Returns:
        'VALID' with the profile and verdict, or 'INVALID'.
    """
    from vouch.robotics import verify_conformance_attestation

    try:
        attestation = _load_json(attestation_json)
    except json.JSONDecodeError as e:
        return f"Error: attestation_json is not valid JSON ({e})"

    try:
        ok, subject = verify_conformance_attestation(attestation, issuer_public_key_jwk)
    except Exception as e:
        return f"Error verifying attestation: {e}"
    if not ok:
        return (
            "INVALID: the attestation does not verify (wrong key, tampered report, or wrong type)."
        )
    verdict = "conforms" if subject.get("conforms") else "does not conform"
    return (
        f"VALID: {subject.get('id')} {verdict} to {subject.get('regime')} "
        f"({subject.get('profileId')}), {subject.get('satisfiedCount')}/{subject.get('totalCount')} "
        f"requirements, report digest {subject.get('reportDigest')}."
    )


@mcp.tool()
def robot_verify_credential(
    credential_json: str,
    ed25519_public_key_jwk: str,
    mldsa44_public_key: Optional[str] = None,
) -> str:
    """Verify a robot credential, classical or post-quantum, auto-detected.

    The provenance-on-load check of the VLA accountability loop, and the
    general verify for any vouch.robotics credential: verifies the proof (or
    post-quantum proof set) a robot credential carries under the robot's key.
    A post-quantum credential requires the ML-DSA-44 public key; a classical
    credential ignores it.

    Args:
        credential_json: The robot credential as JSON.
        ed25519_public_key_jwk: The robot's Ed25519 public key as a JWK JSON
            string.
        mldsa44_public_key: Optional ML-DSA-44 public key (multikey string)
            for a post-quantum proof set.

    Returns:
        'VALID' with the credential type, or 'INVALID'.
    """
    from vouch.robotics import verify_robot_credential

    try:
        credential = _load_json(credential_json)
    except json.JSONDecodeError as e:
        return f"Error: credential_json is not valid JSON ({e})"

    try:
        ok = verify_robot_credential(
            credential, ed25519_public_key_jwk, mldsa44_public_key=mldsa44_public_key
        )
    except Exception as e:
        return f"Error verifying credential: {e}"

    types = credential.get("type") or []
    if isinstance(types, str):
        types = [types]
    label = next((t for t in types if t != "VerifiableCredential"), "credential")
    if ok:
        return f"VALID: the {label} verifies under the robot's key."
    return f"INVALID: the {label} does not verify under the supplied key(s)."


def main() -> None:
    """Entry point. Transport is selected by VOUCH_MCP_TRANSPORT.

    - 'stdio' (default): for local clients like Claude Desktop and Cursor.
    - 'http' / 'streamable-http': for remote / hosted deployments.
    - 'sse': the HTTP+SSE transport, deprecated by the MCP specification;
      kept for existing clients during the deprecation window. Use
      Streamable HTTP for anything new.

    ``--aat-chain`` (or VOUCH_AAT_CHAIN) points at an AAT delegation chain;
    ``check_action_aat`` then sources its rules from that chain's leaf.
    """
    global _AAT_CHAIN, _AAT_HOLDER_KEY

    import argparse

    parser = argparse.ArgumentParser(prog="vouch-mcp", description="Vouch Protocol MCP server.")
    parser.add_argument(
        "--aat-chain",
        metavar="PATH",
        default=None,
        help=(
            "Path to an AAT delegation chain. Shield rules are then sourced "
            "from the chain's leaf. Overrides VOUCH_AAT_CHAIN."
        ),
    )
    parser.add_argument(
        "--aat-holder-key",
        metavar="PATH",
        default=None,
        help=(
            "Path to the PEM holder key matching the AAT leaf, used to mint "
            "proof-of-possession locally. Overrides VOUCH_AAT_HOLDER_KEY."
        ),
    )
    args, _ = parser.parse_known_args()

    if args.aat_chain:
        _AAT_CHAIN = args.aat_chain
    if args.aat_holder_key:
        _AAT_HOLDER_KEY = args.aat_holder_key
    _aat_gate_cache.clear()

    transport = os.getenv("VOUCH_MCP_TRANSPORT", "stdio").lower().replace("_", "-")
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
