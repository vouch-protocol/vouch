"""
Cross-embodiment identity continuity: one accountable agent across robot bodies.

An AI agent (a "mind": a policy with its own Vouch identity) can run on one robot
body today and a different body tomorrow. This makes that continuous and
accountable. An embodiment credential binds the agent identity to a specific body
(a hardware-rooted robot identity) and that body's hardware root for a period,
signed by the agent's own persistent key. Linking each embodiment to the previous
forms a continuity chain a verifier walks to confirm the same accountable agent
persisted across bodies, re-binding to each body's hardware root as it moved. A
fork check confirms the agent was never actively embodied in two bodies at once.

This is the inverse of the ownership custody chain: there one body passes between
owners; here one mind passes between bodies, and the constant that signs every link
is the agent identity itself.

This is the open layer: plain signed embodiment credentials, continuity-chain
verification, and software fork detection. Managed key custody and fleet-scale
migration are out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    time_ns,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
EMBODIMENT_TYPE = "AgentEmbodimentCredential"


# ---------------------------------------------------------------------------
# Embodiment credential + continuity chain
# ---------------------------------------------------------------------------


def build_embodiment(
    agent_signer: Any,
    *,
    agent_did: str,
    body_did: str,
    body_hardware_root: str,
    from_body: Optional[str] = None,
    embodied_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed embodiment credential: the agent `agent_did` authorizes running
    on `body_did`, re-binding to that body's hardware root `body_hardware_root`.
    Signed by the agent's own persistent key, so the whole continuity chain is
    signed by one accountable identity. `from_body` links this embodiment to the
    body the agent left, forming the chain. `valid_seconds`, when given, bounds the
    active window (used by fork detection).

    ``post_quantum`` (True by default) signs the credential with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(agent_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not agent_did or not body_did or not body_hardware_root:
        raise RoboticsError("agent_did, body_did, and body_hardware_root are required")
    issued = (embodied_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "agentDid": agent_did,
        "body": body_did,
        "bodyHardwareRoot": body_hardware_root,
        "fromBody": from_body,
        "embodiedAt": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_embodiment", {"agentSeed": _core.seed_of(agent_signer), "params": {**params, **how}}
    )


def verify_embodiment(
    credential: Dict[str, Any],
    agent_public_key: Any,
    *,
    body_hardware_roots: Optional[Dict[str, str]] = None,
    now: Now = None,
    agent_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an embodiment credential.

    Checks the agent's proof, bound to the agent as issuer (a mind authorizes
    its own embodiment, so the issuer must be ``credentialSubject.id``), and
    the validity window at ``now``. When ``body_hardware_roots`` (a map from
    body DID to the hardware-root key the verifier trusts for it) is given,
    the credential's ``bodyHardwareRoot`` must match the entry for its body.

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the agent's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the agent's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    if body_hardware_roots is not None and not isinstance(body_hardware_roots, dict):
        return False, None
    subject = _core.verify_params(
        "verify_embodiment_params",
        credential,
        agent_public_key,
        {"bodyHardwareRoots": body_hardware_roots},
        now,
        issuer_did=agent_did,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_continuity_chain(
    embodiments: List[Dict[str, Any]],
    agent_public_key: Any,
    *,
    origin_body: Optional[str] = None,
    body_hardware_roots: Optional[Dict[str, str]] = None,
    now: Now = None,
    agent_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[str]]":
    """
    Verify an ordered list of embodiment credentials forms a valid continuity chain.

    Every link must verify under the same agent (the persistent mind), each
    link's `fromBody` must match the previous link's `body`, and (when given)
    the first `fromBody` must be `origin_body`. Links must start in order.
    Each earlier link must still have been valid when the next one started,
    and the last link must be valid at ``now``. The verified links are then
    checked for forks (two bodies at once). ``agent_did`` pins the agent:
    every link must be its own, and with ``agent_public_key`` None a did:key
    agent verifies under its own key only when ``agent_did`` names it.

    Every link must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the agent's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the agent's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, current_body).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(embodiments, list):
        return False, None
    if body_hardware_roots is not None and not isinstance(body_hardware_roots, dict):
        return False, None
    first = embodiments[0] if embodiments else {}
    key = _core.issuer_key(first, agent_public_key, issuer_did=agent_did)
    if key is None:
        return False, None
    res = _core.check(
        "verify_continuity_chain",
        {
            "params": {
                "embodiments": embodiments,
                "originBody": origin_body,
                "agentDid": key[1],
                "bodyHardwareRoots": body_hardware_roots,
            },
            "agentPublicKey": key[0],
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("currentBody")


# ---------------------------------------------------------------------------
# Fork detection (a mind cannot be actively embodied in two bodies at once)
# ---------------------------------------------------------------------------


def check_no_fork(
    embodiments: List[Dict[str, Any]],
    *,
    limits: Any = None,
) -> "tuple[bool, Optional[Dict[str, str]]]":
    """
    Confirm no two embodiments place the agent in different bodies with overlapping
    active windows. Each embodiment is active from `validFrom` to `validUntil` (a
    missing `validUntil` is treated as open-ended). Two embodiments on different
    bodies whose windows overlap are a fork. Returns (ok, conflict) where conflict,
    when present, names the two conflicting bodies.

    ``limits`` (a :class:`vouch.policy.Policy` or its ``robotics`` section)
    raises or lowers the input limit (64 MiB and 1,000,000 embodiments by
    default); for a longer history use
    :func:`vouch.profiles.robotics.segments.check_no_fork_stream`.
    """
    if not isinstance(embodiments, list):
        return False, None
    res = _core.check("check_no_fork", {"params": {"embodiments": embodiments}}, limits=limits)
    if not isinstance(res, dict):
        return False, None
    return bool(res["ok"]), res.get("conflict")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "EMBODIMENT_TYPE",
    "build_embodiment",
    "verify_embodiment",
    "verify_continuity_chain",
    "check_no_fork",
]
