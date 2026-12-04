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
from typing import Any, Dict, List, Optional, Union

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    time_ns,
    verify_robotics_credential,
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
) -> Dict[str, Any]:
    """
    Build a signed embodiment credential: the agent `agent_did` authorizes running
    on `body_did`, re-binding to that body's hardware root `body_hardware_root`.
    Signed by the agent's own persistent key, so the whole continuity chain is
    signed by one accountable identity. `from_body` links this embodiment to the
    body the agent left, forming the chain. `valid_seconds`, when given, bounds the
    active window (used by fork detection).
    """
    check_valid_seconds(valid_seconds)
    if not agent_did or not body_did or not body_hardware_root:
        raise RoboticsError("agent_did, body_did, and body_hardware_root are required")
    issued = (embodied_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": agent_did,
        "body": body_did,
        "bodyHardwareRoot": body_hardware_root,
    }
    if from_body is not None:
        subject["fromBody"] = from_body

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", EMBODIMENT_TYPE],
        "issuer": agent_did,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, agent_signer)


def verify_embodiment(
    credential: Dict[str, Any],
    agent_public_key: Any,
    *,
    body_hardware_roots: Optional[Dict[str, str]] = None,
    now: Now = None,
    agent_did: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an embodiment credential.

    Checks the agent's proof, bound to the agent as issuer (a mind authorizes
    its own embodiment, so the issuer must be ``credentialSubject.id``), and
    the validity window at ``now``. When ``body_hardware_roots`` (a map from
    body DID to the hardware-root key the verifier trusts for it) is given,
    the credential's ``bodyHardwareRoot`` must match the entry for its body.

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        credential,
        agent_public_key,
        EMBODIMENT_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=agent_did,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    body = subject.get("body")
    root = subject.get("bodyHardwareRoot")
    if not isinstance(body, str) or not body or not isinstance(root, str) or not root:
        return False, None
    if subject.get("id") != res.issuer:
        return False, None
    if body_hardware_roots is not None and body_hardware_roots.get(body) != root:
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

    Returns:
        (ok, current_body).
    """
    if not isinstance(embodiments, list):
        return False, None
    expected_from = origin_body
    current_body: Optional[str] = origin_body
    agent: Optional[str] = None
    prev_start: Optional[int] = None
    for i, embodiment in enumerate(embodiments):
        if not isinstance(embodiment, dict):
            return False, None
        at: Now = now
        if i + 1 < len(embodiments):
            nxt = embodiments[i + 1]
            at = nxt.get("validFrom") if isinstance(nxt, dict) else None
            if time_ns(at) is None:
                return False, None
        ok, subject = verify_embodiment(
            embodiment,
            agent_public_key,
            body_hardware_roots=body_hardware_roots,
            now=at,
            agent_did=agent_did,
        )
        if not ok:
            return False, None
        if agent is None:
            agent = subject.get("id")
        elif subject.get("id") != agent:
            return False, None
        start = time_ns(embodiment.get("validFrom"))
        if start is None or (prev_start is not None and start < prev_start):
            return False, None
        prev_start = start
        if expected_from is not None and subject.get("fromBody") != expected_from:
            return False, None
        current_body = subject.get("body")
        expected_from = current_body
    fork_ok, _ = check_no_fork(embodiments)
    if not fork_ok:
        return False, None
    return True, current_body


# ---------------------------------------------------------------------------
# Fork detection (a mind cannot be actively embodied in two bodies at once)
# ---------------------------------------------------------------------------


def check_no_fork(
    embodiments: List[Dict[str, Any]],
) -> "tuple[bool, Optional[Dict[str, str]]]":
    """
    Confirm no two embodiments place the agent in different bodies with overlapping
    active windows. Each embodiment is active from `validFrom` to `validUntil` (a
    missing `validUntil` is treated as open-ended). Two embodiments on different
    bodies whose windows overlap are a fork. Returns (ok, conflict) where conflict,
    when present, names the two conflicting bodies.
    """
    windows = []
    if not isinstance(embodiments, list):
        return False, None
    for embodiment in embodiments:
        if not isinstance(embodiment, dict):
            return False, None
        subject = embodiment.get("credentialSubject")
        if not isinstance(subject, dict):
            return False, None
        body = subject.get("body")
        start = _parse_iso(embodiment.get("validFrom"))
        if body is None or start is None:
            return False, None
        if "validUntil" in embodiment:
            end = _parse_iso(embodiment.get("validUntil"))
            if end is None:
                return False, None
        else:
            end = None  # open-ended
        windows.append((body, start, end))

    for i in range(len(windows)):
        body_i, start_i, end_i = windows[i]
        for j in range(i + 1, len(windows)):
            body_j, start_j, end_j = windows[j]
            if body_i == body_j:
                continue
            if _overlaps(start_i, end_i, start_j, end_j):
                return False, {"bodyA": body_i, "bodyB": body_j}
    return True, None


def _overlaps(
    start_a: datetime,
    end_a: Optional[datetime],
    start_b: datetime,
    end_b: Optional[datetime],
) -> bool:
    # Half-open intervals [start, end); a missing end is +infinity. A clean handover
    # sets one window's end to the next window's start, which does not overlap.
    a_before_b = end_a is not None and end_a <= start_b
    b_before_a = end_b is not None and end_b <= start_a
    return not (a_before_b or b_before_a)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> Optional[datetime]:
    ns = time_ns(value)
    if ns is None:
        return None
    return datetime.fromtimestamp(0, tz=timezone.utc) + timedelta(microseconds=ns // 1000)


__all__ = [
    "EMBODIMENT_TYPE",
    "build_embodiment",
    "verify_embodiment",
    "verify_continuity_chain",
    "check_no_fork",
]
