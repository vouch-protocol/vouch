"""A vitals service's signed word that an agent is paused under its job.

While the owner, or a rule, pauses an agent (``job_paused``), the vitals
service refuses its heartbeats. The agent's scheduler then beats again sooner,
so the owner's go-on takes effect within seconds. Beating sooner only on the
vitals service's signed word keeps anyone else from making an agent beat
fast: an answer without this note, or with one that does not check out, is
taken as a plain refusal.

The note names the vitals service, the agent and the session, and when it was
signed. The agent checks it with the vitals service's own key.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

#: The type of a paused note.
NOTE_TYPE = "VouchPausedNote"
#: How far a note's time may be from the agent's clock, in seconds.
NOTE_SKEW_SECONDS = 60
_MEMBERS = {"type", "issuer", "agent", "session", "at", "proof"}


def _text(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign_paused_note(
    signer: Any, agent: str, session: str, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """The vitals service's signed note that ``agent`` is paused, for the
    heartbeat of ``session`` it refuses.

    Raises:
      ValueError: the signer cannot sign.
    """
    from vouch.crypto import data_integrity

    moment = now or datetime.now(timezone.utc)
    key = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if key is None:
        raise ValueError("signer cannot sign: no private key or sign callback available")
    note: Dict[str, Any] = {
        "type": NOTE_TYPE,
        "issuer": signer.did,
        "agent": agent,
        "session": session,
        "at": _text(moment),
    }
    note["proof"] = data_integrity.build_proof(
        note, key, signer.verification_method_id(), created=moment
    )
    return note


def paused_note_holds(
    note: Any,
    vitals: Optional[str],
    agent: str,
    session: str,
    key_resolver: Optional[Callable[[str], Any]] = None,
    now: Optional[datetime] = None,
) -> bool:
    """True when ``note`` is the signed word of vitals service ``vitals``
    that ``agent`` is paused, for ``session``, made within
    ``NOTE_SKEW_SECONDS`` of ``now``. A vitals service whose DID is not
    known (``vitals`` None) is never believed. Its key comes from
    ``key_resolver``, or from its DID when it is a did:key."""
    from vouch.crypto import data_integrity
    from vouch.heartbeat.live_pass import vitals_key_map

    if not isinstance(vitals, str) or not isinstance(note, dict) or set(note) != _MEMBERS:
        return False
    if (note["type"], note["issuer"], note["agent"], note["session"]) != (
        NOTE_TYPE,
        vitals,
        agent,
        session,
    ):
        return False
    try:
        made = datetime.fromisoformat(str(note["at"]).replace("Z", "+00:00"))
    except ValueError:
        return False
    if made.tzinfo is None:
        return False
    moment = now or datetime.now(timezone.utc)
    if abs((moment - made).total_seconds()) > NOTE_SKEW_SECONDS:
        return False
    proof = note["proof"]
    method = proof.get("verificationMethod") if isinstance(proof, dict) else None
    if not isinstance(method, str) or method.split("#", 1)[0] != vitals:
        return False
    given: Any = None
    if key_resolver is not None:
        try:
            given = key_resolver(vitals)
        except Exception:  # noqa: BLE001 - an unknown key: the note is not believed
            return False
    try:
        key = vitals_key_map({vitals: given})[vitals]
        return data_integrity.verify_proof(note, key)
    except (ValueError, TypeError):
        return False


__all__ = ["NOTE_TYPE", "NOTE_SKEW_SECONDS", "sign_paused_note", "paused_note_holds"]
