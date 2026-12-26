"""
The watcher: it checks an agent's heartbeats and gives back live passes.

A watcher asks an agent "are you still there?" every minute or so. The agent
answers with a signed heartbeat, and the watcher answers with a live pass: a
short-lived signed note that the agent checked out a moment ago. A guard
then asks for that pass before it lets a call through.

The specification calls the watcher a heartbeat validator and the live pass
a SessionVoucher. Those stay the names on the wire: a `Watcher` is a
`HeartbeatValidator` together with the identity that signs its passes.

Example:
  ```python
  from vouch import Agent, Watcher

  agent = Agent(persist=False)
  watcher = Watcher(Agent(persist=False))  # a watcher has an identity of its own
  live_pass = watcher.check(agent.heartbeat(to=watcher.did))
  print(live_pass["credentialSubject"]["id"] == agent.did)  # True
  ```
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest, _plain
from vouch.heartbeat.validator import SUBJECT_IS_VALIDATOR, HeartbeatValidator

# What each refusal means, in plain words. The key is the reason's code
# (the part before any ":").
_LAPSED = (
    "Too many heartbeats were missed, so the session lapsed. Start a new session: "
    "agent.start_heartbeats() does this on its own."
)
_SECOND_COPY = (
    "A second copy of the agent's key may be sending heartbeats. Someone should look at it."
)
_REASON_WORDS: Dict[str, str] = {
    SUBJECT_IS_VALIDATOR: (
        "This heartbeat comes from the watcher's own key. A watcher never gives a live pass "
        "to itself."
    ),
    "signature_missing": "The heartbeat is not signed. agent.heartbeat() makes signed ones.",
    "signature_invalid": "The heartbeat's signature does not check out under the agent's key.",
    "signature_key_unresolved": (
        "The watcher cannot find the agent's key. A did:key agent works offline; for any "
        "other DID, give the watcher a key_resolver."
    ),
    "audience_missing": (
        "The heartbeat does not name this watcher. Make it with agent.heartbeat(to=watcher.did)."
    ),
    "audience_mismatch": "The heartbeat is meant for another watcher.",
    "issued_at_too_old": "The heartbeat is too old. Send a fresh one.",
    "issued_at_in_future": "The heartbeat is dated in the future. Check the agent's clock.",
    "stale_interval_index": (
        "The watcher already has a later heartbeat of this session. This one is old, or "
        "another copy of the agent's key is ahead of it."
    ),
    "canary_chain_broken": (
        "The heartbeats of this session do not follow each other. "
        + _SECOND_COPY
        + " The session stays refused until an operator resets it."
    ),
    "session_lapsed": _LAPSED,
    "missed_heartbeats": _LAPSED,
    "missed_heartbeats_unverifiable": _LAPSED,
    "schema_invalid": "The heartbeat is not in the right shape.",
    "action_leaf_hashes_missing": "The heartbeat does not list its actions.",
    "action_leaf_hashes_invalid": "The heartbeat's list of actions cannot be read.",
    "action_merkle_root_mismatch": "The heartbeat's list of actions does not match its summary.",
    "behavioral_digest_invalid": "The heartbeat's activity summary cannot be read.",
    "lineage_required": (
        "The watcher needs to know which session this one follows. agent.start_heartbeats() "
        "handles this on its own."
    ),
    "predecessor_mismatch": (
        "This session names another session before it than the one the watcher has on "
        "record for this agent. " + _SECOND_COPY
    ),
    "predecessor_lapsed": (
        "The session this one follows lapsed, and an operator must reset it first."
    ),
    "session_superseded": "A newer session of this agent is running. " + _SECOND_COPY,
    "agent_frozen": (
        "This agent is frozen: its key signed two different sessions, so it may be held "
        "twice. Replace the key."
    ),
    "revoked": "This agent was revoked.",
    "revocation_unavailable": (
        "The watcher cannot tell right now whether the agent was revoked, so it refuses."
    ),
    "too_many_sessions": "The watcher holds too many sessions right now. Try again later.",
    "too_many_sessions_for_agent": (
        "The watcher holds too many sessions of this agent right now. Try again later."
    ),
}


def refusal_words(reasons: List[str]) -> str:
    """The first refusal reason in plain words, with its code, for a person.

    Example:
      ```python
      from vouch.heartbeat.watcher import refusal_words

      print(refusal_words(["audience_mismatch"]))
      # The heartbeat is meant for another watcher. (audience_mismatch)
      ```
    """
    if not reasons:
        return "The watcher refused this heartbeat."
    first = _plain(reasons[0], 200)
    code = first.split(":", 1)[0]
    words = _REASON_WORDS.get(code)
    if words is None and code.startswith("authority_"):
        words = "The agent's authority statement cannot be used."
    if words is None:
        words = "The watcher refused this heartbeat."
    return f"{words} ({first})"


class HeartbeatRefused(HeartbeatError):
    """A watcher refused a heartbeat. `str(e)` says why in plain words.

    Attributes:
      reasons: the refusal codes, such as "canary_chain_broken".
      answer: the whole answer, as the `vouch validator` service sends it
        ({"ok": false, "reasons": [...], and "evidence", "equivocation" or
        "lineage_head" when there are any}).

    Example:
      ```python
      from vouch import Agent, HeartbeatRefused, Watcher

      agent = Agent(persist=False)
      watcher = Watcher(Agent(persist=False))
      first = agent.heartbeat(to=watcher.did)
      watcher.check(first)
      watcher.check(agent.heartbeat())
      try:
          watcher.check(first)  # an old heartbeat, sent again
      except HeartbeatRefused as e:
          print(e.reasons[0].split(":")[0])  # stale_interval_index
      ```
    """

    def __init__(self, message: str, *, reasons: List[str], answer: Dict[str, Any]) -> None:
        super().__init__(message)
        self.reasons = list(reasons)
        self.answer = answer

    @property
    def evidence(self) -> List[Dict[str, Any]]:
        """With canary_chain_broken: the signed heartbeats that broke the chain."""
        return list(self.answer.get("evidence") or [])


def _identity_parts(identity: Any) -> Tuple[str, Any]:
    """The DID and the signer of a watcher's identity (an Agent or a Signer)."""
    signer = getattr(identity, "signer", None)
    if signer is None or isinstance(signer, str):
        signer = identity
    did = getattr(signer, "did", None)
    can_sign = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if not isinstance(did, str) or not did or not can_sign:
        raise HeartbeatError(
            "A watcher needs an identity of its own that can sign: Watcher(Agent()), or a Signer"
        )
    return did, signer


def _raw_public_key(signer: Any) -> Optional[bytes]:
    """The raw Ed25519 public key of `signer`, or None when it cannot be read."""
    from cryptography.hazmat.primitives import serialization

    from vouch.verifier import _coerce_any_public_key

    try:
        key = _coerce_any_public_key(json.loads(signer.get_public_key_jwk()))
    except (AttributeError, ValueError, TypeError):
        return None
    if key is None:
        return None
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _as_dict(heartbeat: Any) -> Any:
    """A heartbeat given as a dict, its JSON text, or a HeartbeatRequest."""
    if isinstance(heartbeat, HeartbeatRequest):
        return heartbeat.to_dict()
    if isinstance(heartbeat, (str, bytes)):
        try:
            return json.loads(heartbeat)
        except (ValueError, RecursionError):
            return None
    return heartbeat


class Watcher:
    """Checks an agent's heartbeats and gives back signed live passes.

    Build it from its own identity: the watcher signs every live pass with
    it, and the guards that trust this watcher name its DID in their policy
    (`heartbeat.trustedWatchers`). A watcher never gives a live pass to a
    heartbeat from its own DID or its own key, so an agent cannot vouch for
    itself.

    Args:
      identity: the watcher's own identity, an `Agent` (or a `Signer`).
      every: the heartbeat interval in seconds (60 by default). The agents
        that send to this watcher beat at the same pace.
      **settings: any other `HeartbeatValidator` setting, such as
        `voucher_valid_seconds`, `max_missed_intervals`, `key_resolver`,
        `session_lineage` or `store`. `require_audience` is on by default.

    Raises:
      HeartbeatError: the identity cannot sign, or a setting cannot be used
        (a watcher always checks signatures, and takes its DID from its
        identity).

    Example:
      ```python
      from vouch import Agent, Watcher

      agent = Agent(persist=False)
      watcher = Watcher(Agent(persist=False))
      live_pass = watcher.check(agent.heartbeat(to=watcher.did))
      print(live_pass["type"][-1])  # SessionVoucher
      ```
    """

    def __init__(self, identity: Any, *, every: Optional[float] = None, **settings: Any) -> None:
        did, signer = _identity_parts(identity)
        if "validator_did" in settings:
            raise HeartbeatError("a watcher's DID is its identity's DID: leave out validator_did")
        if settings.get("require_signature", True) is not True:
            raise HeartbeatError("a watcher checks the signature of every heartbeat")
        older = settings.pop("interval_seconds", None)
        if every is not None and older is not None and older != every:
            raise HeartbeatError("give the interval once: every=...")
        interval = every if every is not None else (older if older is not None else 60.0)
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
            raise HeartbeatError("every must be a number of seconds above 0")
        settings.setdefault("require_audience", True)
        self._signer = signer
        self._validator = HeartbeatValidator(
            validator_did=did, interval_seconds=float(interval), **settings
        )
        self._validator._refuse_own = True
        self._validator._own_key = _raw_public_key(signer)

    @property
    def did(self) -> str:
        """The watcher's DID: what agents name in `agent.heartbeat(to=...)`."""
        return self._validator.validator_did

    @property
    def validator(self) -> HeartbeatValidator:
        """The `HeartbeatValidator` underneath, for its settings and its store."""
        return self._validator

    def _answer(self, heartbeat: Any) -> Dict[str, Any]:
        """The answer to one heartbeat, as the `vouch validator` service sends
        it: {"ok": true, "session_voucher": <signed live pass>, "reasons": []}
        or {"ok": false, "reasons": [...], ...}."""
        from vouch.credential import sign_session_voucher

        body = _as_dict(heartbeat)
        if not isinstance(body, dict):
            return {
                "ok": False,
                "session_voucher": None,
                "reasons": ["schema_invalid:not a JSON object"],
            }
        result = self._validator.validate(body)
        answer: Dict[str, Any] = {
            "ok": bool(result.ok),
            "session_voucher": None,
            "reasons": list(result.reasons),
        }
        for name in ("evidence", "warnings"):
            value = getattr(result, name, None)
            if value:
                answer[name] = list(value)
        for name in ("equivocation", "lineage_head"):
            value = getattr(result, name, None)
            if isinstance(value, dict):
                answer[name] = value
        if result.ok and result.session_voucher is not None:
            answer["session_voucher"] = sign_session_voucher(result.session_voucher, self._signer)
        return answer

    def check(self, heartbeat: Any) -> Dict[str, Any]:
        """Check one heartbeat and give back the signed live pass.

        `heartbeat` is what `agent.heartbeat()` returns (a dict), its JSON
        text, or a `HeartbeatRequest`. The live pass is a SessionVoucher:
        send it with each call the agent makes (`Call(live_pass=...)`, the
        `Vouch-Session-Voucher` header, or the MCP `_meta` key).

        Raises:
          HeartbeatRefused: the watcher refused the heartbeat. `str(e)` says
            why in plain words, `e.reasons` holds the codes.
        """
        answer = self._answer(heartbeat)
        if not answer["ok"]:
            reasons = [str(r) for r in answer.get("reasons") or []]
            raise HeartbeatRefused(refusal_words(reasons), reasons=reasons, answer=answer)
        return answer["session_voucher"]

    def __repr__(self) -> str:
        return f"Watcher({self.did!r})"


__all__ = ["HeartbeatRefused", "Watcher", "refusal_words"]
