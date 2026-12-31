"""
Vouch <-> Amnesia bridge.

Optional integration: when an Amnesia ``EgressDecision`` is available, wrap
it in a Verifiable Credential 2.0 with two Data Integrity proofs, Ed25519 and
ML-DSA, so that the
egress decision becomes a verifiable, replayable audit artifact in the
broader Vouch ecosystem.

This is the "pro mode" cryptographic attestation referenced in PAD-050
section 5.3.

The integration is **optional and one-directional**. Vouch does not
require Amnesia to function; Amnesia does not require Vouch to function.
Customers who deploy both gain unified attestations.

Typical use::

  from vouch.integrations.amnesia import attest_decision
  from vouch.signer import Signer

  decision = json.loads(open('.vouch/blocks.log').read().splitlines()[-1])
  signer = Signer.from_did_web('did:web:agent.example.com')
  vc = attest_decision(decision['decision'], signer)
  # vc is a dict ready to POST to an audit endpoint, store on disk, etc.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from vouch.crypto.record_proofs import sign_record
from vouch.signer import Signer

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AmnesiaEgressAttestation:
    """Vouch's signed wrapper around an Amnesia EgressDecision."""

    credential: Dict[str, Any]
    """The full VC 2.0 with proof."""
    decision_overall: str
    """One of 'allow', 'block', 'attest'."""
    rule_count: int
    """Number of rules that matched."""


def attest_decision(
    decision: Dict[str, Any],
    signer: Signer,
    *,
    issuer_did: Optional[str] = None,
    cryptosuite: Optional[str] = None,
    contexts: Optional[List[str]] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> AmnesiaEgressAttestation:
    """Wrap an Amnesia EgressDecision in a signed VC 2.0.

    Args:
      decision: The ``EgressDecision`` dict produced by Amnesia.Cortex
        (matches the shape defined in ``amnesia/src/shared/policy.ts``).
      signer: A configured Vouch ``Signer`` with access to the issuer's
        private key.
      issuer_did: Optional override for ``vc.issuer``. Defaults to the
        signer's DID.
      cryptosuite: names the proofs instead of ``post_quantum``:
        ``mldsa44-jcs-2024`` for both, or ``eddsa-jcs-2022`` for the Ed25519
        proof alone.
      contexts: Optional extra ``@context`` entries appended to the VC.
      valid_seconds: How long the attestation stays valid, in whole seconds
        (``validUntil``). None (the default) sets no end: an audit record
        stays checkable. The start (``validFrom``) is the signing time.
      post_quantum: sign with two proofs, Ed25519 and ML-DSA. False signs with
        the Ed25519 key alone.

    Returns:
      An ``AmnesiaEgressAttestation`` containing the signed credential and
      a small structured summary for convenience.

    Raises:
      ValueError: if ``decision`` is missing required fields, the cryptosuite
        is not one of the above (the earlier composite identifier is not a
        choice), or ``valid_seconds`` is not a whole number above zero.
    """
    both = _both_proofs(cryptosuite, post_quantum)
    _validate_decision(decision)
    if valid_seconds is not None and (
        isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0
    ):
        raise ValueError("valid_seconds must be a whole number of seconds above zero")
    now = datetime.now(timezone.utc).replace(microsecond=0)

    issuer = issuer_did or signer.did
    rule_decisions = decision.get("rule_decisions", [])
    matched = [r for r in rule_decisions if r.get("matched")]

    base_contexts = [
        "https://www.w3.org/ns/credentials/v2",
        "https://vouch-protocol.com/contexts/amnesia/v1",
    ]
    if contexts:
        base_contexts.extend(contexts)

    vc: Dict[str, Any] = {
        "@context": base_contexts,
        "type": ["VerifiableCredential", "AmnesiaEgressAttestation"],
        "issuer": issuer,
        "validFrom": _iso(now),
        "credentialSubject": {
            "type": "AmnesiaEgressAttestation",
            "policyVersion": decision.get("policy_hash", ""),
            "diffHash": decision.get("diff_hash", ""),
            "evaluatedAt": decision.get("decided_at", _iso(now)),
            "decision": decision.get("overall", "unknown"),
            "blockReason": decision.get("block_reason"),
            "ruleDecisions": rule_decisions,
            "matchedRuleCount": len(matched),
            "evaluator": "amnesia-cortex/0.1",
        },
    }

    if valid_seconds is not None:
        vc["validUntil"] = _iso(now + timedelta(seconds=valid_seconds))

    signed = sign_record(signer, vc, post_quantum=both)

    return AmnesiaEgressAttestation(
        credential=signed,
        decision_overall=decision.get("overall", "unknown"),
        rule_count=len(matched),
    )


def _both_proofs(cryptosuite: Optional[str], post_quantum: bool) -> bool:
    if cryptosuite is None:
        return post_quantum
    if cryptosuite == "eddsa-jcs-2022":
        return False
    if cryptosuite != "mldsa44-jcs-2024":
        raise ValueError(f"unsupported cryptosuite: {cryptosuite}")
    if not post_quantum:
        raise ValueError("mldsa44-jcs-2024 signs with both proofs: leave out post_quantum=False")
    return True


def attest_decision_from_log(
    log_path: str,
    signer: Signer,
    **kwargs: Any,
) -> List[AmnesiaEgressAttestation]:
    """Convenience: read all decisions from ``.vouch/blocks.log`` and sign each.

    The blocks log is a newline-delimited JSON file written by
    ``Cortex.Notifier``. Each line has shape ``{"ts": ..., "decision": {...}}``.

    Returns one ``AmnesiaEgressAttestation`` per parseable line. Lines that
    cannot be parsed are skipped with a warning.

    Raises:
      ValueError: the signer cannot sign as asked, for example because it
        holds no ML-DSA key and ``post_quantum=False`` was not given.
    """
    # Said once here: it is no fault of a log line.
    both = _both_proofs(kwargs.get("cryptosuite"), kwargs.get("post_quantum", True))
    sign_record(signer, {}, post_quantum=both)
    out: List[AmnesiaEgressAttestation] = []
    try:
        with open(log_path, "r", encoding="utf-8") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    entry = json.loads(ln)
                    decision = entry.get("decision")
                    if not decision:
                        continue
                    out.append(attest_decision(decision, signer, **kwargs))
                except (json.JSONDecodeError, ValueError) as e:
                    logger.warning("amnesia bridge: skipping malformed log line: %s", e)
    except FileNotFoundError:
        logger.info("amnesia bridge: blocks log not found at %s", log_path)
    return out


def _validate_decision(d: Dict[str, Any]) -> None:
    required = {"workspace", "decided_at", "diff_hash", "policy_hash", "overall"}
    missing = required - set(d.keys())
    if missing:
        raise ValueError(f"decision is missing required fields: {sorted(missing)}")
    if d["overall"] not in {"allow", "block", "attest"}:
        raise ValueError(
            f"unexpected overall value: {d['overall']!r}; expected one of allow|block|attest"
        )


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "AmnesiaEgressAttestation",
    "attest_decision",
    "attest_decision_from_log",
]
