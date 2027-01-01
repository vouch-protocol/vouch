"""The governor's decision record: one signed JSON document per request.

It holds the hash of every input span (never its content), each span's
level and why, the hash of the compiled task policy, where each argument
came from (``owner``, ``vouched`` or ``data``, with the spans a pinned value
was found in), the task grants issued (each one's id and digest), the governor's
optional weights digest, config hash and check results, and the verdict
with its reasons. It is signed as a Data
Integrity document with two proofs, Ed25519 and ML-DSA, and can be appended to a
hash-chained :class:`vouch.AuditTrail`. Each call made under the grants has
its own Reasoned Action Proof (:func:`vouch.profiles.governor.sign_governed_call`).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from vouch import timefmt
from vouch.accountability.audit_trail import AuditEntry, AuditTrail
from vouch.crypto import data_integrity, data_integrity_hybrid, jcs
from vouch.crypto.record_proofs import (
    check_rule,
    record_problem,
    second_signature,
    sign_record,
    signer_keys,
)
from vouch.delegation.grants import grant_digest
from vouch.delegation.attenuation import _is_number
from vouch.verifier import _coerce_ed25519_public_key, _resolve_did_key

from vouch.profiles.governor.inputs import LevelAssignment

RECORD_TYPE = "ToolGovernorDecisionRecord"
VERDICT_ALLOW, VERDICT_DENY = "allow", "deny"
AUDIT_ACTION = "tool_governor.decision"
MAX_RECORD_BYTES = 1024 * 1024

_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
_EXCLUSION = re.compile(r"^E(?:[1-9]|1[0-3])$")
_REQUIRED = {"type", "requestId", "timestamp", "governor", "inputs", "verdict", "reasons"}
_OPTIONAL = {"policyHash", "argumentSources", "grants", "model", "checks"}
_SOURCES = ("owner", "vouched", "data")
_SET_SUITES = (
    data_integrity.CRYPTOSUITE_ID,
    data_integrity_hybrid.CRYPTOSUITE_MLDSA44,
    data_integrity_hybrid.CRYPTOSUITE_MLDSA65,
)
_PROOF_KEYS = {"type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "proofValue"}


def policy_hash(tools: Mapping[str, Any]) -> str:
    """``"sha256:<hex>"`` of the JCS form of a compiled task policy."""
    return "sha256:" + hashlib.sha256(jcs.canonicalize(dict(tools))).hexdigest()


def build_decision_record(
    assignment: LevelAssignment,
    *,
    request_id: str,
    governor_did: str,
    verdict: str,
    reasons: Sequence[str] = (),
    tools: Optional[Mapping[str, Any]] = None,
    argument_sources: Optional[Mapping[str, Any]] = None,
    grants: Optional[Mapping[str, Sequence[Dict[str, Any]]]] = None,
    weights_digest: Optional[str] = None,
    config_hash: Optional[str] = None,
    checks: Optional[Mapping[str, Any]] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """The unsigned record of one decision.

    ``tools`` is the compiled task policy (recorded by hash),
    ``argument_sources`` where its arguments came from (``TaskPlan.sources``,
    recorded as given), ``grants`` the task grant chain issued for each tool
    (``TaskPlan.grants``, each recorded by its last grant's id and digest),
    ``checks`` the governor's own results (names to numbers, opaque here).
    An ``allow`` needs grants and an assignment that is not refused.

    Raises:
      ValueError: the record would be malformed, or ``allow`` without grants
        or with a refused assignment.
    """
    if verdict == VERDICT_ALLOW and (assignment.deny or not grants):
        raise ValueError("an allow needs task grants and an assignment that is not refused")
    record: Dict[str, Any] = {
        "type": RECORD_TYPE,
        "requestId": request_id,
        "timestamp": timestamp or timefmt.format_protocol_time(timefmt.resolve_now(None)),
        "governor": governor_did,
        "inputs": [_row(span) for span in assignment.spans],
        "verdict": verdict,
        "reasons": sorted(set(assignment.denied) | set(reasons)),
    }
    if tools is not None:
        record["policyHash"] = policy_hash(tools)
    if argument_sources is not None:
        record["argumentSources"] = copy.deepcopy(dict(argument_sources))
    if grants:
        record["grants"] = {
            tool: {"id": chain[-1].get("id"), "digest": grant_digest(chain[-1])}
            for tool, chain in grants.items()
        }
    model = {"weightsDigest": weights_digest, "configHash": config_hash}
    model = {k: v for k, v in model.items() if v is not None}
    if model:
        record["model"] = model
    if checks is not None:
        record["checks"] = dict(checks)
    problem = _record_problem(record)
    if problem is not None:
        raise ValueError(f"malformed decision record: {problem}")
    return record


def _row(span: Any) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "role": span.role,
        "level": span.level,
        "reason": span.reason,
        "sha256": span.sha256,
    }
    for key, value in (
        ("exclusion", span.exclusion),
        ("issuer", span.issuer),
        ("credentialId", span.credential_id),
        ("scope", span.scope),
    ):
        if value is not None:
            row[key] = value
    return row


def sign_decision_record(
    record: Dict[str, Any], signer: Any, *, post_quantum: bool = True
) -> Dict[str, Any]:
    """The record with the governor's ``eddsa-jcs-2022`` proof, and with
    ``post_quantum=False`` the Ed25519 proof alone.

    Raises:
      ValueError: the record is malformed or signed already, the signer is
        not the record's governor, or holds no key it needs.
    """
    if "proof" in record or _record_problem(record) is not None:
        raise ValueError("the record is malformed or signed already")
    if signer.get_did() != record["governor"]:
        raise ValueError("the signer is not the record's governor")
    return sign_record(signer, record, post_quantum=post_quantum)


def verify_decision_record(
    record: Any,
    *,
    governor_did: str,
    public_key: Any = None,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[str]]:
    """``(True, None)`` when ``record`` is a well-formed decision record by
    ``governor_did`` with a valid ``eddsa-jcs-2022`` proof, else
    ``(False, reason)``. The key is ``public_key``, or the one a did:key
    governor names. Whatever the record holds never raises.

    With the governor's ML-DSA key in ``mldsa_public_key`` (raw bytes or a "u"
    Multikey), both proofs must be good. ``public_key`` may also be the governor's
    own identity, which holds both keys. ``require_post_quantum=False`` checks the
    Ed25519 proof alone, for a record made with an older version.

    Raises:
      ValueError: ``mldsa_public_key`` is not an ML-DSA public key, or
        ``require_post_quantum`` is not True or False.
    """
    check_rule(require_post_quantum)
    key, mldsa = signer_keys(public_key, mldsa_public_key, governor_did)
    if not isinstance(record, dict) or _size(record) > MAX_RECORD_BYTES:
        return False, "malformed"
    if record.get("governor") != governor_did:
        return False, "wrong_governor"
    proof = record.get("proof")
    if not proof or not isinstance(proof, (dict, list)):
        return False, "missing_proof"
    proofs = proof if isinstance(proof, list) else [proof]
    suites = _SET_SUITES if isinstance(proof, list) else _SET_SUITES[:1]
    try:
        if not all(
            isinstance(p, dict)
            and not set(p) - _PROOF_KEYS
            and p.get("type") == data_integrity.PROOF_TYPE
            and p.get("cryptosuite") in suites
            and data_integrity._proof_bound_to_issuer(p, governor_did)
            for p in proofs
        ):
            return False, "bad_proof"
        key = (
            _resolve_did_key(governor_did)
            if public_key is None
            else _coerce_ed25519_public_key(key)
        )
        problem = record_problem(
            record,
            governor_did,
            key,
            mldsa_public_key=mldsa,
            require_post_quantum=require_post_quantum,
        )
        if problem is not None:
            return False, second_signature(problem, "bad_signature")
    except Exception:  # noqa: BLE001 - a proof that cannot be checked does not verify
        return False, "bad_signature"
    problem = _record_problem(data_integrity.unsecured_document(record))
    return (False, f"malformed:{problem}") if problem else (True, None)


def append_decision_record(trail: AuditTrail, record: Dict[str, Any]) -> AuditEntry:
    """Append a signed record to a hash-chained audit trail."""
    return trail.append(
        action=AUDIT_ACTION,
        actor=record["governor"],
        resource=record["requestId"],
        decision=record["verdict"],
        metadata={"requestId": record["requestId"], "record": record},
        timestamp=record["timestamp"],
    )


def _size(value: Any) -> int:
    try:
        return len(json.dumps(value, separators=(",", ":"), allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        return MAX_RECORD_BYTES + 1


def _text(value: Any, limit: int = 512) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _input_problem(row: Any) -> bool:
    if not isinstance(row, dict) or set(row) - {
        "role", "level", "reason", "sha256", "exclusion", "issuer", "credentialId", "scope",
    }:  # fmt: skip
        return True
    return not (
        row.get("role") in ("owner", "peer", "untrusted", "worker")
        and row.get("level") in (0, 1, 2)
        and not isinstance(row.get("level"), bool)
        and _text(row.get("reason"), 128)
        and isinstance(row.get("sha256"), str)
        and _HASH.match(row["sha256"])
        and ("exclusion" not in row or _EXCLUSION.match(str(row["exclusion"])))
        and all(_text(row[k]) for k in ("issuer", "credentialId", "scope") if k in row)
    )


def _sources_problem(value: Any) -> bool:
    if not isinstance(value, dict) or not all(
        _text(tool) and isinstance(arguments, dict) and arguments
        for tool, arguments in value.items()
    ):
        return True
    for arguments in value.values():
        for name, entry in arguments.items():
            if not (_text(name) and isinstance(entry, dict)) or set(entry) - {"source", "spans"}:
                return True
            spans = entry.get("spans")
            if entry.get("source") not in _SOURCES or (entry["source"] == "data") != (
                spans is None
            ):
                return True
            if spans is not None and not (
                isinstance(spans, list)
                and spans
                and all(isinstance(h, str) and _HASH.match(h) for h in spans)
            ):
                return True
    return False


def _record_problem(record: Any) -> Optional[str]:
    """The first malformed field of a record (a dict), or None."""
    missing = _REQUIRED - set(record)
    if missing or set(record) - _REQUIRED - _OPTIONAL:
        return "keys"
    checks = {
        "type": record["type"] == RECORD_TYPE,
        "requestId": _text(record["requestId"], 256),
        "timestamp": _time(record["timestamp"]),
        "governor": _text(record["governor"]) and record["governor"].startswith("did:"),
        "inputs": isinstance(record["inputs"], list)
        and not any(_input_problem(r) for r in record["inputs"]),
        "verdict": record["verdict"] in (VERDICT_ALLOW, VERDICT_DENY),
        "reasons": isinstance(record["reasons"], list)
        and all(_text(r, 128) for r in record["reasons"]),
        "policyHash": "policyHash" not in record
        or (isinstance(record["policyHash"], str) and bool(_HASH.match(record["policyHash"]))),
        "argumentSources": "argumentSources" not in record
        or not _sources_problem(record["argumentSources"]),
        "grants": "grants" not in record
        or (
            isinstance(record["grants"], dict)
            and 0 < len(record["grants"]) <= 64
            and all(
                _text(tool, 128)
                and isinstance(grant, dict)
                and set(grant) == {"id", "digest"}
                and all(_text(v) for v in grant.values())
                for tool, grant in record["grants"].items()
            )
        ),
        "model": "model" not in record
        or (
            isinstance(record["model"], dict)
            and 0 < len(record["model"])
            and not set(record["model"]) - {"weightsDigest", "configHash"}
            and all(_text(v) for v in record["model"].values())
        ),
        "checks": "checks" not in record
        or (
            isinstance(record["checks"], dict)
            and len(record["checks"]) <= 64
            and all(_text(k, 128) and _is_number(v) for k, v in record["checks"].items())
        ),
    }
    for name, ok in checks.items():
        if not ok:
            return name
    if record["verdict"] == VERDICT_ALLOW and "grants" not in record:
        return "grants"
    return None


def _time(value: Any) -> bool:
    try:
        timefmt.parse_protocol_time(value)
    except (TypeError, ValueError, timefmt.ProtocolTimeError):
        return False
    return True
