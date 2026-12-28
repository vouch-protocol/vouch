"""
Vouch conformance runner (Phase 1, local).

Runs an implementation against the published conformance levels (Specification
section 17) and reports the highest level it fully satisfies. This local runner
proves the contract against the in-process Python SDK. The hosted verifier (the
conformance worker) reuses the same level map, but issues fresh server-side
challenges so a result cannot be faked by replaying the public test vectors.

Levels are graded on byte-testable plus attested requirements:

  L1 Credential            canonicalization, eddsa-jcs-2022 sign and verify,
                           validity window (expired and not yet valid), replay
                           resistance through a verifier with a replay store
  L2 Structural-Security   plus BitstringStatusList revocation, delegation
                           narrowing, the Identity Sidecar allow and deny
                           behaviour, a hash-linked audit trail
  L3 State Verifiable + PQ plus the post-quantum proof set (eddsa-jcs-2022 and
                           mldsa44-jcs-2024), Heartbeat renewal chain, and an
                           M-of-N vitals service quorum

Robotics is a SEPARATE profile (Robotics Conformant), not part of L1 to L3.

Run it against the reference SDK:

    python -m vouch.tools.conformance

It works from a plain ``pip install`` as well as from a checkout: the JCS
vectors are read from ``VOUCH_TEST_VECTORS`` (a test-vectors folder) when set,
else from the checkout's test-vectors folder, else from the copy shipped in the
package (kept identical to ``test-vectors/jcs/vectors.json`` by a test).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch.crypto import jcs
from vouch import keys, credential as vc
from vouch.accountability.audit_trail import AuditTrail, verify_entries
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.replay import MemoryNonceTracker
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumVitals
from vouch.signer import Signer
from vouch.status.list import (
    StatusList,
    build_status_list_credential,
    build_status_list_entry,
)
from vouch.verifier import Verifier

VECTORS_DIR = Path(__file__).resolve().parents[2] / "test-vectors"
# The JCS vectors shipped inside the package, for runs outside a checkout.
PACKAGED_JCS_VECTORS = Path(__file__).resolve().parent / "conformance_jcs_vectors.json"


def _jcs_vectors_path() -> Path:
    """Where the JCS vectors are read from (see the module docstring)."""
    override = os.environ.get("VOUCH_TEST_VECTORS")
    candidates = [Path(override) / "jcs" / "vectors.json"] if override else []
    candidates += [VECTORS_DIR / "jcs" / "vectors.json", PACKAGED_JCS_VECTORS]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("no JCS vectors found (set VOUCH_TEST_VECTORS)")


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"  # contract defined, not yet implemented in this runner


@dataclass
class CheckResult:
    name: str
    status: Status
    detail: str = ""


# --- L1 checks (implemented) ------------------------------------------------


def check_canonicalization() -> CheckResult:
    """RFC 8785 JCS: every shared vector input canonicalizes byte-identically."""
    path = _jcs_vectors_path()
    vectors = json.loads(path.read_text(encoding="utf-8"))["vectors"]
    for vec in vectors:
        got = jcs.canonicalize(vec["input"]).decode("utf-8")
        if got != vec["canonical"]:
            return CheckResult(
                "canonicalization",
                Status.FAIL,
                f"{vec['name']}: expected {vec['canonical']!r}, got {got!r}",
            )
    return CheckResult("canonicalization", Status.PASS, f"{len(vectors)} vectors")


def check_sign_verify() -> CheckResult:
    """eddsa-jcs-2022: a signed credential verifies, a tampered one is rejected."""
    kp = keys.generate_identity("conformance.test")
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
    credential = signer.sign(
        intent={
            "action": "conformance_probe",
            "target": "vector:001",
            "resource": "https://conformance.test/probe",
        }
    )
    valid, _ = Verifier.verify(credential, public_key=kp.public_key_jwk)
    if not valid:
        return CheckResult("sign_verify", Status.FAIL, "a valid credential was rejected")

    tampered = json.loads(json.dumps(credential))
    tampered["credentialSubject"]["intent"]["action"] = "tampered"
    bad_valid, _ = Verifier.verify(tampered, public_key=kp.public_key_jwk)
    if bad_valid:
        return CheckResult("sign_verify", Status.FAIL, "a tampered credential was accepted")

    return CheckResult("sign_verify", Status.PASS, "round-trip and tamper rejection")


def check_validity_window() -> CheckResult:
    """Temporal claims: a fresh credential verifies; an expired one and one that
    is not yet valid are rejected."""
    kp = keys.generate_identity("conformance.test")
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
    intent = {
        "action": "conformance_probe",
        "target": "vector:validity",
        "resource": "https://conformance.test/probe",
    }
    fresh = signer.sign(intent=intent, valid_seconds=3600)
    fresh_valid, _ = Verifier.verify(fresh, public_key=kp.public_key_jwk)
    if not fresh_valid:
        return CheckResult("validity_window", Status.FAIL, "a fresh credential was rejected")

    # An expired credential: valid for an hour that ended an hour ago.
    expired = signer.sign(
        intent=intent,
        valid_seconds=3600,
        valid_from=datetime.now(timezone.utc) - timedelta(hours=2),
    )
    expired_valid, _ = Verifier.verify(expired, public_key=kp.public_key_jwk)
    if expired_valid:
        return CheckResult("validity_window", Status.FAIL, "an expired credential was accepted")

    future = signer.sign(
        intent=intent,
        valid_seconds=3600,
        valid_from=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    future_valid, _ = Verifier.verify(future, public_key=kp.public_key_jwk)
    if future_valid:
        return CheckResult(
            "validity_window", Status.FAIL, "a credential that is not yet valid was accepted"
        )

    return CheckResult(
        "validity_window", Status.PASS, "fresh accepted, expired and not-yet-valid rejected"
    )


def check_nonce_replay() -> CheckResult:
    """Replay resistance: a verifier with a replay store accepts a credential
    once and refuses the same credential the second time, with the code
    ``nonce_replay``."""
    kp = keys.generate_identity("conformance.test")
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
    credential = signer.sign(
        intent={
            "action": "conformance_probe",
            "target": "vector:nonce",
            "resource": "https://conformance.test/probe",
        }
    )
    store = MemoryNonceTracker()
    first, _ = Verifier.verify(credential, public_key=kp.public_key_jwk, replay_store=store)
    if not first:
        return CheckResult("nonce_replay", Status.FAIL, "a first presentation was rejected")
    second = Verifier.verify(credential, public_key=kp.public_key_jwk, replay_store=store)
    if second.valid:
        return CheckResult("nonce_replay", Status.FAIL, "a replayed credential was accepted")
    if second.code != "nonce_replay":
        return CheckResult(
            "nonce_replay", Status.FAIL, f"a replay was refused with the code {second.code}"
        )
    other = signer.sign(
        intent={
            "action": "conformance_probe",
            "target": "vector:nonce",
            "resource": "https://conformance.test/probe",
        }
    )
    third, _ = Verifier.verify(other, public_key=kp.public_key_jwk, replay_store=store)
    if not third:
        return CheckResult("nonce_replay", Status.FAIL, "a different credential was rejected")
    return CheckResult(
        "nonce_replay", Status.PASS, "first presentation accepted, the same credential refused"
    )


# --- L2 checks (Structural-Security) ----------------------------------------


def check_revocation() -> CheckResult:
    """BitstringStatusList: with a status list the issuer signed, the verifier
    refuses a revoked credential and accepts an active one; a list that is not
    signed by the issuer is not trusted."""
    from vouch.crypto import data_integrity

    issuer = _did_key_signer()
    list_url = "https://conformance.test/status/1"
    status_list = StatusList(status_list_id=list_url)
    revoked_index = status_list.allocate_index()
    active_index = status_list.allocate_index()
    status_list.revoke(revoked_index)
    signed_list = build_status_list_credential(issuer_did=issuer.did, status_list=status_list)
    signed_list["proof"] = data_integrity.build_proof(
        signed_list, issuer._raw_priv, issuer.verification_method_id()
    )
    unsigned_list = {k: v for k, v in signed_list.items() if k != "proof"}

    def credential_at(index: int) -> Dict[str, Any]:
        return issuer.sign(
            intent={
                "action": "conformance_probe",
                "target": "vector:revocation",
                "resource": "https://conformance.test/probe",
            },
            credential_status=build_status_list_entry(
                status_list_credential=list_url, status_list_index=index
            ),
        )

    def verify_with(credential: Dict[str, Any], served: Dict[str, Any]) -> Any:
        def fetch(url: str) -> Dict[str, Any]:
            if url != list_url:
                raise LookupError(url)
            return json.loads(json.dumps(served))

        return Verifier.verify(
            credential, public_key=issuer.get_public_key_multikey(), status_fetch=fetch
        )

    revoked_outcome = verify_with(credential_at(revoked_index), signed_list)
    if revoked_outcome[0]:
        return CheckResult("revocation", Status.FAIL, "the verifier accepted a revoked credential")
    if getattr(revoked_outcome, "reason", "revoked") != "revoked":
        return CheckResult(
            "revocation", Status.FAIL, "a revoked credential was refused for another reason"
        )
    if not verify_with(credential_at(active_index), signed_list)[0]:
        return CheckResult("revocation", Status.FAIL, "the verifier refused an active credential")
    if verify_with(credential_at(active_index), unsigned_list)[0]:
        return CheckResult(
            "revocation", Status.FAIL, "the verifier trusted a status list nobody signed"
        )
    return CheckResult(
        "revocation",
        Status.PASS,
        "revoked refused, active accepted, an unsigned list is not trusted",
    )


def _did_key_signer() -> Signer:
    """A fresh did:key identity: self-certifying, so it resolves offline."""
    import base64

    from vouch.crypto import multikey

    ident = keys.generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(ident.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=ident.private_key_jwk,
        did="did:key:" + multikey.encode_ed25519_public(raw),
    )


def check_delegation_narrowing() -> CheckResult:
    """Delegation (v1.7 non-expansion): a child chains to a grant that names it,
    the chain verifies, a broadening delegation is rejected by the signer and by
    the verifier, and there is no fixed depth bound."""
    from vouch.verifier import verify_delegation_chain

    db = "https://conformance.test/db"
    root = _did_key_signer()
    child_signer = _did_key_signer()
    parent = root.sign(
        intent={
            "action": ["manage", "read"],
            "target": ["all_tables", "users_table"],
            "resource": db,
            "delegatee": child_signer.did,
        }
    )
    child = child_signer.sign(
        intent={"action": "read", "target": "users_table", "resource": db + "/users"},
        parent_credential=parent,
    )
    chain = child.get("credentialSubject", {}).get("delegationChain") or []
    if len(chain) != 1 or chain[0].get("issuer") != root.did:
        return CheckResult(
            "delegation_narrowing",
            Status.FAIL,
            "the child did not record its parent in the delegation chain",
        )
    ok, _ = Verifier.verify(
        child, public_key=child_signer.get_public_key_multikey(), trusted_roots=[root.did]
    )
    if not ok:
        return CheckResult(
            "delegation_narrowing", Status.FAIL, "a valid narrowing chain did not verify"
        )

    # Non-expansion at signing: a child broader than its grant is refused.
    try:
        child_signer.sign(
            intent={
                "action": "read",
                "target": "users_table",
                "resource": "https://conformance.test",
            },
            parent_credential=parent,
        )
        return CheckResult(
            "delegation_narrowing", Status.FAIL, "a broadening delegation was not rejected"
        )
    except ValueError:
        pass

    # Non-expansion at verification: a hand-built broader chain is refused.
    widened = child_signer.sign(
        intent={"action": "delete", "target": "users_table", "resource": db + "/users"},
        delegation_chain=chain,
    )
    if verify_delegation_chain(widened, trusted_roots=[root.did]) != "scope_exceeds_parent:action":
        return CheckResult(
            "delegation_narrowing",
            Status.FAIL,
            "a broadening chain was not rejected by the verifier",
        )
    refused = Verifier.verify(
        widened, public_key=child_signer.get_public_key_multikey(), trusted_roots=[root.did]
    )
    if refused.valid:
        return CheckResult(
            "delegation_narrowing",
            Status.FAIL,
            "a broadening chain was accepted by the verifier",
        )
    if refused.code != "scope_exceeds_parent":
        return CheckResult(
            "delegation_narrowing",
            Status.FAIL,
            f"a broadening chain was refused with the code {refused.code}",
        )

    # No fixed depth bound (v1.7): a deep restate-only chain must be accepted.
    # Each sub-grant names its parent grant by digest, and each delegatee is
    # handed the grant chain so far.
    from vouch.delegation.grants import grant_chain

    hops = [_did_key_signer() for _ in range(9)]
    scope = {"action": "manage", "target": "all_tables", "resource": db}
    grants: List[Dict[str, Any]] = [hops[0].sign(intent={**scope, "delegatee": hops[1].did})]
    current = grants[0]
    for i in range(1, 9):
        nxt = {**scope}
        if i + 1 < len(hops):
            nxt["delegatee"] = hops[i + 1].did
        current = hops[i].sign(intent=nxt, parent_credential=grants)
        if i + 1 < len(hops):
            grants = grant_chain(grants, current)
    deep_chain = current.get("credentialSubject", {}).get("delegationChain") or []
    if (
        len(deep_chain) < 8
        or verify_delegation_chain(current, trusted_roots=[hops[0].did]) is not None
    ):
        return CheckResult(
            "delegation_narrowing", Status.FAIL, "a deep attenuating chain was not accepted"
        )
    return CheckResult(
        "delegation_narrowing",
        Status.PASS,
        "child chains to parent, broadening is rejected, deep chains are allowed",
    )


def check_sidecar_allow_deny() -> CheckResult:
    """Identity Sidecar: an allowed intent passes the guard, a disallowed one is rejected with a reason."""
    from vouch.replay import MemoryNonceTracker

    ident = keys.generate_identity("conformance.test")
    signer = Signer(private_key=ident.private_key_jwk, did=ident.did)
    credential = signer.sign(
        intent={
            "action": "read",
            "target": "data",
            "resource": "https://conformance.test/data",
        }
    )
    from vouch.guard import Call, Guard
    from vouch.policy import Policy

    def gate(action: str) -> Guard:
        return Guard(
            Policy.from_dict(
                {
                    "version": 1,
                    "target": "data",
                    "trust": {"keys": {ident.did: signer.get_public_key_multikey()}},
                    "network": {"didResolution": False},
                    "rules": [{"did": "*", "allow": [{"action": action, "resource": "**"}]}],
                },
                env={},
            ),
            replay_store=MemoryNonceTracker(),
            # A self-test records nothing in the folder it is run from.
            audit=False,
        )

    call = Call("read", "https://conformance.test/data")
    allowed = gate("read").check(credential, call)
    if not allowed.allowed:
        return CheckResult(
            "sidecar_allow_deny", Status.FAIL, f"an allowed intent was rejected: {allowed.reason}"
        )

    denied = gate("write").check(credential, call)
    if denied.allowed:
        return CheckResult("sidecar_allow_deny", Status.FAIL, "a disallowed intent was allowed")
    if not denied.reason:
        return CheckResult(
            "sidecar_allow_deny", Status.FAIL, "a rejection carried no structured reason"
        )
    return CheckResult(
        "sidecar_allow_deny",
        Status.PASS,
        "allowed intent passes, disallowed rejected with a reason",
    )


def check_audit_trail() -> CheckResult:
    """Audit trail: a sequence of actions is hash-linked and verifies, and a tampered entry is caught."""
    trail = AuditTrail()
    trail.append(action="ALLOWED", actor="did:web:conformance.test", resource="read_file")
    trail.append(
        action="BLOCKED",
        actor="did:web:conformance.test",
        resource="run_command",
        decision="untrusted",
    )
    trail.append(action="ALLOWED", actor="did:web:conformance.test", resource="write_file")

    ok, broken = trail.verify()
    if not ok or broken is not None:
        return CheckResult(
            "audit_trail", Status.FAIL, f"a valid trail failed verification (broken={broken})"
        )

    entries = trail.entries
    if (
        entries[1].prev_hash != entries[0].entry_hash
        or entries[2].prev_hash != entries[1].entry_hash
    ):
        return CheckResult("audit_trail", Status.FAIL, "entries are not hash-linked")

    entries[1].resource = "exfiltrate_secrets"
    bad_ok, bad_broken = verify_entries(entries)
    if bad_ok or bad_broken is None:
        return CheckResult("audit_trail", Status.FAIL, "a tampered trail was not caught")
    return CheckResult("audit_trail", Status.PASS, "hash-linked, verifies, tamper detected")


# --- L3 checks (State Verifiable + Post-Quantum) ----------------------------


def check_hybrid_pq() -> CheckResult:
    """Post-quantum proof set: a credential carrying an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof verifies under both, and a proof object that names the earlier composite cryptosuite is refused."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from vouch.crypto.data_integrity_hybrid import (
            CRYPTOSUITE_EDDSA,
            CRYPTOSUITE_MLDSA44,
            REASON_UNSUPPORTED_CRYPTOSUITE,
            generate_mldsa44_keypair,
            sign_dual,
            verify_dual,
        )
    except ImportError as exc:  # post-quantum support is optional at runtime
        return CheckResult("hybrid_pq", Status.SKIP, f"post-quantum support unavailable: {exc}")

    ed_priv = Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    ml_pub, ml_sec = generate_mldsa44_keypair()
    unsigned = vc.build_vouch_credential(
        issuer_did="did:web:conformance.test",
        intent={
            "action": "conformance_probe",
            "target": "vector:hybrid",
            "resource": "https://conformance.test/probe",
        },
    )
    credential = sign_dual(
        unsigned,
        ed25519_private_key=ed_priv,
        mldsa44_secret_key=ml_sec,
        ed25519_verification_method="did:web:conformance.test#key-1",
    )

    proofs = credential.get("proof")
    if not isinstance(proofs, list) or len(proofs) != 2:
        return CheckResult("hybrid_pq", Status.FAIL, "the credential does not carry a proof set")
    suites = [p.get("cryptosuite") for p in proofs]
    if suites != [CRYPTOSUITE_EDDSA, CRYPTOSUITE_MLDSA44]:
        return CheckResult(
            "hybrid_pq", Status.FAIL, f"unexpected cryptosuites in the set: {suites}"
        )
    if not proofs[0].get("proofValue", "").startswith("z"):
        return CheckResult("hybrid_pq", Status.FAIL, "the Ed25519 proofValue is not base58btc")
    if not proofs[1].get("proofValue", "").startswith("u"):
        return CheckResult("hybrid_pq", Status.FAIL, "the ML-DSA-44 proofValue is not base64url")
    if not verify_dual(credential, ed25519_public_key=ed_pub, mldsa44_public_key=ml_pub):
        return CheckResult("hybrid_pq", Status.FAIL, "both proofs did not verify")

    tampered = json.loads(json.dumps(credential))
    tampered["credentialSubject"]["intent"]["action"] = "tampered"
    if verify_dual(tampered, ed25519_public_key=ed_pub, mldsa44_public_key=ml_pub):
        return CheckResult("hybrid_pq", Status.FAIL, "a tampered proof set verified")

    # The earlier composite proof is never issued, and the verifier refuses
    # a proof object that names its cryptosuite before it reads a signature:
    # the post-quantum profile is the proof set only.
    from vouch.verifier import Verifier

    composite = json.loads(json.dumps(credential))
    composite["proof"] = dict(proofs[0], cryptosuite="hybrid-eddsa-mldsa44-jcs-2026")
    outcome = Verifier.verify(
        composite,
        public_key=ed_pub,
        mldsa44_public_key=ml_pub,
        allow_did_resolution=False,
        check_status=False,
        replay_store=False,
    )
    if outcome.valid:
        return CheckResult("hybrid_pq", Status.FAIL, "a composite proof verified")
    if outcome.reason != REASON_UNSUPPORTED_CRYPTOSUITE:
        return CheckResult(
            "hybrid_pq",
            Status.FAIL,
            f"a composite proof was refused for another reason: {outcome.reason}",
        )

    return CheckResult(
        "hybrid_pq",
        Status.PASS,
        "eddsa-jcs-2022 and mldsa44-jcs-2024 proofs both verify, the composite proof is refused",
    )


def check_heartbeat() -> CheckResult:
    """Heartbeat: a signed renewal chain validates, each interval is distinct and
    advancing, and an unsigned heartbeat is refused."""
    agent = _did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    vitals = HeartbeatVitals(vitals_did="did:web:vitals.conformance.test")

    unsigned = HeartbeatSession(subject_did=agent.did).build_request()
    if vitals.validate(unsigned.to_dict()).ok:
        return CheckResult("heartbeat", Status.FAIL, "an unsigned heartbeat was accepted")

    session.record_action(b"conformance-1")
    req1 = session.build_request()
    r1 = vitals.validate(req1.to_dict())
    if not r1.ok:
        return CheckResult(
            "heartbeat", Status.FAIL, f"the first heartbeat was rejected: {r1.reasons}"
        )

    session.record_action(b"conformance-2")
    req2 = session.build_request()
    r2 = vitals.validate(req2.to_dict())
    if not r2.ok:
        return CheckResult(
            "heartbeat", Status.FAIL, f"a renewed heartbeat was rejected: {r2.reasons}"
        )

    if req1.interval_index != 0 or req2.interval_index != 1:
        return CheckResult("heartbeat", Status.FAIL, "the interval index did not advance")
    if req1.action_merkle_root == req2.action_merkle_root:
        return CheckResult("heartbeat", Status.FAIL, "consecutive intervals were not distinct")
    return CheckResult(
        "heartbeat",
        Status.PASS,
        "signed renewal chain valid, intervals linked and advancing, unsigned refused",
    )


def check_vitals_quorum() -> CheckResult:
    """Vitals service quorum: an M-of-N quorum approves at threshold, and denies when fewer approve."""
    agent = _did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    session.record_action(b"conformance-quorum")
    request = session.build_request().to_dict()

    def make_vitals() -> List[HeartbeatVitals]:
        return [HeartbeatVitals(vitals_did=f"did:web:v{i}.conformance.test") for i in range(3)]

    # Met: two of three is enough, and all three approve a fresh request.
    met = HeartbeatQuorum(
        vitals_services=[QuorumVitals(vitals=v) for v in make_vitals()],
        threshold=2,
    )
    met_result = met.validate(request)
    if not met_result.ok or met_result.votes_for < 2:
        return CheckResult("vitals_quorum", Status.FAIL, "a met quorum was not approved")

    # Denied: require all three, but pre-seed one vitals service so it rejects the
    # replayed interval as stale, leaving only two approvals under a threshold of three.
    vitals_services = make_vitals()
    vitals_services[0].validate(request)
    denied = HeartbeatQuorum(
        vitals_services=[QuorumVitals(vitals=v) for v in vitals_services],
        threshold=3,
    )
    denied_result = denied.validate(request)
    if denied_result.ok:
        return CheckResult("vitals_quorum", Status.FAIL, "a quorum below threshold was approved")
    return CheckResult(
        "vitals_quorum", Status.PASS, "approves at threshold, denies below threshold"
    )


# The level contract: each level lists (check name, callable). A level is
# granted only when every check at that level and all lower levels passes.
LEVELS: Dict[str, List[Tuple[str, Callable[[], CheckResult]]]] = {
    "L1": [
        ("canonicalization", check_canonicalization),
        ("sign_verify", check_sign_verify),
        ("validity_window", check_validity_window),
        ("nonce_replay", check_nonce_replay),
    ],
    "L2": [
        ("revocation", check_revocation),
        ("delegation_narrowing", check_delegation_narrowing),
        ("sidecar_allow_deny", check_sidecar_allow_deny),
        ("audit_trail", check_audit_trail),
    ],
    "L3": [
        ("hybrid_pq", check_hybrid_pq),
        ("heartbeat", check_heartbeat),
        ("vitals_quorum", check_vitals_quorum),
    ],
}


@dataclass
class ConformanceReport:
    results: Dict[str, List[CheckResult]]
    achieved: Optional[str]  # highest fully-passing level, or None


def run_conformance() -> ConformanceReport:
    """Run every level's checks and derive the highest fully-passing level."""
    results: Dict[str, List[CheckResult]] = {}
    achieved: Optional[str] = None
    blocked = False

    for level, checks in LEVELS.items():
        level_results: List[CheckResult] = []
        for name, fn in checks:
            try:
                level_results.append(fn())
            except Exception as exc:  # a crash is a failed check, not a runner crash
                level_results.append(CheckResult(name, Status.FAIL, f"error: {exc}"))
        results[level] = level_results

        if not blocked and all(r.status is Status.PASS for r in level_results):
            achieved = level
        else:
            blocked = True

    return ConformanceReport(results=results, achieved=achieved)


def _print_report(report: ConformanceReport) -> None:
    glyph = {Status.PASS: "PASS", Status.FAIL: "FAIL", Status.SKIP: "....."}
    for level, level_results in report.results.items():
        print(f"\n{level}")
        for r in level_results:
            print(f"  [{glyph[r.status]}] {r.name}: {r.detail}")
    print(f"\nHighest fully-passing level: {report.achieved or 'none yet'}")
    print("(..... = contract defined, implementation pending in this runner)")


if __name__ == "__main__":
    _print_report(run_conformance())
