"""
Regulatory conformance profiles for robots.

A conformance profile is a machine-checkable mapping from Vouch robotics
credentials to the clauses of a public safety or AI regulation. Given the
credentials a robot presents, the checker reports which clauses are satisfied and
cites each one, and an issuer can sign a point-in-time conformance attestation an
auditor or notified body can consume.

The built-in profiles cover ISO 10218-1/-2 (industrial robots), ISO/TS 15066
(collaborative, power and force limiting), the EU Machinery Regulation 2023/1230,
the EU AI Act high-risk requirements, and UL 3300 (service and mobile robots).
They are a reference crosswalk to make conformance verifiable in the open, not
legal advice; a deployment confirms the mapping against the current text of each
regulation.

This is the open layer: declarative profiles, a deterministic checker, and a
signed point-in-time attestation over the full report. Hosted continuous
monitoring, maintained and certified profiles, and auditor evidence portals are
out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set


from vouch.profiles.robotics import _core
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
CONFORMANCE_ATTESTATION_TYPE = "RobotConformanceAttestation"


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------
#
# A requirement is satisfied when the presented credential set contains a
# credential whose `type` includes `credential` and whose credentialSubject has a
# non-null value at every path in `fields` (dot-separated, rooted at the subject).
# Profiles are plain data so every language reproduces them identically.


# How well-sourced a requirement's clause citation is. A profile can be a
# useful crosswalk while its citations are only as good as the sources that
# were available, and a reader is entitled to know which. Every report and
# every signed attestation carries these, so a conformance result never implies
# more authority over the regulation than it has.
CITATION_VERIFIED_PRIMARY = "verified-primary"
CITATION_UNVERIFIED_SECONDARY = "unverified-secondary"
CITATION_DESCRIPTIVE = "descriptive"

CITATION_STATUSES = (
    CITATION_VERIFIED_PRIMARY,
    CITATION_UNVERIFIED_SECONDARY,
    CITATION_DESCRIPTIVE,
)


# The built-in profiles. Their requirements (clauses, credential types,
# fields, citation provenance) live in the core, so every SDK checks the same
# table.
PROFILE_IDS = (
    "iso-10218",
    "iso-ts-15066",
    "eu-machinery-2023-1230",
    "eu-ai-act-high-risk",
    "ul-3300",
)

PROFILES: Dict[str, Dict[str, Any]] = {
    pid: _core.call("conformance_profile", {"params": {"profileId": pid}}) for pid in PROFILE_IDS
}


def profile(profile_id: str) -> Dict[str, Any]:
    """Return a built-in profile by id, or raise if it is unknown."""
    prof = PROFILES.get(profile_id) if isinstance(profile_id, str) else None
    if prof is None:
        raise RoboticsError(f"unknown conformance profile: {profile_id}")
    return prof


# ---------------------------------------------------------------------------
# Checker
# ---------------------------------------------------------------------------


def check_conformance(
    credentials: List[Dict[str, Any]],
    profile_id: str,
    *,
    robot_did: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Check the presented `credentials` against the named profile and return a
    deterministic report. Each requirement is satisfied when some presented
    credential matches its type and has every required field. The caller is
    expected to have verified the credentials' signatures first; this checks
    structure and coverage, not proofs.

    ``robot_did`` binds the report to one robot: only credentials whose
    ``credentialSubject.id`` is that robot count, so a requirement cannot be
    met by another robot's credential mixed into the set. The report then
    carries ``robotDid``. Without it, credentials about any robot count (the
    older behaviour); pass it whenever the set may hold more than one robot.

    Every requirement carries the provenance of its clause citation, and the
    report totals them, so a result never reads as more authoritative about the
    regulation than its sources are.

    The report is:
      {
        "profileId", "regime", "version",
        "conforms": bool, "satisfiedCount", "totalCount",
        "citations": {"verified-primary", "unverified-secondary", "descriptive"},
        "requirements": [
          {"id", "clause", "title", "satisfied", "citation", "citationNote"?}
        ],
      }
    """
    profile(profile_id)
    if robot_did is not None and (not isinstance(robot_did, str) or not robot_did):
        raise RoboticsError("robot_did must be a non-empty DID string")
    if not isinstance(credentials, list):
        raise RoboticsError("credentials must be a list")
    presented = [c for c in credentials if isinstance(c, dict)]
    return _core.call(
        "check_conformance",
        {"credentials": {"credentials": presented, "robotDid": robot_did}, "profileId": profile_id},
    )


def report_digest(report: Dict[str, Any]) -> str:
    """Multibase SHA-256 of the JCS-canonical report, for binding into an attestation."""
    return _core.call("report_digest", {"report": report})


# ---------------------------------------------------------------------------
# Signed conformance attestation
# ---------------------------------------------------------------------------


def build_conformance_attestation(
    signer: Any,
    *,
    robot_did: str,
    report: Dict[str, Any],
    attested_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed point-in-time conformance attestation for `robot_did` over a
    `report` produced by check_conformance. The signer is the robot, its owner, or
    an assessing authority. The report is embedded and bound by digest.

    ``post_quantum`` (True by default) signs the attestation with two
    proofs, the Ed25519 one and an ML-DSA one, so the signer must hold an
    ML-DSA key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did:
        raise RoboticsError("robot_did is required")
    if "profileId" not in report or "conforms" not in report:
        raise RoboticsError("report must come from check_conformance")
    issued = (attested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "report": report,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_conformance_attestation",
        {"signerSeed": _core.seed_of(signer), "params": {**params, **how}},
    )


def verify_conformance_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    robot_did: Optional[str] = None,
    trusted_issuers: Optional[Set[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a conformance attestation.

    Checks the issuer's proof, bound to the issuer (``public_key`` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key issuer;
    with None, a did:key issuer verifies only when it is in a non-empty
    ``trusted_issuers`` set), the
    validity window at ``now``, that the embedded report matches its bound
    digest, and that every summary field (profile, regime, conforms, counts)
    matches the report. When given, the attestation must be about
    `robot_did` and its issuer must be in `trusted_issuers`.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    trusted = _core.trusted_list(trusted_issuers)
    if trusted is _core.NOT_A_SET:
        return False, None
    subject = _core.verify_params(
        "verify_conformance_attestation_params",
        credential,
        public_key,
        {"robotDid": robot_did, "trustedIssuers": trusted},
        now,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "CONFORMANCE_ATTESTATION_TYPE",
    "CITATION_VERIFIED_PRIMARY",
    "CITATION_UNVERIFIED_SECONDARY",
    "CITATION_DESCRIPTIVE",
    "CITATION_STATUSES",
    "PROFILES",
    "profile",
    "check_conformance",
    "report_digest",
    "build_conformance_attestation",
    "verify_conformance_attestation",
]
