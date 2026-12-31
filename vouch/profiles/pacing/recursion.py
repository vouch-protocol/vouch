"""
Recursion Ceiling: bounding autonomy depth by human distance (PAD-126).

Every artifact entering a development pipeline carries a signed authorship
credential. Human distance is the minimum number of authorization hops from an
artifact to a credential signed by a key of an attested human custody class. A
pipeline step is authorized only when the maximum human distance across its
inputs is at or below a declared bound.

Derivation is non-decreasing: an artifact derived from another inherits at least
its parent's distance plus one, unless it carries its own human review edge over
its own digest. Autonomy therefore accumulates through transformation and across
model generations instead of resetting when an artifact is repackaged.

The bound is the pacing control. Lowering it forces more human authorization
edges into the loop, and each edge is a real signature over an exact digest.

The author class and the custody class are written by the signer. Nothing here
checks that a key said to sit behind a human presence authenticator really does,
so a verifier should accept human-class credentials only from keys whose custody
it has checked some other way, for example by a key attestation.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    base_credential,
    strict_int,
    subject_of,
)

AUTHORSHIP_TYPE = "VouchAuthorshipCredential"
REVIEW_TYPE = "VouchHumanReviewCredential"
STEP_TYPE = "VouchPipelineStepCredential"

CLASS_HUMAN = "human"
CLASS_AUTONOMOUS = "autonomous"
KNOWN_AUTHOR_CLASSES = frozenset({CLASS_HUMAN, CLASS_AUTONOMOUS})

CUSTODY_HUMAN_PRESENCE = "human-presence-authenticator"
CUSTODY_SOFTWARE = "software-held"
CUSTODY_HARDWARE_SERVICE = "hardware-service"

HUMAN_CUSTODY_CLASSES = frozenset({CUSTODY_HUMAN_PRESENCE})

UNBOUNDED = float("inf")

REASON_INVALID_PROOF = "invalid_proof"
REASON_UNKNOWN_ARTIFACT = "unknown_artifact"
REASON_BOUND_EXCEEDED = "human_distance_bound_exceeded"
REASON_NO_HUMAN_PATH = "no_path_to_human_custody"
REASON_WITNESS_MISMATCH = "witness_mismatch"


def authorship_credential(
    signer: Any,
    *,
    artifact_digest: str,
    author_class: str,
    custody_class: str = CUSTODY_SOFTWARE,
    authorized_by: Optional[str] = None,
    derived_from: Optional[Sequence[str]] = None,
    artifact_class: str = "source",
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Sign an artifact's authorship.

    Args:
        signer: The author's ``Signer``.
        artifact_digest: The artifact's canonical digest, which the credential binds.
        author_class: ``CLASS_HUMAN`` or ``CLASS_AUTONOMOUS``.
        custody_class: How the signing key is held. Only a human presence
            authenticator terminates the distance computation.
        authorized_by: For an autonomous author, the artifact digest or identifier
            of the authority under which it acted.
        derived_from: Parent artifact digests this artifact was derived from.
        artifact_class: The artifact's class, used for class-specific bounds.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if author_class not in KNOWN_AUTHOR_CLASSES:
        raise PacingError(f"unknown author class: {author_class!r}")
    if not artifact_digest or not isinstance(artifact_digest, str):
        raise PacingError("artifact_digest is required")
    if author_class == CLASS_HUMAN and custody_class not in HUMAN_CUSTODY_CLASSES:
        raise PacingError("a human author must sign from a human presence authenticator")
    subject: Dict[str, Any] = {
        "id": artifact_digest,
        "author": signer.get_did(),
        "authorClass": author_class,
        "custodyClass": custody_class,
        "artifactClass": artifact_class,
    }
    if authorized_by:
        subject["authorizedBy"] = authorized_by
    if derived_from:
        subject["derivedFrom"] = list(derived_from)
    return base_credential(signer, AUTHORSHIP_TYPE, subject, post_quantum=post_quantum)


def human_review(
    signer: Any,
    *,
    artifact_digest: str,
    custody_class: str = CUSTODY_HUMAN_PRESENCE,
    statement: str = "",
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Sign a human review edge over one artifact's exact digest.

    The edge binds the reviewing key to the reviewed bytes, so a review cannot be
    carried over to different content.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if custody_class not in HUMAN_CUSTODY_CLASSES:
        raise PacingError("a human review must be signed from a human presence authenticator")
    if not artifact_digest or not isinstance(artifact_digest, str):
        raise PacingError("artifact_digest is required")
    subject: Dict[str, Any] = {
        "id": artifact_digest,
        "reviewer": signer.get_did(),
        "custodyClass": custody_class,
    }
    if statement:
        subject["statement"] = statement
    return base_credential(signer, REVIEW_TYPE, subject, post_quantum=post_quantum)


@dataclass
class AuthorshipGraph:
    """
    The credential graph over which human distance is computed.

    Both the operator and any verifier build one of these from the same
    published credentials, so the metric a step declares is recomputable rather
    than asserted.

    ``mldsa_keys`` maps the DIDs of the authors and reviewers to their
    ML-DSA public keys, and their records then need both proofs. With no keys
    given, a record with the Ed25519 proof alone is checked by it, and the log
    says so. ``require_post_quantum=True`` refuses such a record.
    """

    authorships: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    reviews: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    mldsa_keys: Optional[Dict[str, Any]] = None
    require_post_quantum: Optional[bool] = None

    def _refused(self, credential: Dict[str, Any], public_key: Any, kind: str) -> bool:
        """Note why a record's proofs do not hold. False when they do."""
        proofs = Proofs(self.mldsa_keys, self.require_post_quantum)
        refusal = proofs.refusal(credential, public_key, kind)
        if refusal is not None:
            self.reasons.append(refusal)
        return refusal is not None

    def add_authorship(self, credential: Dict[str, Any], public_key: Any) -> bool:
        """Verify and admit an authorship credential."""
        if self._refused(credential, public_key, AUTHORSHIP_TYPE):
            return False
        subject = subject_of(credential)
        artifact = subject.get("id")
        if not isinstance(artifact, str) or not artifact:
            self.reasons.append(REASON_UNKNOWN_ARTIFACT)
            return False
        if credential.get("issuer") != subject.get("author"):
            self.reasons.append(REASON_INVALID_PROOF)
            return False
        self.authorships[artifact] = credential
        return True

    def add_review(self, credential: Dict[str, Any], public_key: Any) -> bool:
        """Verify and admit a human review edge."""
        if self._refused(credential, public_key, REVIEW_TYPE):
            return False
        subject = subject_of(credential)
        artifact = subject.get("id")
        if not isinstance(artifact, str) or not artifact:
            self.reasons.append(REASON_UNKNOWN_ARTIFACT)
            return False
        if credential.get("issuer") != subject.get("reviewer"):
            self.reasons.append(REASON_INVALID_PROOF)
            return False
        self.reviews.setdefault(artifact, []).append(credential)
        return True

    def has_human_review(self, artifact: str) -> bool:
        """True if a valid human review edge covers this artifact's own digest."""
        for review in self.reviews.get(artifact, []):
            if subject_of(review).get("custodyClass") in HUMAN_CUSTODY_CLASSES:
                return True
        return False

    def _parents(self, artifact: str) -> List[str]:
        """Artifacts this one was derived from, plus the authority it acted under."""
        credential = self.authorships.get(artifact)
        if credential is None:
            return []
        subject = subject_of(credential)
        parents: List[str] = []
        derived = subject.get("derivedFrom")
        if isinstance(derived, list):
            parents.extend(str(item) for item in derived)
        authority = subject.get("authorizedBy")
        if isinstance(authority, str) and authority:
            parents.append(authority)
        return parents

    def human_distance(self, artifact: str) -> float:
        """
        Minimum authorization hops from an artifact to human custody.

        A human review edge over the artifact's own digest gives distance one. A
        human-authored artifact signed from a human presence authenticator also
        gives distance one, since the authorship signature is itself the human
        edge. Otherwise the distance is one more than the minimum over the
        artifact's parents. An artifact with no path to human custody is
        unbounded.

        The search goes one hop further at a time, so a chain may be of any
        length, and records that lead back to themselves, or parents listed in
        another order, give the same distance.
        """
        seen: Set[str] = {artifact}
        queue = deque([(artifact, 1)])
        while queue:
            current, distance = queue.popleft()
            if self._at_human_custody(current):
                return float(distance)
            for parent in self._parents(current):
                if parent not in seen:
                    seen.add(parent)
                    queue.append((parent, distance + 1))
        return UNBOUNDED

    def _at_human_custody(self, artifact: str) -> bool:
        """True when a human reviewed this artifact, or wrote it under human custody."""
        if self.has_human_review(artifact):
            return True
        credential = self.authorships.get(artifact)
        subject = subject_of(credential) if credential else {}
        return (
            subject.get("authorClass") == CLASS_HUMAN
            and subject.get("custodyClass") in HUMAN_CUSTODY_CLASSES
        )

    def distances(self, artifacts: Iterable[str]) -> Dict[str, float]:
        """Human distance for each named artifact."""
        return {artifact: self.human_distance(artifact) for artifact in artifacts}


def step_credential(
    signer: Any,
    *,
    step_id: str,
    inputs: Sequence[str],
    graph: AuthorshipGraph,
    bound: int,
    class_bounds: Optional[Dict[str, int]] = None,
    policy_reference: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Declare a pipeline step and the human distance measured across its inputs.

    The credential carries the computed maximum and the per-artifact witness, so
    a verifier recomputes the metric rather than accepting the declaration.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not step_id or not isinstance(step_id, str):
        raise PacingError("step_id is required")
    if not inputs:
        raise PacingError("a step must name at least one input artifact")
    measured = graph.distances(inputs)
    witness = {
        artifact: (None if value == UNBOUNDED else int(value))
        for artifact, value in measured.items()
    }
    finite = [value for value in measured.values() if value != UNBOUNDED]
    maximum = max(measured.values()) if measured else UNBOUNDED
    subject: Dict[str, Any] = {
        "id": step_id,
        "operator": signer.get_did(),
        "inputs": list(inputs),
        "humanDistanceWitness": witness,
        "maxHumanDistance": None if maximum == UNBOUNDED else int(maximum),
        "declaredBound": strict_int(bound),
        "finiteInputCount": len(finite),
    }
    if class_bounds:
        subject["classBounds"] = {str(k): strict_int(v) for k, v in class_bounds.items()}
    if policy_reference:
        subject["policyReference"] = policy_reference
    return base_credential(signer, STEP_TYPE, subject, post_quantum=post_quantum)


def check_step(
    step: Dict[str, Any],
    operator_public_key: Any,
    graph: AuthorshipGraph,
    *,
    bound: Optional[int] = None,
    class_bounds: Optional[Dict[str, int]] = None,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> List[str]:
    """
    Recompute the metric and decide whether the step may run.

    Returns the reasons the step is refused. An empty list means every input's
    human distance is finite and at or below the applicable bound, and the
    declared witness matches the recomputation.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    reasons: List[str] = []
    refusal = proofs.refusal(step, operator_public_key, STEP_TYPE)
    if refusal is not None:
        return [refusal]
    subject = subject_of(step)
    inputs = subject.get("inputs")
    if not isinstance(inputs, list) or not inputs:
        return [REASON_UNKNOWN_ARTIFACT]

    effective_bound = strict_int(bound if bound is not None else subject.get("declaredBound", 0))
    declared_witness = subject.get("humanDistanceWitness") or {}
    effective_class_bounds = class_bounds or {
        str(k): strict_int(v) for k, v in (subject.get("classBounds") or {}).items()
    }

    for artifact in inputs:
        measured = graph.human_distance(str(artifact))
        declared = declared_witness.get(str(artifact), "absent")
        expected = None if measured == UNBOUNDED else int(measured)
        if declared == "absent" or declared != expected:
            reasons.append(REASON_WITNESS_MISMATCH)
        if measured == UNBOUNDED:
            reasons.append(REASON_NO_HUMAN_PATH)
            continue
        artifact_bound = effective_bound
        authorship = graph.authorships.get(str(artifact))
        if authorship is not None:
            artifact_class = subject_of(authorship).get("artifactClass")
            if isinstance(artifact_class, str) and artifact_class in effective_class_bounds:
                artifact_bound = min(artifact_bound, effective_class_bounds[artifact_class])
        if measured > artifact_bound:
            reasons.append(REASON_BOUND_EXCEEDED)

    reasons.extend(graph.reasons)
    return reasons


def max_human_distance(graph: AuthorshipGraph, artifacts: Sequence[str]) -> float:
    """The maximum human distance across a set of artifacts."""
    if not artifacts:
        return UNBOUNDED
    return max(graph.human_distance(artifact) for artifact in artifacts)
