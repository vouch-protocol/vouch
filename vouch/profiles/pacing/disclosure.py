"""
Simultaneous-Reveal Comparative Disclosure (PAD-135).

Two parties each need to know something about the other and neither will go
first, because whoever discloses first discloses into an asymmetry the other can
exploit. This module removes the ordering advantage.

A signed round descriptor fixes the participants, the measurement schema, the
comparison predicate, the closing log index, and the reveal deadline. Each
participant appends a blinded commitment before the closing index. The round
closes when the log passes that index, which is a fact every participant
observes identically, so no coordinator is needed and no party's clock enters
the trust base. Only then does the reveal phase begin.

That holds only when the log positions are proven. The ``logIndex`` a
commitment carries is written by the participant, who could otherwise commit
after reading a rival's reveal and claim an early index. So
:func:`collect_round` takes a trusted log (see ``ordering``): it refuses to
collect until the verifier's trusted tree head is past the closing index, and it
places every commitment and reveal by its proven inclusion index. Without a
trusted log it refuses, unless the caller opts in to the participants' own
numbers with ``allow_asserted_ordering=True``, and the round state then says the
ordering is asserted.

Each commitment binds the participant's DID and the descriptor digest as well
as the round and the value, so a participant cannot copy a rival's commitment
from the log and later open it with the rival's revealed value. A copied
commitment value can be opened only by the participant whose DID it covers, so
a copy is ignored: the copier is treated as holding no commitment, and the
participant that opens the value keeps it, wherever the copy sits in the log. A
participant with more than one commitment inside the round is disqualified
rather than allowed to open whichever one suits it. Only that participant's own
key can sign a second commitment, so nobody else can cause it.

Non-participation carries information instead of concealing it: a named
participant with no in-round commitment is enumerated in a signed closure
record, and a participant that committed and never revealed is recorded in a
state distinct from both.

Where absolute values are too sensitive to reveal at all, the ordinal variant
has participants commit to differences against a reference fixed in the
descriptor, so the round establishes relative standing without establishing
levels.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch.profiles.pacing import ordering as _ordering
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    base_credential,
    blinded_commitment,
    constant_time_eq,
    content_digest_of,
    mb64,
    strict_float,
    strict_int,
    subject_of,
    unmb64,
)

DESCRIPTOR_TYPE = "VouchDisclosureRoundDescriptor"
COMMITMENT_TYPE = "VouchDisclosureCommitment"
REVEAL_TYPE = "VouchDisclosureReveal"
CLOSURE_TYPE = "VouchDisclosureClosureRecord"

PREDICATE_MAXIMUM = "maximum"
PREDICATE_ORDERING = "ordering"
PREDICATE_THRESHOLD = "threshold-crossing"
PREDICATE_EQUALITY = "equality"
KNOWN_PREDICATES = frozenset(
    {PREDICATE_MAXIMUM, PREDICATE_ORDERING, PREDICATE_THRESHOLD, PREDICATE_EQUALITY}
)

MODE_ABSOLUTE = "absolute"
MODE_ORDINAL = "ordinal-difference"

STATE_REVEALED = "revealed"
STATE_UNREVEALED = "committed-unrevealed"
STATE_NOT_COMMITTED = "not-committed"
STATE_DISQUALIFIED = "disqualified"

REASON_INVALID_PROOF = "invalid_proof"
REASON_NOT_A_PARTICIPANT = "not_a_participant"
REASON_ROUND_MISMATCH = "round_mismatch"
REASON_LATE_COMMITMENT = "commitment_after_closing_index"
REASON_REVEAL_MISMATCH = "reveal_does_not_open_commitment"
REASON_LATE_REVEAL = "reveal_after_deadline"
REASON_DUPLICATE_COMMITMENT = "duplicate_commitment"
REASON_COPIED_COMMITMENT = "copied_commitment"
REASON_UNKNOWN_PREDICATE = "unknown_predicate"
REASON_ROUND_NOT_CLOSED = "round_not_closed"


def open_round(
    signer: Any,
    *,
    round_id: str,
    participants: Sequence[str],
    schema: Dict[str, Any],
    closing_index: int,
    reveal_index: int,
    predicate: str,
    mode: str = MODE_ABSOLUTE,
    reference_value: Optional[float] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Publish the round descriptor, fixing every term before any commitment.

    Args:
        signer: Whoever opens the round, which may be any participant.
        round_id: A stable identifier for the round.
        participants: The named participants.
        schema: The measurement schema and units.
        closing_index: The log index at which the commitment phase closes.
        reveal_index: The log index by which reveals must be present.
        predicate: The comparison to be evaluated, fixed before the values exist.
        mode: Absolute values, or ordinal differences against a reference.
        reference_value: The reference the ordinal mode measures differences from.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if len(set(participants)) < 2:
        raise PacingError("a round needs at least two distinct participants")
    if predicate not in KNOWN_PREDICATES:
        raise PacingError(f"unknown predicate: {predicate!r}")
    if mode not in (MODE_ABSOLUTE, MODE_ORDINAL):
        raise PacingError(f"unknown mode: {mode!r}")
    if reveal_index <= closing_index:
        raise PacingError("reveal_index must be after closing_index")
    if mode == MODE_ORDINAL and reference_value is None:
        raise PacingError("ordinal mode requires a reference_value in the descriptor")
    subject: Dict[str, Any] = {
        "id": round_id,
        "convenor": signer.get_did(),
        "participants": sorted(participants),
        "schema": dict(schema),
        "closingIndex": strict_int(closing_index),
        "revealIndex": strict_int(reveal_index),
        "predicate": predicate,
        "mode": mode,
    }
    if reference_value is not None:
        subject["referenceValue"] = strict_float(reference_value)
    return base_credential(signer, DESCRIPTOR_TYPE, subject, post_quantum=post_quantum)


def descriptor_digest(descriptor: Dict[str, Any]) -> str:
    """
    The digest commitments bind to: the descriptor's content, without its proof.

    It is the multibase SHA-256 of the descriptor's canonical JSON with no
    ``proof`` member, so the same signed descriptor shown with or without a
    proof ``@context`` binds the same commitments.
    """
    return content_digest_of(descriptor)


def commitment_payload(
    round_id: Any, participant: Any, descriptor: Any, value: float
) -> Dict[str, Any]:
    """
    The value a blinded commitment covers.

    It names the round, the committing participant's DID, and the descriptor
    digest along with the value, so a commitment opens only for the participant
    and round it was made for.
    """
    return {
        "round": round_id,
        "participant": participant,
        "descriptor": descriptor,
        "value": strict_float(value),
    }


def commit_measurement(
    signer: Any,
    *,
    descriptor: Dict[str, Any],
    value: float,
    blinding: bytes,
    log_index: Optional[int] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Append a blinded commitment to a measurement before the round closes.

    In ordinal mode the committed value is the difference from the descriptor's
    reference, so a reveal later establishes standing without establishing level.
    The commitment covers the participant's DID and the descriptor digest too
    (see :func:`commitment_payload`). ``log_index`` is optional: a verifier with
    a trusted log places the commitment by its proven index, and a written index
    must then match it.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not isinstance(blinding, (bytes, bytearray)) or len(blinding) < 16:
        raise PacingError("blinding must be at least 16 bytes")
    subject_descriptor = subject_of(descriptor)
    digest = descriptor_digest(descriptor)
    payload = commitment_payload(subject_descriptor.get("id"), signer.get_did(), digest, value)
    body: Dict[str, Any] = {
        "id": f"{subject_descriptor.get('id')}#{signer.get_did()}",
        "round": subject_descriptor.get("id"),
        "descriptor": digest,
        "participant": signer.get_did(),
        "commitment": blinded_commitment(payload, blinding, new=True),
    }
    if log_index is not None:
        body["logIndex"] = strict_int(log_index)
    return base_credential(signer, COMMITMENT_TYPE, body, post_quantum=post_quantum)


def reveal_measurement(
    signer: Any,
    *,
    descriptor: Dict[str, Any],
    value: float,
    blinding: bytes,
    log_index: Optional[int] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """Publish the value and blinding after the round has closed.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    subject_descriptor = subject_of(descriptor)
    body: Dict[str, Any] = {
        "id": f"{subject_descriptor.get('id')}#{signer.get_did()}",
        "round": subject_descriptor.get("id"),
        "descriptor": descriptor_digest(descriptor),
        "participant": signer.get_did(),
        "value": strict_float(value),
        "blinding": mb64(bytes(blinding)),
    }
    if log_index is not None:
        body["logIndex"] = strict_int(log_index)
    return base_credential(signer, REVEAL_TYPE, body, post_quantum=post_quantum)


def is_closed(descriptor: Dict[str, Any], log_size: int) -> bool:
    """True once the log has passed the descriptor's closing index."""
    return strict_int(log_size) > strict_int(subject_of(descriptor).get("closingIndex", 0))


@dataclass
class RoundState:
    """Every participant's state in one round, after closure."""

    round_id: str
    committed: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    revealed: Dict[str, float] = field(default_factory=dict)
    states: Dict[str, str] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    ordering: Optional[str] = None

    @property
    def non_committers(self) -> List[str]:
        """Named participants that never committed in the round."""
        return sorted(name for name, state in self.states.items() if state == STATE_NOT_COMMITTED)

    @property
    def unrevealed(self) -> List[str]:
        """Participants that committed and never revealed."""
        return sorted(name for name, state in self.states.items() if state == STATE_UNREVEALED)

    @property
    def disqualified(self) -> List[str]:
        """Participants refused for logging more than one commitment in the round."""
        return sorted(name for name, state in self.states.items() if state == STATE_DISQUALIFIED)


def collect_round(
    descriptor: Dict[str, Any],
    *,
    commitments: Sequence[Dict[str, Any]],
    reveals: Sequence[Dict[str, Any]],
    participant_public_keys: Dict[str, Any],
    convenor_public_key: Any,
    log_size: Optional[int] = None,
    log: Optional[_ordering.TrustedLog] = None,
    evidence: Optional[Dict[str, Dict[str, Any]]] = None,
    allow_asserted_ordering: bool = False,
    mldsa_keys: Optional[Dict[str, Any]] = None,
    require_post_quantum: Optional[bool] = None,
) -> RoundState:
    """
    Build the round's state from the published commitments and reveals.

    A commitment at or beyond the closing index is outside the round. A reveal
    that does not recompute to its participant's in-round commitment is rejected,
    and a reveal after the deadline is rejected, each with its own reason.

    A participant with more than one distinct in-round commitment is
    disqualified (``duplicate_commitment``), whichever index each sits at, so it
    cannot keep two values open and reveal the one that suits it. A disqualified
    participant's reveal is not counted, and its state is ``disqualified``.

    A commitment value covers its participant's DID, so when two participants
    carry the same value only one of them can open it. Once a participant's
    reveal opens the value, every other holder's copy is ignored with
    ``copied_commitment``: the copier holds no commitment and its state is
    ``not-committed``. The holder that opens it is never penalised, whatever
    index the copy sits at. While nobody has opened a shared value, each holder
    stays ``committed-unrevealed``.

    A record that sits at several log indexes (appended again by anyone, in
    any form) is placed at its lowest proven index, and two forms of one signed
    commitment are one commitment. A record is placed by its signed form
    (``ordering.position_key``): an unsigned draft logged before the close
    never places the signed commitment inside the round. A commitment given
    with a proof ``@context`` equal to the document's is read without it before
    it is verified, so every form that can place a commitment also counts as
    one. Pass every commitment the verifier read from the log, in whatever form
    it was logged: a commitment left out of ``commitments`` cannot disqualify
    its participant.

    Args:
        descriptor: The signed round descriptor.
        commitments: Published commitment credentials.
        reveals: Published reveal credentials.
        participant_public_keys: Map of participant DID to public key.
        convenor_public_key: The descriptor signer's public key.
        log_size: The log size the caller observed. Used only with
            ``allow_asserted_ordering``; with a trusted log the size comes from
            ``log.head``.
        log: The verifier's trusted log. Its ``head`` is required
            (``trusted_head_missing`` otherwise) and must prove the log is past
            the closing index, and every commitment and reveal is placed by its
            proven inclusion index.
        evidence: Map from each commitment's and reveal's position key
            (``ordering.evidence_key(record)``) to its inclusion evidence (see
            ``ordering.log_evidence``), or to a list of evidence when the record
            sits at several indexes. ``ordering.scan_evidence`` builds it from a
            scan of the log. The signer-chosen credential ``id`` is not a key.
        allow_asserted_ordering: Without a trusted log, accept the participants'
            own ``logIndex`` values and the caller's ``log_size``. The returned
            state's ``ordering`` is then ``"asserted"``.

    ``mldsa_keys`` maps each signer's DID to its ML-DSA public key, and a record
    from one of those DIDs needs both proofs. With no keys given, a record with
    the Ed25519 proof alone is checked by it, and the log says so.
    ``require_post_quantum=True`` refuses such a record.
    """
    proofs = Proofs(mldsa_keys, require_post_quantum)
    refusal = proofs.refusal(descriptor, convenor_public_key, DESCRIPTOR_TYPE)
    if refusal is not None:
        state = RoundState(round_id="")
        state.reasons.append(refusal)
        return state

    subject = subject_of(descriptor)
    round_id = str(subject.get("id"))
    digest = descriptor_digest(descriptor)
    closing = _ordering.asserted_index(subject, "closingIndex")
    reveal_deadline = _ordering.asserted_index(subject, "revealIndex")
    participants = list(subject.get("participants") or [])
    state = RoundState(round_id=round_id)
    if closing is None or reveal_deadline is None or reveal_deadline <= closing:
        state.reasons.append(REASON_ROUND_MISMATCH)
        return state

    if log is not None:
        state.ordering = _ordering.ORDERING_PROVEN
        head_failure = log.head_failure()
        if head_failure is not None:
            state.reasons.append(head_failure)
            return state
        size = log.current_size()
    elif allow_asserted_ordering:
        state.ordering = _ordering.ORDERING_ASSERTED
        size = log_size if isinstance(log_size, int) and not isinstance(log_size, bool) else None
    else:
        state.reasons.append(_ordering.REASON_ORDERING_UNPROVEN)
        return state
    if size is None or size <= closing:
        state.reasons.append(REASON_ROUND_NOT_CLOSED)
        return state

    def place(record: Dict[str, Any], body: Dict[str, Any]) -> Tuple[Optional[int], str]:
        if log is None:
            return _ordering.asserted_index(body), ""
        position = _ordering.prove_position(record, _ordering.evidence_for(evidence, record), log)
        if position is None:
            return None, _ordering.REASON_LOG_EVIDENCE_INVALID
        if _ordering.claimed_index_conflicts(body, position.index):
            return None, _ordering.REASON_LOG_INDEX_MISMATCH
        return position.index, ""

    # Every valid in-round commitment, per participant, keyed by its content so
    # the same signed commitment presented twice, in any form, counts once.
    in_round: Dict[str, Dict[str, Tuple[int, Dict[str, Any]]]] = {}
    for commitment in commitments:
        if not isinstance(commitment, dict):
            state.reasons.append(REASON_INVALID_PROOF)
            continue
        body = commitment.get("credentialSubject") or {}
        if not isinstance(body, dict):
            state.reasons.append(REASON_INVALID_PROOF)
            continue
        participant = body.get("participant")
        if not isinstance(participant, str) or participant not in participants:
            state.reasons.append(REASON_NOT_A_PARTICIPANT)
            continue
        refusal = proofs.refusal(
            _ordering.signed_form(commitment),
            participant_public_keys.get(participant),
            COMMITMENT_TYPE,
            signer=participant,
        )
        if refusal is not None:
            state.reasons.append(refusal)
            continue
        if commitment.get("issuer") != participant or body.get("descriptor") != digest:
            state.reasons.append(REASON_ROUND_MISMATCH)
            continue
        if not isinstance(body.get("commitment"), str):
            state.reasons.append(REASON_ROUND_MISMATCH)
            continue
        index, failure = place(commitment, body)
        if failure:
            state.reasons.append(failure)
            continue
        if index is None or index >= closing:
            state.reasons.append(REASON_LATE_COMMITMENT)
            continue
        key = _ordering.content_key(commitment) or ""
        in_round.setdefault(participant, {})[key] = (index, commitment)

    disqualified: Dict[str, str] = {}
    for participant, found in in_round.items():
        if len(found) > 1:
            disqualified[participant] = REASON_DUPLICATE_COMMITMENT

    for participant in sorted(disqualified):
        state.reasons.append(disqualified[participant])
    for participant, found in in_round.items():
        if participant not in disqualified:
            state.committed[participant] = next(iter(found.values()))[1]

    for reveal in reveals:
        if not isinstance(reveal, dict):
            state.reasons.append(REASON_INVALID_PROOF)
            continue
        body = reveal.get("credentialSubject") or {}
        if not isinstance(body, dict):
            state.reasons.append(REASON_INVALID_PROOF)
            continue
        participant = body.get("participant")
        if not isinstance(participant, str) or participant not in state.committed:
            state.reasons.append(REASON_NOT_A_PARTICIPANT)
            continue
        refusal = proofs.refusal(
            _ordering.signed_form(reveal),
            participant_public_keys.get(participant),
            REVEAL_TYPE,
            signer=participant,
        )
        if refusal is not None:
            state.reasons.append(refusal)
            continue
        if reveal.get("issuer") != participant or body.get("descriptor") != digest:
            state.reasons.append(REASON_ROUND_MISMATCH)
            continue
        index, failure = place(reveal, body)
        if failure:
            state.reasons.append(failure)
            continue
        if index is None or index <= closing or index > reveal_deadline:
            state.reasons.append(REASON_LATE_REVEAL)
            continue
        value = body.get("value")
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            state.reasons.append(REASON_REVEAL_MISMATCH)
            continue
        try:
            blinding = unmb64(str(body.get("blinding")))
            payload = commitment_payload(round_id, participant, digest, value)
            recomputed = blinded_commitment(payload, blinding)
        except (PacingError, ValueError):
            state.reasons.append(REASON_REVEAL_MISMATCH)
            continue
        expected = (state.committed[participant].get("credentialSubject") or {}).get("commitment")
        if not constant_time_eq(recomputed, str(expected)):
            state.reasons.append(REASON_REVEAL_MISMATCH)
            continue
        state.revealed[participant] = strict_float(value)

    # A shared commitment value belongs to the participant that opened it. Every
    # other holder copied it, and a copy is no commitment at all.
    opened = {
        str((state.committed[name].get("credentialSubject") or {}).get("commitment")): name
        for name in state.revealed
    }
    for participant in sorted(state.committed):
        if participant in state.revealed:
            continue
        value = str((state.committed[participant].get("credentialSubject") or {}).get("commitment"))
        owner = opened.get(value)
        if owner is not None and owner != participant:
            del state.committed[participant]
            state.reasons.append(REASON_COPIED_COMMITMENT)

    for participant in participants:
        if participant in disqualified:
            state.states[participant] = STATE_DISQUALIFIED
        elif participant in state.revealed:
            state.states[participant] = STATE_REVEALED
        elif participant in state.committed:
            state.states[participant] = STATE_UNREVEALED
        else:
            state.states[participant] = STATE_NOT_COMMITTED

    return state


def closure_record(
    signer: Any,
    *,
    descriptor: Dict[str, Any],
    state: RoundState,
    log_size: int,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Sign the round's closure, enumerating who did not commit.

    Declining to participate becomes a dated attributable event that downstream
    predicates can consume, rather than an absence indistinguishable from a
    channel failure.

    With ``post_quantum=True`` the record gets two proofs, Ed25519 and ML-DSA,
    and a signer with no ML-DSA key is refused. By default the Ed25519 key
    signs alone.
    """
    if not is_closed(descriptor, log_size):
        raise PacingError("the round has not closed yet")
    return base_credential(
        signer,
        CLOSURE_TYPE,
        {
            "id": state.round_id,
            "descriptor": descriptor_digest(descriptor),
            "logSize": strict_int(log_size),
            "committed": sorted(state.committed),
            "nonCommitters": state.non_committers,
            "unrevealed": state.unrevealed,
            **({"disqualified": state.disqualified} if state.disqualified else {}),
        },
        post_quantum=post_quantum,
    )


def evaluate_predicate(
    descriptor: Dict[str, Any], state: RoundState, *, threshold: Optional[float] = None
) -> Dict[str, Any]:
    """
    Evaluate the predicate the descriptor fixed before any value existed.

    In ordinal mode the revealed values are differences from the descriptor's
    reference, so ordering and gaps are established without levels.

    Equal values share a place. When several participants share the maximum,
    ``result`` is None and ``tied`` names all of them. An ordering lists equal
    values by name, with a gap of 0.0 between them, and ``tied`` holds one list
    of names for each shared place. ``tied`` is there only when values are
    equal. The order the reveals arrived in never matters.

    Every predicate uses one meaning of equal: two values are equal when they
    agree to 12 decimal places, so ``0.1 + 0.2`` and ``0.3`` are.
    """
    subject = subject_of(descriptor)
    predicate = str(subject.get("predicate"))
    values = dict(state.revealed)
    if not values:
        return {"predicate": predicate, "result": None, "participants": []}

    if predicate == PREDICATE_MAXIMUM:
        highest = max(values.values())
        leaders = sorted(name for name, value in values.items() if _place(value) == _place(highest))
        if len(leaders) > 1:
            return {"predicate": predicate, "result": None, "value": highest, "tied": leaders}
        return {"predicate": predicate, "result": leaders[0], "value": highest}
    if predicate == PREDICATE_ORDERING:
        order = sorted(values, key=lambda name: (-_place(values[name]), name))
        answer: Dict[str, Any] = {
            "predicate": predicate,
            "result": order,
            "gaps": _gaps(values, order),
        }
        places: Dict[float, List[str]] = {}
        for name in order:
            places.setdefault(_place(values[name]), []).append(name)
        tied = [names for names in places.values() if len(names) > 1]
        if tied:
            answer["tied"] = tied
        return answer
    if predicate == PREDICATE_THRESHOLD:
        if threshold is None:
            raise PacingError("threshold-crossing requires a threshold")
        line = _place(strict_float(threshold))
        crossed = sorted(name for name, value in values.items() if _place(value) >= line)
        return {"predicate": predicate, "result": crossed, "threshold": strict_float(threshold)}
    if predicate == PREDICATE_EQUALITY:
        distinct = set(_place(value) for value in values.values())
        return {"predicate": predicate, "result": len(distinct) == 1}
    raise PacingError(f"unknown predicate: {predicate!r}")


def _place(value: float) -> float:
    """What two values share when they count as equal: the value to 12 decimal places."""
    return round(value, 12)


def _gaps(values: Dict[str, float], order: Sequence[str]) -> List[float]:
    """Successive gaps down the ordering. Between equal values the gap is 0.0."""
    pairs = [(values[order[index]], values[order[index + 1]]) for index in range(len(order) - 1)]
    return [
        0.0 if _place(upper) == _place(lower) else float(upper - lower) for upper, lower in pairs
    ]


def absolute_from_ordinal(descriptor: Dict[str, Any], difference: float) -> float:
    """Recover an absolute value from an ordinal difference, given the reference."""
    reference = subject_of(descriptor).get("referenceValue")
    if reference is None:
        raise PacingError("descriptor carries no reference value")
    return strict_float(reference) + strict_float(difference)
