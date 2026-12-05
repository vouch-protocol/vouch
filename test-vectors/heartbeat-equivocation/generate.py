"""
Generate the shared heartbeat equivocation vector.

Python is the source of truth. The Rust core (and WASM), the TypeScript SDK
and the Go sidecar MUST give the expected verdict (and reason) of
`verify_equivocation_proof(proof, public_key)` for every case:

  - an equivocation is two openings (heartbeats that carry `predecessor`)
    signed by the agent's key for assertionMethod, naming the same
    predecessor, in two different sessions;
  - two heartbeats of one session never are: the next interval, a copy that
    differs only in audience, and a re-dated resend are all refused;
  - two openings that both name "genesis" never are either
    (`proof_genesis_openings`): an honest agent that starts again without
    its lineage file sends those.

`applies_cases`: `proof_applies_to(proofs, did, public_key)` skips proofs for
other DIDs first and checks at most 16 proofs that name `did`, wherever they
sit in the list. `expected_index` is the index of the proof it returns, or
null.

Every heartbeat is built from fixed values and signed with a fixed key, so
the vector is byte-for-byte reproducible.

Run from the repo root:  python test-vectors/heartbeat-equivocation/generate.py
"""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import multikey
from vouch.heartbeat.session import HeartbeatRequest
from vouch.heartbeat.lineage import (
    MAX_PROOFS_CHECKED,
    build_equivocation_proof,
    proof_applies_to,
    verify_equivocation_proof,
)

# Fixed seeds (test material only, never for production).
SEED = bytes([0] * 31 + [7])
OTHER_SEED = bytes([0] * 31 + [8])
T = datetime(2026, 12, 3, 6, 0, 0, tzinfo=timezone.utc)
ROOT = "uEiA" + "A" * 43
COMMIT_A = "u" + "A" * 42 + "Q"
COMMIT_B = "u" + "B" * 42 + "Q"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class _Key:
    def __init__(self, seed: bytes, did: str) -> None:
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(seed)
        self.did = did

    def verification_method_id(self) -> str:
        from vouch.crypto.data_integrity import signer_verification_method

        return signer_verification_method(self.did)


def _did(seed: bytes) -> str:
    pub = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return "did:key:" + multikey.encode_ed25519_public(pub)


def _beat(
    signer,
    *,
    session,
    interval=0,
    predecessor=None,
    commit=COMMIT_A,
    audience=None,
    seconds=0,
    subject=None,
):
    request = HeartbeatRequest(
        subject_did=subject or signer.did,
        session_id=session,
        interval_index=interval,
        issued_at=T.replace(second=seconds),
        action_merkle_root=ROOT,
        canary_commitment=commit,
        behavioral_digest={"apiCalls": 0, "tokensConsumed": 0},
        action_leaf_hashes=[],
        audience=audience,
        predecessor=predecessor,
    )
    request.sign(signer)
    return request.to_dict()


def main() -> None:
    did = _did(SEED)
    other_did = _did(OTHER_SEED)
    agent = _Key(SEED, did)
    other = _Key(OTHER_SEED, did)  # another key that signs for the same DID
    prev = {"session": "urn:uuid:00000000-0000-4000-8000-000000000001"}
    s1 = "urn:uuid:00000000-0000-4000-8000-00000000000a"
    s2 = "urn:uuid:00000000-0000-4000-8000-00000000000b"

    first = _beat(agent, session=s1, predecessor=prev)
    specs = [
        (
            "two_sessions_after_one_session",
            first,
            _beat(agent, session=s2, predecessor=prev, commit=COMMIT_B),
        ),
        (
            "two_sessions_after_genesis",
            _beat(agent, session=s1, predecessor="genesis"),
            _beat(agent, session=s2, predecessor="genesis", commit=COMMIT_B),
        ),
        (
            "same_session_next_interval",
            first,
            _beat(agent, session=s1, interval=1, predecessor=prev, commit=COMMIT_B, seconds=59),
        ),
        (
            "same_session_audience_only",
            first,
            _beat(agent, session=s1, predecessor=prev, audience="did:web:validator.example"),
        ),
        (
            "same_session_redated_resend",
            first,
            _beat(agent, session=s1, predecessor=prev, seconds=5),
        ),
        (
            "signed_by_another_key",
            first,
            _beat(other, session=s2, predecessor=prev, commit=COMMIT_B),
        ),
        (
            "different_predecessors",
            first,
            _beat(agent, session=s2, predecessor={"session": "urn:uuid:other"}, commit=COMMIT_B),
        ),
        ("not_an_opening", first, _beat(agent, session=s2, commit=COMMIT_B)),
        (
            "another_subject",
            first,
            _beat(_Key(OTHER_SEED, other_did), session=s2, predecessor=prev, commit=COMMIT_B),
        ),
    ]
    cases = []
    for name, h1, h2 in specs:
        proof = build_equivocation_proof(did, h1, h2)
        ok, reason = verify_equivocation_proof(proof, did)
        cases.append(
            {"name": name, "proof": proof, "expected_valid": ok, "expected_reason": reason}
        )
    assert [c["expected_valid"] for c in cases] == [True, False] + [False] * 7, cases
    assert cases[1]["expected_reason"] == "proof_genesis_openings"

    good = cases[0]["proof"]
    bad = cases[2]["proof"]  # names the agent, does not hold
    foreign = dict(good, agent=other_did)  # another DID: skipped, never counted
    applies_specs = [
        ("seventeenth_after_sixteen_for_other_dids", [foreign] * 16 + [good]),
        ("first_valid_among_bad_ones", [bad] * 3 + [good]),
        (
            "seventeenth_for_the_did_is_past_the_cap",
            [bad] * MAX_PROOFS_CHECKED + [good],
        ),
        ("only_other_dids", [foreign] * 20),
    ]
    applies_cases = []
    for name, proofs in applies_specs:
        found = proof_applies_to(proofs, did, did)
        index = None
        if found is not None:
            index = next(i for i, p in enumerate(proofs) if p is found)
        applies_cases.append({"name": name, "proofs": proofs, "expected_index": index})
    assert [c["expected_index"] for c in applies_cases] == [16, 3, None, None], applies_cases

    pub = (
        Ed25519PrivateKey.from_private_bytes(SEED)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    vector = {
        "description": (
            "Shared heartbeat equivocation vector. For every case, "
            "verify_equivocation_proof(proof, public_key) must give expected_valid "
            "(and expected_reason). Only two openings naming the same predecessor in "
            "different sessions, both signed by the agent's key, are a proof; two "
            "openings that both name genesis are not (proof_genesis_openings). "
            "applies_cases: proof_applies_to(proofs, agent_did, public_key) skips proofs "
            "for other DIDs first, checks at most max_proofs_checked proofs naming the "
            "DID, and returns the proof at expected_index (null: none)."
        ),
        "agent_did": did,
        "ed25519": {"seed_b64": _b64(SEED), "public_key_b64": _b64(pub)},
        "cases": cases,
        "max_proofs_checked": MAX_PROOFS_CHECKED,
        "applies_cases": applies_cases,
    }
    out = Path(__file__).resolve().parent / "vector.json"
    out.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
