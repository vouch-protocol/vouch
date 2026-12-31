"""
Write test-vectors/pq-default/vector.json: post-quantum by default.

A new identity signs two proofs (eddsa-jcs-2022 and an ML-DSA proof), and a
verifier refuses a credential with the Ed25519 proof alone unless it opts
out. Each case is a credential, the issuer's keys the verifier pins (its
Ed25519 key, and its ML-DSA key when the case gives one), and the verdict
under the verifier's defaults and under the opt-out
(``requirePostQuantum: false``). A language replays each case through its
own verify call, with its own defaults, and must give the same verdict.

The verdict is ``{"valid": true}``, ``{"valid": false, "reason": ...}``, or
``{"error": ...}`` where the verifier raises (no ML-DSA key known for an
ML-DSA proof: ``missing_mldsa_key``). The Python verdict comes from
``vouch.verifier.Verifier.verify``, which raises there; the one-line
``vouch.verify`` refuses it instead.

ML-DSA signatures are randomized, so every run writes new keys and proofs,
and each run's output is an equally good vector. ``replay`` below is also
what tests/test_pq_default_vector.py runs.

    PYTHONPATH=. python test-vectors/pq-default/generate.py
"""

import copy
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from vouch import AgentIdentity  # noqa: E402
from vouch.crypto import data_integrity, data_integrity_hybrid, multikey  # noqa: E402
from vouch.verifier import MissingMLDSAKeyError, Verifier  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNED_AT = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
NOW = "2026-12-28T12:01:00Z"
COMPOSITE = "hybrid-eddsa-mldsa44-jcs-2026"


def replay(case: Dict[str, Any], opt_out: bool) -> Dict[str, Any]:
    """The verdict of the Python verifier for ``case``: its defaults, or the
    opt-out (``require_post_quantum=False``)."""
    keys = case["keys"]
    options: Dict[str, Any] = {
        "public_key": keys["ed25519"],
        "now": datetime.strptime(case["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc),
        "replay_store": False,
    }
    if keys.get("mldsa") is not None:
        options["mldsa_public_key"] = keys["mldsa"]
    if opt_out:
        options["require_post_quantum"] = False
    try:
        outcome = Verifier.verify(copy.deepcopy(case["credential"]), **options)
    except MissingMLDSAKeyError:
        return {"error": "missing_mldsa_key"}
    except ValueError as e:
        return {"error": str(e)}
    if outcome.valid:
        return {"valid": True}
    return {"valid": False, "reason": outcome.reason}


def _identity(suite: str = "mldsa44-jcs-2024") -> AgentIdentity:
    return AgentIdentity(persist=False, post_quantum_suite=suite)


def _sign(agent: AgentIdentity, resource: str, post_quantum: bool = True) -> Dict[str, Any]:
    return agent.signer.sign(
        {"action": "read", "target": "crm", "resource": resource},
        valid_from=SIGNED_AT,
        valid_seconds=3600,
        post_quantum=post_quantum,
    )


def _ed(agent: AgentIdentity) -> str:
    return agent.signer.get_public_key_multikey()


def _ml(agent: AgentIdentity) -> str:
    return multikey.encode_mldsa_public(agent._keypair.mldsa_keypair()[0])


def _z(agent: AgentIdentity) -> str:
    """The ML-DSA-44 key in the retired base58btc spelling."""
    raw = agent._keypair.mldsa_keypair()[0]
    return "z" + multikey._b58encode(bytes([0x90, 0x24]) + raw)


def _flip(text: str, at: int = 40) -> str:
    return text[:at] + ("A" if text[at] != "A" else "B") + text[at + 1 :]


def _tamper_ed25519(proof_value: str) -> str:
    """The Ed25519 proofValue with the lowest bit of S flipped. S stays below
    the group order and R is untouched, so the signature is well formed and
    fails only because it does not verify: the same reason on every run."""
    sig = bytearray(multikey._b58decode(proof_value[1:]))
    sig[32] ^= 1
    return "z" + multikey._b58encode(bytes(sig))


class _SignedAt(datetime):
    """A clock that reads SIGNED_AT, so every proof's `created` is the
    vector's own signing time and never later than its `now`."""

    @classmethod
    def now(cls, tz: Any = None) -> "datetime":  # type: ignore[override]
        return SIGNED_AT if tz is None else SIGNED_AT.astimezone(tz)


def _legacy_ml_member(
    agent: AgentIdentity, credential: Dict[str, Any], suite: str, legacy_input: bool
) -> Dict[str, Any]:
    """An ML-DSA-44 proof of ``agent`` over ``credential`` labelled ``suite``,
    signed over the W3C signing input or the pre-alignment one."""
    from vouch import _core

    base = {k: v for k, v in credential.items() if k != "proof"}
    member = {
        "type": "DataIntegrityProof",
        "cryptosuite": suite,
        "created": "2026-12-28T12:00:00Z",
        "verificationMethod": credential["proof"][1]["verificationMethod"],
        "proofPurpose": "assertionMethod",
    }
    if legacy_input:
        message = data_integrity.legacy_proof_digest(base, member)
    else:
        message = data_integrity.hash_data(base, member)
    secret = agent._keypair.mldsa_keypair()[1]
    sig = bytes(_core.mldsa_sign_proof(bytes(secret), message))
    member["proofValue"] = "u" + data_integrity_hybrid._b64u_encode(sig)
    return member


def _case(
    name: str, about: str, credential: Any, agent: AgentIdentity, mldsa: Optional[str]
) -> Dict[str, Any]:
    case = {
        "name": name,
        "about": about,
        "now": NOW,
        "issuer": agent.did,
        "keys": {"ed25519": _ed(agent), "mldsa": mldsa},
        "credential": credential,
    }
    case["expect"] = {"default": replay(case, False), "optOut": replay(case, True)}
    return case


def cases() -> list:
    a, b, c = _identity(), _identity(), _identity("mldsa65-jcs-2024")
    good = _sign(a, "customers/1")
    other = _sign(a, "customers/2")
    ed_only = _sign(a, "customers/3", post_quantum=False)
    ed_proof, ml_proof = good["proof"]
    out = []

    def add(name: str, about: str, credential: Any, mldsa: Optional[str], who: Any = a) -> None:
        out.append(_case(name, about, credential, who, mldsa))

    add(
        "ml-dsa-proof-stripped",
        "the ML-DSA proof is cut from the set; the issuer's ML-DSA key is pinned",
        dict(good, proof=[ed_proof]),
        _ml(a),
    )
    add(
        "ml-dsa-proof-stripped-to-one-object",
        "the set is cut down to its Ed25519 proof, as one object",
        dict(good, proof=ed_proof),
        _ml(a),
    )
    add(
        "ed25519-proof-stripped",
        "only the ML-DSA proof is left, in an array",
        dict(good, proof=[ml_proof]),
        _ml(a),
    )
    add(
        "ed25519-proof-stripped-to-one-object",
        "only the ML-DSA proof is left, as one object",
        dict(good, proof=ml_proof),
        _ml(a),
    )
    add(
        "ml-dsa-proof-swapped",
        "the ML-DSA proof comes from another credential of the same issuer",
        dict(good, proof=[ed_proof, other["proof"][1]]),
        _ml(a),
    )
    add(
        "ed25519-proof-swapped",
        "the Ed25519 proof comes from another credential of the same issuer",
        dict(good, proof=[other["proof"][0], ml_proof]),
        _ml(a),
    )
    add("wrong-ml-dsa-key", "another identity's ML-DSA key is pinned", good, _ml(b))
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "customers/9"
    add("tampered-document", "one field of the signed document changed", tampered, _ml(a))
    tampered = copy.deepcopy(good)
    tampered["proof"][0]["proofValue"] = _tamper_ed25519(ed_proof["proofValue"])
    add(
        "tampered-ed25519-proof",
        "one bit of the Ed25519 signature's S changed (still well formed)",
        tampered,
        _ml(a),
    )
    add(
        "legacy-suite-id",
        "the ML-DSA proof is labelled with the pre-alignment mldsa44-jcs-2026",
        dict(good, proof=[ed_proof, _legacy_ml_member(a, good, "mldsa44-jcs-2026", False)]),
        _ml(a),
    )
    add(
        "legacy-signing-input",
        "the ML-DSA proof is signed over the pre-alignment signing input",
        dict(good, proof=[ed_proof, _legacy_ml_member(a, good, "mldsa44-jcs-2024", True)]),
        _ml(a),
    )
    tampered = copy.deepcopy(good)
    tampered["proof"][1]["proofValue"] = _flip(ml_proof["proofValue"])
    add("tampered-ml-dsa-proof", "one character of the ML-DSA proofValue changed", tampered, _ml(a))
    composite = copy.deepcopy(good)
    composite["proof"][1]["cryptosuite"] = COMPOSITE
    add(
        "composite-suite-in-set",
        "the ML-DSA proof is labelled with the old composite suite",
        composite,
        _ml(a),
    )
    add(
        "composite-suite-alone",
        "one proof labelled with the old composite suite",
        dict(good, proof=dict(ed_proof, cryptosuite=COMPOSITE)),
        None,
    )
    add(
        "ed25519-only-no-ml-dsa-key",
        "the Ed25519 proof alone, and no ML-DSA key known: the opt-out accepts it",
        ed_only,
        None,
    )
    add(
        "ed25519-only-ml-dsa-key-known",
        "the Ed25519 proof alone, and the issuer's ML-DSA key is pinned: a known key needs its proof",
        ed_only,
        _ml(a),
    )
    add("good-proof-set", "Ed25519 and ML-DSA-44 proofs, both keys pinned", good, _ml(a))
    add(
        "proof-set-no-ml-dsa-key",
        "a good proof set, but the verifier knows no ML-DSA key for it",
        good,
        None,
    )
    good65 = _sign(c, "customers/1")
    add("good-ml-dsa-65", "Ed25519 and ML-DSA-65 proofs, both keys pinned", good65, _ml(c), c)
    relabelled = copy.deepcopy(good)
    relabelled["proof"][1]["cryptosuite"] = "mldsa65-jcs-2024"
    add(
        "level-mismatch-65-suite-44-key",
        "an ML-DSA-44 proof labelled mldsa65-jcs-2024",
        relabelled,
        _ml(a),
    )
    relabelled = copy.deepcopy(good65)
    relabelled["proof"][1]["cryptosuite"] = "mldsa44-jcs-2024"
    add(
        "level-mismatch-44-suite-65-key",
        "an ML-DSA-65 proof labelled mldsa44-jcs-2024",
        relabelled,
        _ml(c),
        c,
    )
    add(
        "ml-dsa-87-suite",
        "the ML-DSA proof labelled mldsa87-jcs-2024, which is off",
        _relabel(good, "mldsa87-jcs-2024"),
        _ml(a),
    )
    add(
        "z-ml-dsa-key",
        "the issuer's ML-DSA key pinned in the retired base58btc spelling",
        good,
        _z(a),
    )
    return out


def _relabel(credential: Dict[str, Any], suite: str) -> Dict[str, Any]:
    out = copy.deepcopy(credential)
    out["proof"][1]["cryptosuite"] = suite
    return out


def _cases_signed_at() -> list:
    """cases(), with every proof created at SIGNED_AT."""
    from vouch import timefmt

    real_now = timefmt.resolve_now

    def signed_at_now(now: Any = None, name: str = "now") -> datetime:
        return SIGNED_AT if now is None else real_now(now, name)

    clocks = (data_integrity, data_integrity_hybrid)
    saved = [m.datetime for m in clocks]
    for m in clocks:
        m.datetime = _SignedAt  # type: ignore[misc]
    timefmt.resolve_now = signed_at_now  # type: ignore[assignment]
    try:
        return cases()
    finally:
        timefmt.resolve_now = real_now  # type: ignore[assignment]
        for m, real in zip(clocks, saved):
            m.datetime = real  # type: ignore[misc]


def main() -> None:
    vector = {
        "description": (
            "Post-quantum by default (Vouch Protocol 5.0). Each case is a credential, the "
            "issuer's keys a verifier pins (`keys.ed25519`, and `keys.mldsa` when given, a "
            "Multikey), the verifier's clock (`now`), and its verdict under the defaults "
            "(`expect.default`) and with requirePostQuantum false (`expect.optOut`). A verdict "
            'is {"valid": true}, {"valid": false, "reason": ...}, or {"error": ...} where the '
            "verifier raises. Generated by test-vectors/pq-default/generate.py from the Python "
            "reference; ML-DSA signatures are randomized, so each run writes new values."
        ),
        "version": "1.0",
        "cases": _cases_signed_at(),
    }
    path = os.path.join(HERE, "vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {path}: {len(vector['cases'])} cases")


if __name__ == "__main__":
    main()
