"""
Build the v1.6.x composite proof, for refusal tests and refusal vectors only.

The composite proof is one proof object with the cryptosuite
`hybrid-eddsa-mldsa44-jcs-2026`, whose proofValue is "z" plus the base58btc
encoding of an Ed25519 signature followed by an ML-DSA-44 signature, both
over the pre-alignment 32-byte digest. Every verifier refuses it as of 4.0,
and no SDK builds it. Tests and vector generators still need a composite
credential whose two signatures are valid, to show that it is refused for its
cryptosuite and not for a bad signature. This file makes one.

It is not part of any package. Load it by path:

    spec = importlib.util.spec_from_file_location("composite", <this file>)
"""

from datetime import datetime, timezone
from typing import Any, Dict, Optional

COMPOSITE_CRYPTOSUITE = "hybrid-eddsa-mldsa44-jcs-2026"
REFUSAL_REASON = "a proof uses an unsupported cryptosuite"


def build_composite_proof(
    credential: Dict[str, Any],
    *,
    ed25519_private_key: Any,
    mldsa_secret_key: bytes,
    verification_method: str,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> Dict[str, Any]:
    """A composite proof for `credential` with two valid signatures."""
    from vouch import _core
    from vouch.crypto import data_integrity
    from vouch.crypto.multikey import _b58encode

    moment = (created or datetime.now(timezone.utc)).astimezone(timezone.utc)
    proof: Dict[str, Any] = {
        "type": "DataIntegrityProof",
        "cryptosuite": COMPOSITE_CRYPTOSUITE,
        "created": "%04d-%02d-%02dT%02d:%02d:%02dZ" % moment.timetuple()[:6],
        "verificationMethod": verification_method,
        "proofPurpose": proof_purpose,
    }
    digest = data_integrity.legacy_proof_digest(credential, proof)
    combined = ed25519_private_key.sign(digest) + bytes(
        _core.mldsa_sign_proof(bytes(mldsa_secret_key), digest)
    )
    proof["proofValue"] = "z" + _b58encode(combined)
    return proof
