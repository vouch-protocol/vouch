"""What the contributor and adopter certificate pages show about a badge's
signatures and its issuer. Standard library only: the publish jobs run the
render scripts with `python3 -I` and no vouch package."""

from __future__ import annotations

from typing import Any, List, Tuple

# What each cryptosuite signs with, in words for the page.
SUITE_WORDS = {
    "eddsa-jcs-2022": "Ed25519 over RFC 8785 JCS",
    "mldsa44-jcs-2024": "ML-DSA-44 over RFC 8785 JCS",
}


def did_web_to_url(did: str) -> str:
    """Where a did:web resolver fetches the DID document of ``did``: the
    plain did:web rule for a host with an optional path.

    Raises:
      ValueError: ``did`` is not a did:web.
    """
    if not isinstance(did, str) or not did.startswith("did:web:"):
        raise ValueError(f"{did!r} is not a did:web")
    host, *parts = did[len("did:web:") :].split(":")
    return f"https://{host}/{'/'.join(parts) if parts else '.well-known'}/did.json"


def signatures(credential: Any) -> List[Tuple[str, str]]:
    """(cryptosuite, proofValue) for each proof on ``credential``, in order.
    A badge with both signatures carries a list of proofs; an older one a
    single proof object."""
    proof = credential.get("proof") if isinstance(credential, dict) else None
    proofs = proof if isinstance(proof, list) else [proof]
    return [
        (str(p.get("cryptosuite", "")), str(p.get("proofValue", "")))
        for p in proofs
        if isinstance(p, dict)
    ]
