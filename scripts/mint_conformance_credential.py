#!/usr/bin/env python3
"""Mint a "Vouch Verified Conformant" credential for an implementation.

This dogfoods the protocol: the project signs a Verifiable Credential attesting
that an implementation passed the Vouch conformance test at a given level (the
core profile), or passed the robotics profile. It mirrors
scripts/mint_contributor_credential.py. Designed to run in CI (see
.github/workflows/verified-conformance.yml) but is also runnable locally.

The conformance issuer keys are read from the environment:
  VOUCH_CONFORMANCE_PRIVATE_KEY   Ed25519 private key JWK (JSON string)
  VOUCH_CONFORMANCE_MLDSA_SECRET  base64 of the ML-DSA-44 secret key

The issuer's DID document lists an ML-DSA-44 key at #key-2, so a badge carries
a proof set: an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof. The public
key is worked out from the secret and must be the one the document lists.
Without the secret the script refuses to mint.

The issuer DID is the one the --parent grant names as its delegatee, and
did:web:vouch-protocol.org:conformance with no grant.

Example:
  export VOUCH_CONFORMANCE_PRIVATE_KEY='{"kty":"OKP","crv":"Ed25519",...}'
  python scripts/mint_conformance_credential.py \\
      --subject vouch-protocol/vouch --commit abc1234 \\
      --profile core --level L2 \\
      --parent conformance/delegation.json --out credential.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import verify_root_chain as checks  # noqa: E402
from vouch import Signer  # noqa: E402

KIND = "conformance"
MLDSA_SECRET_ENV = "VOUCH_CONFORMANCE_MLDSA_SECRET"
# Where the issuer's DID document is read from (a test points it elsewhere).
REPO = checks.REPO_ROOT

# A conformance pass is for a specific version, re-test on new releases. One year
# keeps a stale pass from lingering; the verifier requires a validUntil.
DEFAULT_VALID_DAYS = 365


def mint_credential(
    subject: str,
    profile: str,
    level: str,
    commit: str,
    transcript_hash: str,
    private_key: str,
    did: str,
    valid_days: int = DEFAULT_VALID_DAYS,
    parent_credential: dict | list | None = None,
    mldsa_keypair: tuple | None = None,
) -> dict:
    """Return a signed Vouch Credential attesting a conformance pass.

    If `parent_credential` (the root -> conformance delegation) is provided, it
    is attached so the badge traces back to the project root authority. With
    the issuer's ML-DSA-44 `mldsa_keypair` (public, secret) the badge carries
    both proofs; without it, the Ed25519 proof alone.
    """
    signer = Signer(private_key=private_key, did=did, mldsa_keypair=mldsa_keypair)
    role = "robotics-conformant" if profile == "robotics" else f"conformant-{level}"
    target = f"github:{subject}@{commit}" if commit else f"github:{subject}"
    intent = {
        "action": "attest",
        "target": target,
        # resource is required by the credential model; bind it to the repo.
        "resource": f"https://github.com/{subject}",
        "role": role,
        "profile": profile,  # "core" or "robotics"
        "level": level,  # "L1"/"L2"/"L3" for core, "" for robotics
        "repository": subject,
        "commit": commit,
        "transcriptHash": transcript_hash,
    }
    return signer.sign(
        intent=intent,
        valid_seconds=valid_days * 86400,
        parent_credential=parent_credential,
        post_quantum=mldsa_keypair is not None,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mint a Vouch Verified Conformant credential",
    )
    parser.add_argument("--subject", required=True, help="owner/repo of the implementation")
    parser.add_argument(
        "--profile",
        default="core",
        choices=["core", "robotics"],
        help="Conformance profile (default: core)",
    )
    parser.add_argument("--level", default="", help="L1, L2, or L3 (core profile only)")
    parser.add_argument("--commit", default="", help="Commit SHA the run was bound to")
    parser.add_argument("--transcript-hash", default="", help="Hash of the challenge transcript")
    parser.add_argument("--out", default="-", help="Output file, or - for stdout")
    parser.add_argument(
        "--parent",
        default="",
        help="Path to the root delegation credential (conformance/delegation.json), or to a grant chain file (a JSON list, root first). Optional.",
    )
    args = parser.parse_args(argv)

    private_key = os.getenv("VOUCH_CONFORMANCE_PRIVATE_KEY")
    if not private_key:
        print("VOUCH_CONFORMANCE_PRIVATE_KEY must be set to mint a credential.", file=sys.stderr)
        return 1
    if args.profile == "core" and args.level not in ("L1", "L2", "L3"):
        print("The core profile requires --level L1, L2, or L3.", file=sys.stderr)
        return 1

    parent_credential = None
    if args.parent and os.path.exists(args.parent):
        with open(args.parent, encoding="utf-8") as handle:
            parent_credential = json.load(handle)
    try:
        did = checks.badge_issuer(parent_credential, KIND)
        mldsa_keypair = checks.issuer_mldsa(did, MLDSA_SECRET_ENV, REPO)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    credential = mint_credential(
        subject=args.subject,
        profile=args.profile,
        level=args.level,
        commit=args.commit,
        transcript_hash=args.transcript_hash,
        private_key=private_key,
        did=did,
        parent_credential=parent_credential,
        mldsa_keypair=mldsa_keypair,
    )

    text = json.dumps(credential, indent=2)
    if args.out == "-":
        print(text)
    else:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        label = "robotics" if args.profile == "robotics" else args.level
        proof = credential.get("proof", {})
        proofs = proof if isinstance(proof, list) else [proof]
        suite = " + ".join(str(p.get("cryptosuite", "")) for p in proofs if isinstance(p, dict))
        print(
            f"Wrote {label} conformance credential ({suite}) for {args.subject} to {args.out}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
