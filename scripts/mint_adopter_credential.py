#!/usr/bin/env python3
"""Mint a "Vouch Verified Integration" credential for an adopter.

The Adopter Authority (a delegated key, see bootstrap_adopter_authority.py)
signs a Verifiable Credential attesting that an independent system integrates
a part of Vouch Protocol against the published schema. The credential traces
back to the root authority through the attached delegation.

The issuer keys are read from the environment:
  VOUCH_ADOPTER_PRIVATE_KEY   Ed25519 private key JWK (JSON string)
  VOUCH_ADOPTER_MLDSA_SECRET  base64 of the issuer's ML-DSA-44 secret key.
                              Needed once the issuer's DID document lists
                              #key-2: the certificate then carries both proofs.

The issuer DID is the one the --parent grant names as its delegatee, and
did:web:vouch-protocol.org:adopters with no grant.

Example:
  export VOUCH_ADOPTER_PRIVATE_KEY='{"kty":"OKP","crv":"Ed25519",...}'
  python scripts/mint_adopter_credential.py \\
      --slug invinoveritas --name invinoveritas --by babyblueviper1 \\
      --focus "Outcome Evidence and the AccountabilityRecord" \\
      --live-surface https://api.babyblueviper.com/.well-known/agent-handshake \\
      --parent adopters/delegation.json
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

# An integration record attests a fact at a point in time. Like the contributor
# badge it does not meaningfully expire; revocation, not expiry, retires it.
DEFAULT_VALID_DAYS = 365 * 100
# A name inside signed grants and badges, so it stays on .com.
ADOPTER_RESOURCE = "https://vouch-protocol.com/adopters"
KIND = "adopters"
MLDSA_SECRET_ENV = "VOUCH_ADOPTER_MLDSA_SECRET"
# Where the issuer's DID document is read from (a test points it elsewhere).
REPO = checks.REPO_ROOT


def mint_credential(
    slug: str,
    name: str,
    by: str,
    focus: str,
    live_surface: str,
    discussion: str,
    private_key: str,
    did: str,
    valid_days: int = DEFAULT_VALID_DAYS,
    parent_credential: dict | list | None = None,
    mldsa_keypair: tuple | None = None,
) -> dict:
    """Return a signed Vouch Credential attesting a reference integration.

    With the issuer's ML-DSA-44 `mldsa_keypair` (public, secret) it carries
    both proofs; without it, the Ed25519 proof alone.
    """
    signer = Signer(private_key=private_key, did=did, mldsa_keypair=mldsa_keypair)
    intent = {
        "action": "attest",
        "target": f"adopter:{slug}",
        # resource binds the record beneath the adopter namespace so the
        # delegation's non-expansion rule holds.
        "resource": f"{ADOPTER_RESOURCE}/{slug}",
        "role": "reference-integration",
        "name": name,
        "integrates": focus,
    }
    if by:
        intent["by"] = by
    if live_surface:
        intent["liveSurface"] = live_surface
    if discussion:
        intent["discussion"] = discussion
    return signer.sign(
        intent=intent,
        valid_seconds=valid_days * 86400,
        parent_credential=parent_credential,
        post_quantum=mldsa_keypair is not None,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mint a Vouch Verified Integration credential")
    parser.add_argument("--slug", required=True, help="URL slug under /i/<slug>/")
    parser.add_argument("--name", required=True, help="Display name of the integration")
    parser.add_argument("--by", default="", help="Author handle or organization")
    parser.add_argument("--focus", required=True, help="What part of Vouch it integrates")
    parser.add_argument("--live-surface", default="", help="URL a verifier can check")
    parser.add_argument("--discussion", default="", help="Discussion or PR URL")
    parser.add_argument("--out", default="-", help="Output file, or - for stdout")
    parser.add_argument(
        "--parent",
        default="",
        help="Path to the root delegation credential (adopters/delegation.json), or to a grant chain file (a JSON list, root first).",
    )
    args = parser.parse_args(argv)

    private_key = os.getenv("VOUCH_ADOPTER_PRIVATE_KEY")
    if not private_key:
        print("VOUCH_ADOPTER_PRIVATE_KEY must be set to mint a credential.", file=sys.stderr)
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
        return 2

    credential = mint_credential(
        slug=args.slug,
        name=args.name,
        by=args.by,
        focus=args.focus,
        live_surface=args.live_surface,
        discussion=args.discussion,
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
        print(f"Wrote credential for {args.name} to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
