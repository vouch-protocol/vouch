#!/usr/bin/env python3
"""Sign the root -> contributor delegation credential. Run ONCE, locally.

This is signed with the ROOT identity (did:web:vouch-protocol.com), whose
private key is held offline and never goes into CI. The output, delegation.json,
is a PUBLIC artifact (signatures and DIDs only, no private key), so it is safe
to commit. The contributor issuer then attaches it to every badge, so each
badge traces back to the root authority without the root key ever touching CI.

Set the ROOT identity in the environment before running:
  $env:VOUCH_DID = "did:web:vouch-protocol.com"
  $env:VOUCH_KEY = '<root private-key JWK JSON>'
  python scripts/mint_delegation.py

Post-quantum mode signs the delegation with a proof set (Ed25519 and
ML-DSA-44), so it keeps verifying once the root's DID document lists an
ML-DSA-44 key under assertionMethod:

  python scripts/mint_delegation.py --post-quantum --mldsa44-secret-out root-mldsa44.key

The root's ML-DSA-44 secret key is read from VOUCH_MLDSA44_SECRET_KEY (base64)
when it is set. Otherwise a new ML-DSA-44 key pair is made and its secret is
saved, readable only by you, to the file named by --mldsa44-secret-out (keep it
offline, next to the root's Ed25519 key). Either way the script prints the
public Multikey and the exact entry to publish in the root's did.json as #key-2.

Then commit the resulting delegation.json (e.g. to contributors/delegation.json).

To re-mint all three root grants (contributor, adopter, conformance) and
re-sign the root status list in one checked run, use
scripts/remint_root_grants.py instead.
"""

import argparse
import base64
import binascii
import json
import os
import sys
from typing import Any, Dict, Optional, Sequence, Tuple

from vouch import Signer

# The issuer being authorized, and the resource the authority is scoped to.
CONTRIBUTOR_DID = "did:web:vouch-protocol.com:contributors"
REPO_RESOURCE = "https://github.com/vouch-protocol/vouch"
# Delegations are an operational authority, so they rotate. Ten years is a
# generous window; re-run this script to refresh before it lapses.
VALID_SECONDS = 10 * 365 * 86400
MLDSA44_SECRET_ENV = "VOUCH_MLDSA44_SECRET_KEY"
MLDSA44_KEY_ID = "#key-2"

# The grant covers what the contributor issuer signs: "attest" badges under
# the repository, and nothing more (no workflow delegates further). It names no
# target, because a dimension the root leaves out is unconstrained: each
# badge's own target (github:<handle>) narrows it.
INTENT = {
    "action": ["attest"],
    "resource": REPO_RESOURCE,
    "role": "verified-contributor-issuer",
    # The grant names who it authorizes, so the contributor issuer can sign
    # under it and verifiers can follow the chain back to the root.
    "delegatee": CONTRIBUTOR_DID,
}


def _save_secret(path: str, secret: bytes) -> None:
    """Write the secret to a new file only its owner can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(secret).decode("ascii") + "\n")
    os.chmod(path, 0o600)


def mldsa44_keys(secret_out: Optional[str]) -> Tuple[bytes, bytes, bool]:
    """(public, secret, made_new): the root's ML-DSA-44 key pair, read from
    VOUCH_MLDSA44_SECRET_KEY, or made fresh and saved to ``secret_out``.

    Raises:
      ValueError: the saved secret is not an ML-DSA-44 secret key, or a new key
        is needed and no file was named for it (or the file already exists).
    """
    from vouch.crypto.data_integrity_hybrid import generate_mldsa44_keypair
    from vouch.crypto.mldsa_check import mldsa44_public_from_secret

    encoded = os.getenv(MLDSA44_SECRET_ENV)
    if encoded:
        try:
            secret = base64.b64decode(encoded.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(f"{MLDSA44_SECRET_ENV} is not base64") from None
        public = mldsa44_public_from_secret(secret)
        if public is None:
            raise ValueError(f"{MLDSA44_SECRET_ENV} is not an ML-DSA-44 secret key")
        return public, secret, False
    if not secret_out:
        raise ValueError(
            f"Set {MLDSA44_SECRET_ENV}, or name a file for a new key with --mldsa44-secret-out"
        )
    if os.path.exists(secret_out):
        raise ValueError(f"{secret_out} already exists; it is never overwritten")
    public, secret = generate_mldsa44_keypair()
    _save_secret(secret_out, secret)
    return public, secret, True


def did_json_entry(did: str, public: bytes) -> Dict[str, Any]:
    """The verification method to publish, and its assertionMethod reference."""
    from vouch.crypto import multikey

    vm_id = did + MLDSA44_KEY_ID
    return {
        "verificationMethod": {
            "id": vm_id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey.encode_mldsa44_public(public),
        },
        "assertionMethod": vm_id,
    }


def mint(signer: Signer, post_quantum: bool) -> Dict[str, Any]:
    if post_quantum:
        return signer.sign_post_quantum(intent=dict(INTENT), valid_seconds=VALID_SECONDS)
    return signer.sign(intent=dict(INTENT), valid_seconds=VALID_SECONDS)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sign the root -> contributor delegation.")
    parser.add_argument(
        "--post-quantum",
        action="store_true",
        help="sign with a proof set (Ed25519 and ML-DSA-44)",
    )
    parser.add_argument(
        "--mldsa44-secret-out",
        metavar="FILE",
        help=f"where to save a new ML-DSA-44 secret key when {MLDSA44_SECRET_ENV} is not set",
    )
    parser.add_argument("--out", default="delegation.json", help="output file")
    args = parser.parse_args(argv)

    private_key = os.getenv("VOUCH_KEY")
    did = os.getenv("VOUCH_DID")
    if not private_key or not did:
        print("Set VOUCH_KEY and VOUCH_DID to the ROOT identity.", file=sys.stderr)
        return 1

    if args.post_quantum:
        try:
            public, secret, made_new = mldsa44_keys(args.mldsa44_secret_out)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        signer = Signer(private_key=private_key, did=did, mldsa44_keypair=(public, secret))
        entry = did_json_entry(did, public)
        if made_new:
            print(f"Made a new ML-DSA-44 key; its secret is in {args.mldsa44_secret_out} (0600).")
        print("Publish in the root's did.json (both lists):")
        print(json.dumps(entry, indent=2))
    else:
        signer = Signer(private_key=private_key, did=did)

    delegation = mint(signer, args.post_quantum)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(delegation, handle, indent=2)
    print(f"Wrote {args.out} (safe to commit, e.g. contributors/delegation.json)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
