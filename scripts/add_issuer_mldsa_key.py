#!/usr/bin/env python3
"""Give the badge issuers their post-quantum keys, so their badges carry both
signatures.

Run once, from the repository root:

  python scripts/add_issuer_mldsa_key.py --secret-dir ~/vouch-issuer-keys

For each of the contributor and adopter issuers (or only the one you name,
for example `python scripts/add_issuer_mldsa_key.py adopters --secret-dir DIR`)
it does three things:

1. Makes a new ML-DSA-44 key pair.
2. Lists the public key at #key-2 of the issuer's .org DID document
   (website/public/<issuer>/did.json), under verificationMethod and
   assertionMethod, written in base64url ("u"), the form verifiers read.
   The .com twin is left as it is: the badges signed under it carry the
   Ed25519 proof alone.
3. Saves the secret, base64, to <issuer>-mldsa.key in the folder you name,
   readable only by you (0600). A folder that does not exist yet is made,
   open only to you (0700); one that exists keeps its mode.

Then it prints the lines that store each secret as the repository secret the
badge workflow reads. The secrets and the keys can be stored in either order:
a badge workflow uses the secret only once the key is listed.

It refuses when a document already lists #key-2, or when a secret file is
already there, before it writes anything, so a key is never replaced by
accident. The secret is never printed.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import tempfile
from typing import Optional, Sequence

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import verify_root_chain as checks  # noqa: E402

# The repository secret each badge workflow reads the ML-DSA-44 secret from.
SECRET_NAMES = {
    "contributors": "VOUCH_CONTRIBUTOR_MLDSA_SECRET",
    "adopters": "VOUCH_ADOPTER_MLDSA_SECRET",
}
MULTIKEY_CONTEXT = "https://w3id.org/security/multikey/v1"


def add_key(document: dict, did: str, public: bytes) -> dict:
    """The document with ``public`` listed at #key-2.

    Raises:
      ValueError: the document is not ``did``'s, or already lists #key-2.
    """
    from vouch.crypto import multikey

    if document.get("id") != did:
        raise ValueError(f"the document is not the DID document of {did}")
    key_2 = did + "#key-2"
    methods = document.get("verificationMethod") or []
    if any(isinstance(vm, dict) and vm.get("id") in (key_2, "#key-2") for vm in methods):
        raise ValueError(f"{key_2} is already listed; a key is never replaced here")
    updated = dict(document)
    context = list(updated.get("@context") or [])
    if MULTIKEY_CONTEXT not in context:
        context.append(MULTIKEY_CONTEXT)
    updated["@context"] = context
    updated["verificationMethod"] = list(methods) + [
        {
            "id": key_2,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey.encode_mldsa_public(public),
        }
    ]
    updated["assertionMethod"] = list(updated.get("assertionMethod") or []) + [key_2]
    return updated


def _write_atomically(path: str, text: str) -> None:
    """Write ``text`` to ``path`` through a temporary file in the same folder."""
    folder = os.path.dirname(path)
    fd, temporary = tempfile.mkstemp(dir=folder, prefix=".did-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Give the badge issuers their ML-DSA-44 keys.")
    parser.add_argument(
        "issuer",
        nargs="?",
        choices=sorted(SECRET_NAMES),
        help="only this issuer (default: contributors and adopters)",
    )
    parser.add_argument(
        "--secret-dir",
        required=True,
        metavar="DIR",
        help="where to save <issuer>-mldsa.key, readable only by you (0600); "
        "made with mode 0700 when it does not exist",
    )
    parser.add_argument(
        "--repo", default=checks.REPO_ROOT, help="repository root (default: this one)"
    )
    args = parser.parse_args(argv)

    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    repo = os.path.abspath(args.repo)
    folder = os.path.abspath(os.path.expanduser(args.secret_dir))
    kinds = [args.issuer] if args.issuer else sorted(SECRET_NAMES)

    # Everything is checked and made before anything is written.
    planned = []
    try:
        if not os.path.lexists(folder):
            os.makedirs(folder, mode=0o700)
            os.chmod(folder, 0o700)
        if not os.path.isdir(folder):
            raise ValueError(f"{folder} is not a folder")
        for kind in kinds:
            did = f"{checks.ROOT_DID}:{kind}"
            secret_path = os.path.join(folder, f"{kind}-mldsa.key")
            if os.path.lexists(secret_path):
                raise ValueError(f"{secret_path} already exists; it is never overwritten")
            path = checks.did_document_path(repo, did)
            public, secret = generate_mldsa_keypair()
            planned.append(
                (kind, did, path, add_key(checks.load_json(path), did, public), secret_path, secret)
            )
    except (checks.CheckError, ValueError) as e:
        print(f"Refused: {e}. Nothing was written.", file=sys.stderr)
        return 1

    for _kind, did, path, updated, secret_path, secret in planned:
        try:
            fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            print(
                f"Refused: {secret_path} already exists; it is never overwritten.", file=sys.stderr
            )
            return 1
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(base64.b64encode(secret).decode("ascii") + "\n")
        os.chmod(secret_path, 0o600)
        _write_atomically(path, json.dumps(updated, indent=2) + "\n")
        print(f"Listed {did}#key-2 in {os.path.relpath(path, repo)}.")
        print(f"Saved its secret to {secret_path} (0600). Keep it offline.")
    print("Store the secrets the badge workflows read:")
    for kind, _, _, _, secret_path, _ in planned:
        print(f"   gh secret set {SECRET_NAMES[kind]} < {secret_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
