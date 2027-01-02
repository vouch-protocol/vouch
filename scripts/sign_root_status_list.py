#!/usr/bin/env python3
"""Re-sign the Vouch Protocol root status list with the offline root keys.

The root status list (website/public/credentials/status/org-1.json) is how the
root, did:web:vouch-protocol.org, revokes what it signed. Each signed copy is
valid for 90 days, so it is re-signed before it runs out. Run from the
repository root:

  python scripts/sign_root_status_list.py --key-file /path/to/root-key.json --mldsa-secret /path/to/root-mldsa.key

It checks the published list against the root DID document first, keeps every
revoked bit, sets any --revoke INDEX you add, signs the list with both proofs
(Ed25519 and ML-DSA-44) and a fresh window, and checks the result before it
writes it. The key options are the same as for scripts/remint_root_grants.py.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from typing import Optional, Sequence, Tuple

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import remint_root_grants as remint  # noqa: E402
import verify_root_chain as checks  # noqa: E402


def sign_root_status_list(
    repo: str,
    key: "remint.RootKey",
    mldsa: Tuple[bytes, bytes],
    now: datetime,
    days: int = remint.STATUS_LIST_DAYS,
    revoke: Sequence[int] = (),
) -> dict:
    """The published root status list, re-signed and checked; nothing is
    written.

    Raises:
      remint.RemintError: the key is not the root's, the ML-DSA-44 key is not
        the one the root DID document lists at #key-2, the published list
        does not verify, or the result does not check out.
    """
    try:
        document = checks.LocalDocuments(repo).raw(checks.ROOT_DID)
        status_path = os.path.join(repo, checks.STATUS_LIST)
        if not os.path.exists(status_path):
            raise checks.CheckError(
                f"{checks.STATUS_LIST} is missing. The root's first run starts it: "
                "python scripts/remint_root_grants.py"
            )
        published = checks.load_json(status_path)
    except checks.CheckError as e:
        raise remint.RemintError(str(e)) from None
    remint.check_root_key(key, document)
    _check_mldsa_key(document, mldsa[0])
    remint.verify_existing_status_list(published, document)
    signer = remint.root_signer(key, mldsa)
    signed = remint.resign_status_list(published, signer, now, days, revoke)
    problems = checks.status_list_problems(signed, document, now)
    if problems:
        raise remint.RemintError("the re-signed list does not check out: " + "; ".join(problems))
    return signed


def _check_mldsa_key(document: dict, public: bytes) -> None:
    """Refuse an ML-DSA-44 key that is not the one the root DID document
    lists at #key-2."""
    from vouch.did import web as did_web

    try:
        listed = did_web.DIDDocument.from_json(document).assertion_key(
            checks.ROOT_DID, checks.ROOT_KEY_2, "ML-DSA"
        )
    except ValueError as e:
        raise remint.RemintError(
            f"the root DID document has no usable {checks.ROOT_KEY_2} ({e})"
        ) from None
    if listed != public:
        raise remint.RemintError(
            f"this ML-DSA-44 secret is not the key the root DID document lists at "
            f"{checks.ROOT_KEY_2}. Nothing was signed."
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Re-sign the root status list with the root key.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--key-file", metavar="FILE", help="the root key: identity file or private JWK"
    )
    source.add_argument(
        "--identity",
        nargs="?",
        const="",
        metavar="DID",
        help="the root key from the local keystore (default: the root, under either name)",
    )
    parser.add_argument(
        "--mldsa-secret",
        metavar="FILE",
        help=f"the root's ML-DSA-44 secret, base64 (default: {remint.MLDSA_SECRET_ENV})",
    )
    parser.add_argument(
        "--revoke",
        type=int,
        action="append",
        default=[],
        metavar="INDEX",
        help="also set this index (repeatable); a set bit is never cleared",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=remint.STATUS_LIST_DAYS,
        help=f"how long the list stays valid (default {remint.STATUS_LIST_DAYS})",
    )
    parser.add_argument(
        "--repo", default=checks.REPO_ROOT, help="repository root (default: this one)"
    )
    args = parser.parse_args(argv)
    repo = os.path.abspath(args.repo)
    try:
        key = remint.load_root_key(args.key_file, args.identity)
        mldsa, where = remint.load_mldsa(args.mldsa_secret)
        print(f"ML-DSA-44 key: {where}")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        signed = sign_root_status_list(repo, key, mldsa, now, args.days, args.revoke)
    except (remint.RemintError, checks.CheckError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 1
    plan = remint.Plan(
        files={checks.STATUS_LIST: signed},
        changed=[checks.STATUS_LIST],
        notes=[],
        lines=[],
        revoked=checks.revoked_indexes(signed),
        status_until=signed["validUntil"],
    )
    remint.write_plan(repo, plan)
    print(
        f"Wrote {checks.STATUS_LIST}: {checks.proof_label(signed)}, revoked indexes "
        f"{plan.revoked}, valid until {signed['validUntil']}."
    )
    print(f"Commit it, and re-sign again before {signed['validUntil'][:10]}:")
    print(f"   git add {checks.STATUS_LIST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
