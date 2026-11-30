#!/usr/bin/env python3
"""Re-sign the Vouch Protocol root status list with the offline root key.

The root status list (website/public/credentials/status/1.json) is how the root
revokes what it signed. Each signed copy is valid for 90 days, so it is
re-signed before it runs out. Run from the repository root:

  python scripts/sign_root_status_list.py --key-file /path/to/root-key.json

It checks the published list against the root DID document first, keeps every
revoked bit, sets any --revoke INDEX you add, signs the list with a fresh
window and checks the result before it writes it.

The list is signed the way the root DID document says the root signs: with a
proof set (Ed25519 and ML-DSA-44) when the document lists #key-2 under
assertionMethod, and with Ed25519 alone when it does not. The key options are
the same as for scripts/remint_root_grants.py.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from typing import Optional, Sequence

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import remint_root_grants as remint  # noqa: E402
import verify_root_chain as checks  # noqa: E402


def sign_root_status_list(
    repo: str,
    key: "remint.RootKey",
    mldsa44: Optional[tuple],
    now: datetime,
    days: int = remint.STATUS_LIST_DAYS,
    revoke: Sequence[int] = (),
) -> dict:
    """The re-signed list, checked and not yet written.

    Raises:
      remint.RemintError: the key is not the root's, the published list does
        not verify, the post-quantum key is missing when the DID document asks
        for it, or the new list does not check out.
    """
    try:
        document = checks.LocalDocuments(repo).raw(checks.ROOT_DID)
        published = checks.load_json(os.path.join(repo, checks.STATUS_LIST))
    except checks.CheckError as e:
        raise remint.RemintError(str(e)) from None
    remint.check_root_key(key, document)
    post_quantum = checks.lists_post_quantum_key(document)
    if post_quantum and mldsa44 is None:
        raise remint.RemintError(
            f"the root DID document lists {checks.ROOT_KEY_2} under assertionMethod, so the list "
            "needs a post-quantum proof: give the root's ML-DSA-44 secret. Nothing was signed."
        )
    if post_quantum:
        remint.updated_did_document(document, True, mldsa44[0])  # refuses a key that is not #key-2
    remint.verify_existing_status_list(published, document)
    signer = remint.root_signer(key, mldsa44 if post_quantum else None)
    signed = remint.resign_status_list(published, signer, post_quantum, now, days, revoke)
    problems = checks.status_list_problems(signed, document, now)
    problems += checks.did_document_problems(
        document,
        [checks.load_json(os.path.join(repo, spec.path)) for spec in checks.GRANTS],
        signed,
    )
    if problems:
        raise remint.RemintError("the new status list does not check out: " + "; ".join(problems))
    return signed


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Re-sign the root status list with the root key.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--key-file", metavar="FILE", help="the root key: identity file or private JWK"
    )
    source.add_argument(
        "--identity",
        nargs="?",
        const=checks.ROOT_DID,
        metavar="DID",
        help=f"the root key from the local keystore (default {checks.ROOT_DID})",
    )
    parser.add_argument(
        "--mldsa44-secret", metavar="FILE", help="the root's ML-DSA-44 secret (base64)"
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
        document = checks.LocalDocuments(repo).raw(checks.ROOT_DID)
        remint.check_root_key(key, document)
        mldsa44 = None
        if checks.lists_post_quantum_key(document):
            mldsa44, where = remint.load_mldsa44(key, args.mldsa44_secret, None)
            print(f"ML-DSA-44 key: {where}")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        signed = sign_root_status_list(repo, key, mldsa44, now, args.days, args.revoke)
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
