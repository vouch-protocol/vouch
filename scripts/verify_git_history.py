#!/usr/bin/env python3
"""
Vouch Git History Verification Script.

Verifies the Vouch-DID trailers of recent commits for supply chain security.
Used in CI on pull requests: a full did:key trailer must be the key that
signed its commit (checked strictly); an older short did:vouch: trailer is
accepted as legacy; a missing trailer fails only with --strict.
"""

from __future__ import annotations

import os
import subprocess
import sys

# Run from a checkout: the vouch package next to this script.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


class GitLogError(Exception):
    """The commits to check could not be listed (a bad range, not a repository)."""


def get_recent_commits(count: int = 10, revision_range: str | None = None) -> list[dict]:
    """The commits to check, with their messages: the last ``count`` commits,
    or every commit in ``revision_range`` (for a pull request, BASE..HEAD, so
    only the pull request's own commits are checked)."""
    if revision_range is not None:
        if revision_range.startswith("-"):
            print("Error: the range must not start with '-'", file=sys.stderr)
            raise GitLogError("the range must not start with '-'")
        selector = [revision_range]
    else:
        selector = [f"-{int(count)}"]
    result = subprocess.run(
        ["git", "log", *selector, "--format=%H%n%B%n---COMMIT_END---", "--"],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print(f"Error getting git log: {result.stderr}", file=sys.stderr)
        raise GitLogError(result.stderr.strip() or "git log failed")

    commits = []
    current_hash = None
    current_message = []

    for line in result.stdout.split("\n"):
        if line == "---COMMIT_END---":
            if current_hash:
                commits.append(
                    {"hash": current_hash, "message": "\n".join(current_message).strip()}
                )
            current_hash = None
            current_message = []
        elif current_hash is None:
            current_hash = line.strip()
        else:
            current_message.append(line)

    return commits


def verify_vouch_trailer(message: str) -> tuple[bool, str | None]:
    """
    Check if a commit message contains a Vouch-DID trailer.

    Returns:
        Tuple of (has_trailer, did_value)
    """
    from vouch.tools.git_verify import extract_vouch_did_from_message

    did = extract_vouch_did_from_message(message)
    return (did is not None), did


def check_commit(commit_hash: str, did: str | None) -> tuple[str, str]:
    """(verdict, detail) for one commit: "verified", "legacy", "missing",
    "unbound" or "failed".

    A full did:key trailer on an SSH-signed commit is checked strictly: the
    signature must verify with the key it carries (no allowed-signers file
    needed), and the trailer must be that key's did:key exactly. A did:key
    trailer on a commit that is not SSH-signed (for example one GitHub
    re-created when squashing or rebasing, with its own signature or none) is
    "unbound": there is no key to bind it to. An older short ``did:vouch:``
    trailer is accepted as legacy: it is a hash of a key, so it cannot be
    bound to the signature.
    """
    from vouch.tools.git_verify import (
        commit_signature,
        is_legacy_trailer,
        resolve_commit,
        verify_commit_signature_self_contained,
    )

    if did is None:
        return "missing", "No Vouch-DID trailer"
    if is_legacy_trailer(did):
        return "legacy", f"Legacy short trailer {did} (not bound to the signing key)"
    oid = resolve_commit(commit_hash)
    signature = commit_signature(oid) if oid else None
    if not signature or "-----BEGIN SSH SIGNATURE-----" not in signature:
        return "unbound", f"Vouch-DID {did} is on a commit that is not SSH-signed"
    if not did.startswith("did:key:"):
        return "failed", f"Vouch-DID {did} is not a did:key, so it cannot be bound"
    result = verify_commit_signature_self_contained(commit_hash)
    if result.verified:
        return "verified", f"Vouch-DID {did} is the signing key"
    return "failed", result.error or "the trailer is not the signing key"


def main() -> int:
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Verify Vouch trailers in git history")
    parser.add_argument(
        "-n", "--count", type=int, default=10, help="Number of commits to check (default: 10)"
    )
    parser.add_argument(
        "--range",
        dest="revision_range",
        metavar="BASE..HEAD",
        help="check only the commits in this range (a pull request's own commits)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any commit is missing a Vouch-DID trailer or has one that cannot be bound",
    )
    parser.add_argument("--report", action="store_true", help="Print detailed report")

    args = parser.parse_args()

    try:
        commits = get_recent_commits(args.count, args.revision_range)
    except GitLogError:
        print("❌ FAILED: the commits to check could not be listed")
        return 2

    if not commits:
        print("No commits found to verify")
        return 0

    counts = {"verified": 0, "legacy": 0, "missing": 0, "unbound": 0, "failed": 0}
    marks = {"verified": "✅", "legacy": "⚪", "missing": "❌", "unbound": "⚪", "failed": "❌"}

    print(f"🔍 Verifying last {len(commits)} commits...\n")

    for commit in commits:
        short_hash = commit["hash"][:8]
        _has, did = verify_vouch_trailer(commit["message"])
        verdict, detail = check_commit(commit["hash"], did)
        counts[verdict] += 1

        # Get first line of commit message
        first_line = commit["message"].split("\n")[0][:50]
        if args.report or verdict == "failed":
            print(f"  {marks[verdict]} {short_hash} - {first_line}")
            print(f"     {detail}")

    print(
        f"\n📊 Results: {counts['verified']} bound, {counts['legacy']} legacy, "
        f"{counts['unbound']} not SSH-signed, {counts['missing']} without a trailer, "
        f"{counts['failed']} failed (of {len(commits)})"
    )

    # A full did:key trailer that does not match its signing key always fails.
    if counts["failed"] > 0:
        print(f"\n❌ FAILED: {counts['failed']} commit(s) carry a trailer that is not their key")
        return 1

    if args.strict and counts["missing"] + counts["unbound"] > 0:
        print(
            f"\n❌ FAILED: {counts['missing']} commit(s) missing a Vouch-DID trailer, "
            f"{counts['unbound']} with a trailer that cannot be bound"
        )
        return 1

    if counts["missing"] == 0 and counts["unbound"] == 0:
        print("\n✅ All commits verified!")
    elif counts["unbound"] > 0:
        print(
            f"\n⚪ {counts['unbound']} commit(s) carry a did:key trailer but are not SSH-signed, "
            "so the trailer is not bound (advisory; --strict fails on it)"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
