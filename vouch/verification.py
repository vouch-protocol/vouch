"""
Vouch Verification - Shared verification logic for commits and signatures.

This module provides the core verification logic used by both:
- CLI (`vouch git verify`)
- GitHub App (VouchTrailerVerifier)

Having a single implementation ensures consistency across all verification contexts.
"""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class VerificationResult:
    """Result of verifying a commit's Vouch signature."""

    verified: bool
    """Whether the verification passed."""

    commit_hash: str
    """The commit hash that was verified."""

    trailer_did: Optional[str] = None
    """The Vouch-DID extracted from the commit trailer."""

    derived_did: Optional[str] = None
    """The DID derived from the signing key (if available)."""

    git_verified: bool = False
    """Whether git's signature verification passed."""

    signer: Optional[str] = None
    """The signer identity (username or email)."""

    source: str = "unknown"
    """Verification source: 'local', 'github_api', 'vouch_trailer', etc."""

    is_org_member: bool = False
    """Whether the signer is an org member (for GitHub App context)."""

    error: Optional[str] = None
    """Error message if verification failed."""

    warnings: List[str] = field(default_factory=list)
    """Non-fatal warnings encountered during verification."""


# =============================================================================
# DID Extraction
# =============================================================================


def extract_vouch_did_from_message(message: str) -> Optional[str]:
    """
    Extract Vouch-DID trailer from a commit message.

    The trailer format is:
        Vouch-DID: did:vouch:abc123

    Args:
        message: The full commit message

    Returns:
        The DID string if found, None otherwise
    """
    if not isinstance(message, str):
        return None
    # A trailer is a line of its own. Text elsewhere ("see Vouch-DID: x" in
    # the body) is not one, and two trailers that disagree name nobody.
    found = set(re.findall(r"(?m)^Vouch-DID:[ \t]*(\S+)[ \t]*$", message))
    return found.pop() if len(found) == 1 else None


def extract_vouch_did_from_commit(commit_hash: str) -> Optional[str]:
    """
    Extract Vouch-DID trailer from a git commit.

    Args:
        commit_hash: The git commit hash

    Returns:
        The DID string if found, None otherwise
    """
    result = subprocess.run(
        ["git", "log", "-1", "--format=%B", commit_hash],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        return None

    return extract_vouch_did_from_message(result.stdout)


# =============================================================================
# DID Derivation
# =============================================================================


def derive_did_from_public_key_bytes(public_key_bytes: bytes) -> str:
    """
    Derive a Vouch DID from raw Ed25519 public key bytes.

    The DID is derived by:
    1. Hashing the raw public key bytes with SHA256
    2. Taking the first 12 hex characters

    This method is language-agnostic and produces consistent DIDs.

    Args:
        public_key_bytes: Raw 32-byte Ed25519 public key

    Returns:
        A DID string like "did:vouch:abc123def456"
    """
    did_hash = hashlib.sha256(public_key_bytes).hexdigest()[:12]
    return f"did:vouch:{did_hash}"


def derive_did_from_ssh_pubkey(ssh_pubkey_path: str) -> Optional[str]:
    """
    Derive Vouch DID from an SSH public key file.

    Args:
        ssh_pubkey_path: Path to the SSH public key file

    Returns:
        The derived DID string, or None if derivation failed
    """
    try:
        from cryptography.hazmat.primitives.serialization import (
            load_ssh_public_key,
            Encoding,
            PublicFormat,
        )

        # Read SSH public key
        with open(ssh_pubkey_path, "r") as f:
            ssh_pubkey_data = f.read()

        # Parse the key (first part before comment)
        key_parts = ssh_pubkey_data.strip().split()
        if len(key_parts) < 2:
            return None

        key_type = key_parts[0]
        key_data = key_parts[1]

        # Load the key
        full_key = f"{key_type} {key_data}".encode()
        public_key = load_ssh_public_key(full_key)

        # Get raw public key bytes for Ed25519 (32 bytes)
        raw_bytes = public_key.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)

        return derive_did_from_public_key_bytes(raw_bytes)

    except Exception as e:
        logging.debug(f"Error deriving DID from SSH key: {e}")
        return None


# =============================================================================
# Git Signature Verification
# =============================================================================


def verify_git_signature(commit_hash: str, ssh_key_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Verify a commit's signature using git.

    This sets up the allowed_signers file if needed and runs git verify-commit.
    Only git's exit code decides whether the signature is good: the text git
    prints can carry the signer's own words (a key's user id, a principal), so
    it is never read as a verdict.

    Args:
        commit_hash: The git commit hash
        ssh_key_path: Optional path to the Vouch SSH key for allowed_signers setup

    Returns:
        Dict with keys:
            - verified: bool (git's exit code was 0)
            - key_fingerprint: Optional[str], the "SHA256:..." fingerprint of
              the SSH key git checked the signature with (only when verified)
            - signer: Optional[str]
    """
    # Ensure allowed_signers file is configured for SSH verification
    allowed_signers_path = Path.home() / ".ssh" / "allowed_signers"

    if ssh_key_path and ssh_key_path.exists() and not allowed_signers_path.exists():
        _setup_allowed_signers(ssh_key_path, allowed_signers_path)

    result = subprocess.run(
        ["git", "verify-commit", "--raw", "--", commit_hash],
        capture_output=True,
        text=True,
    )

    info: Dict[str, Any] = {
        "verified": result.returncode == 0,
        "key_fingerprint": None,
        "signer": None,
    }
    if not info["verified"]:
        return info

    # ssh-keygen reports: Good "git" signature for <principal> with <TYPE> key SHA256:<fp>
    fingerprints = set(
        re.findall(
            r'^Good "git" signature for .* with \S+ key (SHA256:[A-Za-z0-9+/]{43})$',
            result.stderr or "",
            flags=re.MULTILINE,
        )
    )
    if len(fingerprints) == 1:
        info["key_fingerprint"] = fingerprints.pop()
    return info


def _ssh_string(blob: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("truncated SSH string")
    size = int.from_bytes(blob[offset : offset + 4], "big")
    start = offset + 4
    if start + size > len(blob):
        raise ValueError("truncated SSH string")
    return blob[start : start + size], start + size


def ssh_signature_public_key(armored: str) -> bytes:
    """The SSH public key blob inside an armored SSH signature (sshsig).

    Raises:
      ValueError: the text is not one armored SSH signature.
    """
    import base64
    import binascii

    begin, end = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
    if not isinstance(armored, str) or armored.count(begin) != 1 or armored.count(end) != 1:
        raise ValueError("not an SSH signature")
    body = armored.split(begin, 1)[1].split(end, 1)[0]
    try:
        blob = base64.b64decode("".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the SSH signature is not base64") from None
    if blob[:6] != b"SSHSIG":
        raise ValueError("not an SSH signature")
    public_key, _ = _ssh_string(blob, 10)  # after the magic and the version
    return public_key


def ssh_key_fingerprint(public_key_blob: bytes) -> str:
    """OpenSSH's fingerprint of a public key blob: SHA256:<base64, no padding>."""
    import base64

    digest = hashlib.sha256(public_key_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def ed25519_public_key_from_ssh_blob(public_key_blob: bytes) -> bytes:
    """The 32 raw bytes of an ssh-ed25519 public key blob.

    Raises:
      ValueError: the blob is not an ssh-ed25519 key.
    """
    key_type, offset = _ssh_string(public_key_blob, 0)
    if key_type != b"ssh-ed25519":
        raise ValueError("the signing key is not an Ed25519 SSH key")
    raw, offset = _ssh_string(public_key_blob, offset)
    if len(raw) != 32 or offset != len(public_key_blob):
        raise ValueError("malformed ssh-ed25519 key")
    return raw


def commit_signature(commit_hash: str) -> Optional[str]:
    """The armored signature git stored in a commit object (its gpgsig header)."""
    result = subprocess.run(
        ["git", "cat-file", "commit", commit_hash],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    lines = result.stdout.split("\n")
    signature: List[str] = []
    for i, line in enumerate(lines):
        if line == "":
            break  # end of the headers
        if line.startswith("gpgsig "):
            signature.append(line[len("gpgsig ") :])
            for cont in lines[i + 1 :]:
                if not cont.startswith(" "):
                    break
                signature.append(cont[1:])
            break
    return "\n".join(signature) if signature else None


def did_of_ssh_signature(armored: str) -> Tuple[str, str]:
    """(the Vouch DID, the SSH fingerprint) of the key that made an SSH signature.

    Raises:
      ValueError: not an SSH signature made with an Ed25519 key.
    """
    blob = ssh_signature_public_key(armored)
    raw = ed25519_public_key_from_ssh_blob(blob)
    return derive_did_from_public_key_bytes(raw), ssh_key_fingerprint(blob)


def _setup_allowed_signers(ssh_key_path: Path, allowed_signers_path: Path) -> None:
    """Set up git's allowed_signers file for SSH signature verification."""
    try:
        ssh_pubkey = ssh_key_path.read_text().strip()

        # Get configured email
        email_result = subprocess.run(
            ["git", "config", "--global", "--get", "user.email"],
            capture_output=True,
            text=True,
        )
        email = email_result.stdout.strip() if email_result.returncode == 0 else "vouch@local"

        # Write allowed_signers file
        allowed_signers_path.write_text(f"{email} {ssh_pubkey}\n")

        # Configure git to use it
        subprocess.run(
            [
                "git",
                "config",
                "--global",
                "gpg.ssh.allowedSignersFile",
                str(allowed_signers_path),
            ],
            capture_output=True,
        )
    except Exception as e:
        logging.debug(f"Could not setup allowed_signers: {e}")


# =============================================================================
# Main Verification Functions
# =============================================================================


def verify_commit_vouch_signature(
    commit_hash: str,
    ssh_key_path: Optional[Path] = None,
    verbose: bool = False,
) -> VerificationResult:
    """
    Verify a commit's Vouch signature.

    This is the main verification function used by both CLI and GitHub App.

    Verification steps:
    1. Extract the Vouch-DID trailer from the commit message
    2. Git verifies the signature (its exit code decides)
    3. The Vouch DID of the key that made the commit's SSH signature (the key
       git checked, matched by fingerprint) must equal the trailer

    Args:
        commit_hash: The git commit hash
        ssh_key_path: Optional path to the local Vouch SSH key, used to set up
            git's allowed_signers file when there is none
        verbose: Enable verbose logging

    Returns:
        VerificationResult with verification status and details
    """
    result = VerificationResult(
        verified=False,
        commit_hash=commit_hash,
        source="local",
    )

    # 1. Get Vouch-DID from commit trailer
    trailer_did = extract_vouch_did_from_commit(commit_hash)
    result.trailer_did = trailer_did

    if not trailer_did:
        result.error = "No Vouch-DID trailer found in commit"
        return result

    # 2. Git must verify the signature (its exit code, nothing else).
    sig_info = verify_git_signature(commit_hash, ssh_key_path)
    result.git_verified = sig_info["verified"]

    if not sig_info["verified"]:
        result.error = "Git signature verification failed"
        return result

    # 3. Bind the trailer to the key that signed: the key inside the commit's
    # SSH signature must be the one git checked (same fingerprint), and the
    # Vouch DID derived from it must be the trailer's.
    signature = commit_signature(commit_hash)
    try:
        derived_did, fingerprint = did_of_ssh_signature(signature or "")
    except ValueError as e:
        result.error = f"Cannot bind the Vouch-DID to the signing key: {e}"
        return result
    result.derived_did = derived_did
    if sig_info.get("key_fingerprint") != fingerprint:
        result.error = "Cannot bind the Vouch-DID to the signing key: fingerprints differ"
        return result
    if derived_did != trailer_did:
        result.error = f"DID mismatch: trailer={trailer_did}, key={derived_did}"
        return result

    result.verified = True
    return result


def verify_commit_from_github_api(
    commit: Dict[str, Any],
    repo_org: str,
    check_org_membership: Optional[callable] = None,
) -> VerificationResult:
    """
    Verify a commit using data from GitHub API.

    This is used by the GitHub App when processing PRs.

    Args:
        commit: GitHub API commit object
        repo_org: The organization/owner of the repository
        check_org_membership: Optional async function to check org membership

    Returns:
        VerificationResult with verification status and details
    """
    result = VerificationResult(
        verified=False,
        commit_hash=commit.get("sha", "")[:8],
        source="github_api",
    )

    message = commit.get("commit", {}).get("message", "")
    verification = commit.get("commit", {}).get("verification", {})
    author_login = commit.get("author", {}).get("login")

    is_verified = verification.get("verified", False)
    signature = verification.get("signature", "")

    result.signer = author_login
    result.git_verified = is_verified

    # Extract Vouch-DID trailer
    vouch_did = extract_vouch_did_from_message(message)
    result.trailer_did = vouch_did

    # If no Vouch-DID trailer, check for backwards compatibility
    if not vouch_did:
        if is_verified and author_login:
            # Accept verified commits from org members even without trailer
            result.verified = True
            result.source = "github_verified_fallback"
            result.warnings.append(
                "No Vouch-DID trailer. Run 'vouch git init' to enable full verification."
            )
            return result

        result.error = "No Vouch-DID trailer in commit message"
        return result

    # Check if commit signature is valid
    if not signature:
        result.error = "Commit has Vouch-DID but is not signed"
        return result

    if not is_verified:
        reason = verification.get("reason", "unknown")
        result.error = f"Commit signature verification failed: {reason}"
        return result

    # GitHub checked the signature against a key registered to the author.
    # The trailer must name that key: the DID of the key inside the SSH
    # signature must be the trailer's.
    try:
        derived_did, _fingerprint = did_of_ssh_signature(signature)
    except ValueError as e:
        result.error = f"Cannot bind the Vouch-DID to the signing key: {e}"
        return result
    result.derived_did = derived_did
    if derived_did != vouch_did:
        result.error = f"DID mismatch: trailer={vouch_did}, key={derived_did}"
        return result

    # Commit is signed, verified, and its Vouch-DID is the signing key's
    result.verified = True
    result.source = "vouch_trailer"

    return result


# =============================================================================
# Batch Verification
# =============================================================================


def verify_commits(
    commit_hashes: List[str],
    ssh_key_path: Optional[Path] = None,
    verbose: bool = False,
) -> List[VerificationResult]:
    """
    Verify multiple commits.

    Args:
        commit_hashes: List of git commit hashes
        ssh_key_path: Optional path to local Vouch SSH key
        verbose: Enable verbose logging

    Returns:
        List of VerificationResult objects
    """
    return [verify_commit_vouch_signature(h, ssh_key_path, verbose) for h in commit_hashes]
