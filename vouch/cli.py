"""
Vouch Protocol Command Line Interface.

Provides commands for initializing identity, signing messages, verifying tokens,
and configuring git for cryptographic commit signing.
"""

from __future__ import annotations

import argparse
import sys
import json
import os
import logging
import subprocess
import webbrowser
import hashlib
import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from jwcrypto import jwk
from cryptography.hazmat.primitives import serialization

from vouch.signer import Signer
from vouch.grant_chain import (
    JSON_LIST_HINT,
    REASON_PARENT_MISMATCH,
    SUB_GRANT_NOTE,
    is_grant_intent,
)
from vouch.verifier import Verifier, verify as resolve_and_verify
from vouch.keys import (
    MLDSA44,
    IdentityExistsError,
    IdentityLockedError,
    KeyManager,
    generate_identity,
)
import getpass

# Constants
SSH_KEY_PATH = Path.home() / ".ssh" / "vouch_signing.pub"
PRIVATE_KEY_PATH = Path.home() / ".ssh" / "vouch_signing"
VOUCH_BADGE_MARKDOWN = """[![Protected by Vouch](https://img.shields.io/badge/Protected_by-Vouch_Protocol-00C853?style=flat&labelColor=333&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0Ij48cGF0aCBmaWxsPSIjMDBDODUzIiBkPSJNMTIgMjBMMiA0aDRsNiAxMC41TDE4IDRoNEwxMiAyMHoiLz48L3N2Zz4=)](https://github.com/vouch-protocol/vouch)"""

PREPARE_COMMIT_MSG_HOOK = """#!/bin/bash
# Vouch Protocol - Commit Trailer Hook
# Appends Vouch identity trailer to commit messages

COMMIT_MSG_FILE=$1
COMMIT_SOURCE=$2

# Skip for merge commits, amend, etc.
case "$COMMIT_SOURCE" in
    merge|squash) exit 0 ;;
esac

# The trailer names the commit signing key: 'vouch git init' saves its did:key
# as git config vouch.did, and that wins. VOUCH_DID (often an agent's identity,
# which can differ from the commit signer) is used only when it is not set.
CONFIG_DID="$(git config --get vouch.did 2>/dev/null)"
VOUCH_DID="${CONFIG_DID:-${VOUCH_DID:-}}"

if [ -n "$VOUCH_DID" ]; then
    # VOUCH_DID is the did:key of the commit signing key ('vouch git init'
    # sets it), so a verifier can bind the trailer to the signing key exactly.
    # Append the Vouch identity trailer if not already present. Do not write a
    # Signed-off-by line here: a sign-off must match the commit author for DCO,
    # and the author signs off themselves (git commit -s).
    if ! grep -q "Vouch-DID:" "$COMMIT_MSG_FILE"; then
        echo "" >> "$COMMIT_MSG_FILE"
        echo "Vouch-DID: $VOUCH_DID" >> "$COMMIT_MSG_FILE"
    fi
fi
"""


def setup_logging(verbose: bool = False) -> None:
    """Configure logging based on verbosity."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _print_agent_quickstart(keys, file=None) -> None:
    """Print the one-liner to wire this identity into an agent.

    Once an identity is saved (here) or exported, ``vouch.protect`` resolves it
    automatically - so making an agent sign every tool call is a single line.
    """
    file = file or sys.stdout  # resolve at call time, not import time
    print("\n🚀 You're set up. Sign every tool call with one line:\n", file=file)
    print("    from vouch import protect", file=file)
    print("    agent.tools = protect([your_tool, another_tool])", file=file)
    print(
        "\n   (identity is resolved automatically from your keystore - no wiring needed)",
        file=file,
    )


_PQ_PACKAGE_MISSING = (
    "The post-quantum package (pqcrypto) is not installed, so no post-quantum key was "
    "made. Install it with `pip install pqcrypto`, then run "
    "`vouch init --did {did} --add-post-quantum-key`."
)


def _keep_existing_identity(did: str, args: argparse.Namespace) -> int:
    """`vouch init` for an identity that already exists: keep its keys and add
    the post-quantum key if it is missing.

    With --add-post-quantum-key the exit code says whether the identity ends up
    with the key; a plain rerun of `vouch init` succeeds either way.
    """
    km = KeyManager()
    add_only = bool(getattr(args, "add_post_quantum_key", False))
    if km.get_public_key(did) is None:
        print(
            f"❌ Error: {km._get_filename(did)} holds a different or damaged identity, so it "
            "was left as it is.",
            file=sys.stderr,
        )
        return 1
    print(f"An identity for {did} already exists. Its key is kept.")
    # A passphrase in the environment is for a locked identity only.
    passphrase = (os.environ.get("VOUCH_KEY_PASSPHRASE") or None) if km.is_locked(did) else None
    try:
        try:
            had_key = km.load_identity(did, passphrase).key_for(MLDSA44) is not None
        except IdentityLockedError:
            if getattr(args, "yes", False) or not sys.stdin.isatty():
                print(
                    "It is locked with a passphrase. Run this in a terminal, or set "
                    "VOUCH_KEY_PASSPHRASE, to add its post-quantum key."
                )
                return 1 if add_only else 0
            passphrase = getpass.getpass(f"Enter passphrase for {did}: ")
            had_key = km.load_identity(did, passphrase).key_for(MLDSA44) is not None
        if not had_key:
            km.ensure_post_quantum_key(did, passphrase)
    except ImportError:
        print(_PQ_PACKAGE_MISSING.format(did=did), file=sys.stderr)
        return 1 if add_only else 0
    except Exception as e:
        print(f"❌ Error reading identity: {e}", file=sys.stderr)
        return 1
    if had_key:
        print("It already has a post-quantum key.")
    else:
        print("✅ Added a post-quantum key (ML-DSA-44) and saved it with the identity.")
    print(f"Saved at: {km._get_filename(did)}")
    return 0


def _webvh_log_path(km: KeyManager, did: str) -> str:
    """Where `vouch init --webvh` keeps a did:webvh identity's log: beside
    the identity file, as <name>.did.jsonl. It holds no secret."""
    return km._get_filename(did)[: -len(".json")] + ".did.jsonl"


def _split_webvh_target(target: str) -> Tuple[str, Optional[str]]:
    """``example.com[:port][/path/...]`` as (domain, path or None)."""
    domain, slash, path = target.partition("/")
    return domain, (path if slash else None)


def _saved_webvh_dids(km: KeyManager) -> List[str]:
    return sorted(
        ident["did"] for ident in km.list_identities() if ident["did"].startswith("did:webvh:")
    )


def _print_webvh_next_steps(did: str) -> None:
    from vouch import did_webvh

    print("\nPublish its DID log, then sign as usual:")
    print(f"    vouch did-log --did {did} --out did.jsonl")
    print("Host did.jsonl at:")
    print(f"    {did_webvh.did_webvh_to_url(did)}")


def _init_webvh(args: argparse.Namespace) -> int:
    """`vouch init --webvh DOMAIN`: a new did:webvh identity. The DID comes
    from the first entry of its log, so the log is made here and saved beside
    the identity for `vouch did-log` to write out."""
    from vouch import did_webvh

    if args.domain or getattr(args, "did", None) or getattr(args, "add_post_quantum_key", False):
        print(
            "❌ Error: --webvh makes a new did:webvh identity; it does not go with --domain, "
            "--did or --add-post-quantum-key",
            file=sys.stderr,
        )
        return 1
    if args.env:
        print(
            "❌ Error: --webvh saves the identity and its DID log, so it does not go with --env",
            file=sys.stderr,
        )
        return 1
    if "://" in args.webvh:
        print(
            "❌ Error: give --webvh the domain alone, without https:// (for example "
            "example.com or example.com/a/path)",
            file=sys.stderr,
        )
        return 1
    domain, path = _split_webvh_target(args.webvh)
    try:
        location = did_webvh._location(domain, path)
    except (TypeError, ValueError) as e:
        print(f"❌ Error: {args.webvh} is not a did:webvh location: {e}", file=sys.stderr)
        return 1

    km = KeyManager()
    # One identity per location: a second log at the same URL would replace
    # the first, so an identity already saved there is kept.
    for existing in _saved_webvh_dids(km):
        if existing.split(":", 3)[3] == location:
            print(f"A did:webvh identity for {args.webvh} already exists. Its key is kept.")
            print(f"DID: {existing}")
            _print_webvh_next_steps(existing)
            return 0

    pq_missing = False
    try:
        keys = generate_identity(post_quantum=True)
    except ImportError:
        keys = generate_identity()
        pq_missing = True
    did, log = did_webvh.create_log(keys, domain, path)
    keys.did = did

    non_interactive = args.yes or not sys.stdin.isatty()
    if non_interactive:
        passphrase = None
    else:
        print("\n🔐 Secure Storage")
        passphrase = getpass.getpass(
            f"Enter passphrase for {did} (leave empty for no encryption): "
        )
        confirm = getpass.getpass("Confirm passphrase: ") if passphrase else ""
        if passphrase != confirm:
            print("❌ Error: Passphrases do not match", file=sys.stderr)
            return 1

    log_path = _webvh_log_path(km, did)
    try:
        with open(log_path, "xb") as f:
            f.write(log)
        km.create_identity(keys, passphrase if passphrase else None)
    except Exception as e:
        if os.path.exists(log_path) and not os.path.exists(km._get_filename(did)):
            os.remove(log_path)
        print(f"❌ Error saving identity: {e}", file=sys.stderr)
        return 1

    print("🔑 NEW AGENT IDENTITY GENERATED\n")
    print(f"DID: {did}")
    print(f"✅ Identity saved to: {km._get_filename(did)}")
    if not passphrase:
        print("⚠️  Warning: Key saved in PLAIN TEXT. Use a passphrase for security.")
    if pq_missing:
        print(_PQ_PACKAGE_MISSING.format(did=did))
    _print_webvh_next_steps(did)
    _print_agent_quickstart(keys)
    return 0


def cmd_did_log(args: argparse.Namespace) -> int:
    """`vouch did-log`: write the did.jsonl of a saved did:webvh identity."""
    from vouch import did_webvh

    km = KeyManager()
    did = args.did
    if not did:
        saved = _saved_webvh_dids(km)
        if not saved:
            print(
                "❌ Error: no did:webvh identity is saved. Make one with: "
                "vouch init --webvh your.domain",
                file=sys.stderr,
            )
            return 1
        if len(saved) > 1:
            print(
                "❌ Error: more than one did:webvh identity is saved; name one with --did:",
                file=sys.stderr,
            )
            for one in saved:
                print(f"    {one}", file=sys.stderr)
            return 1
        did = saved[0]
    if not did_webvh.is_did_webvh(did):
        print("❌ Error: --did must be a did:webvh DID", file=sys.stderr)
        return 1
    public_jwk = km.get_public_key(did)
    if public_jwk is None:
        print(f"❌ Error: no identity is saved for {did}", file=sys.stderr)
        return 1
    try:
        with open(_webvh_log_path(km, did), "rb") as f:
            log = f.read(did_webvh.HARD_MAX_BYTES + 1)
    except FileNotFoundError:
        print(
            f"❌ Error: no DID log is saved for {did}. `vouch init --webvh` saves one when it "
            "makes the identity.",
            file=sys.stderr,
        )
        return 1
    try:
        from jwcrypto.common import base64url_decode

        result = did_webvh.verify_did_webvh_log(did, log)
        published = result.document.assertion_key(did, did + "#key-1", "Ed25519")
        own = base64url_decode(json.loads(public_jwk)["x"])
    except Exception as e:
        print(f"❌ Error: the saved DID log for {did} does not verify: {e}", file=sys.stderr)
        return 1
    if published != own:
        print(
            f"❌ Error: the saved DID log for {did} does not list this identity's key",
            file=sys.stderr,
        )
        return 1

    url = did_webvh.did_webvh_to_url(did)
    if args.out:
        try:
            with open(args.out, "wb") as f:
                f.write(log)
        except OSError as e:
            print(f"❌ Error writing {args.out}: {e}", file=sys.stderr)
            return 1
        print(f"✅ Wrote {args.out}")
        print(f"Host it at: {url}")
    else:
        sys.stdout.flush()
        sys.stdout.buffer.write(log)
        sys.stdout.flush()
        print(f"Host it at: {url}", file=sys.stderr)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    """Generate a new agent identity: an Ed25519 key and an ML-DSA-44 key."""
    if getattr(args, "webvh", None):
        try:
            return _init_webvh(args)
        except Exception as e:
            print(f"Error generating keys: {e}", file=sys.stderr)
            return 1
    try:
        # Build DID
        if args.domain:
            domain = args.domain
        elif getattr(args, "did", None):
            domain = ""
        else:
            domain = "example.com"
            print(
                "No domain specified, using 'example.com'."
                " Pass --domain your.domain to set a real domain.",
                file=sys.stderr,
            )

        did = f"did:web:{domain}"
        add_only = getattr(args, "add_post_quantum_key", False)
        given_did = getattr(args, "did", None)
        if given_did and args.domain:
            print("❌ Error: give either --domain or --did, not both", file=sys.stderr)
            return 1
        if given_did and not add_only:
            print("❌ Error: --did goes with --add-post-quantum-key", file=sys.stderr)
            return 1
        if given_did:
            did = given_did
        if add_only and args.env:
            print(
                "❌ Error: --add-post-quantum-key works on a saved identity, not --env",
                file=sys.stderr,
            )
            return 1

        if not args.env:
            # An identity that already exists for this domain is kept. Creating
            # a new one would replace its private key. It gains a post-quantum
            # key if it has none yet.
            km = KeyManager()
            path = km._get_filename(did)
            if km.get_public_key(did) is not None:
                return _keep_existing_identity(did, args)
            if os.path.exists(path):
                print(
                    f"❌ Error: {path} already holds a different or damaged identity, so it was "
                    "left as it is. Move it aside to create a new one.",
                    file=sys.stderr,
                )
                return 1
            if add_only:
                print(
                    f"❌ Error: no identity is saved for {did}, so there is nothing to add a "
                    "key to.",
                    file=sys.stderr,
                )
                return 1

        # Generate keys: the Ed25519 key and, saved beside it, the ML-DSA-44 key.
        pq_missing = False
        try:
            keys = generate_identity(domain, post_quantum=not args.env)
        except ImportError:
            keys = generate_identity(domain)
            pq_missing = True

        if args.env:
            # Output as environment variable format
            print(f"export VOUCH_DID='{keys.did}'")
            print(f"export VOUCH_PRIVATE_KEY='{keys.private_key_jwk}'")
            print(f"# Public Key (for vouch.json): {keys.public_key_jwk}", file=sys.stderr)
            _print_agent_quickstart(keys, file=sys.stderr)
            return 0

        # Non-interactive when --yes is passed or stdin is not a TTY (CI,
        # pipes), so `vouch init` never hangs waiting for a passphrase.
        non_interactive = args.yes or not sys.stdin.isatty()
        if non_interactive:
            passphrase = None
        else:
            print("\n🔐 Secure Storage")
            passphrase = getpass.getpass(
                f"Enter passphrase for {keys.did} (leave empty for no encryption): "
            )
            confirm = getpass.getpass("Confirm passphrase: ") if passphrase else ""
            if passphrase != confirm:
                print("❌ Error: Passphrases do not match", file=sys.stderr)
                return 1

        try:
            km.create_identity(keys, passphrase if passphrase else None)
        except IdentityExistsError:
            # Another program created it a moment ago. Keep that one.
            return _keep_existing_identity(did, args)
        except Exception as e:
            print(f"❌ Error saving identity: {e}", file=sys.stderr)
            return 1

        print("🔑 NEW AGENT IDENTITY GENERATED\n")
        print(f"DID: {keys.did}")
        print(f"✅ Identity saved to: {path}")
        if not passphrase:
            print("⚠️  Warning: Key saved in PLAIN TEXT. Use a passphrase for security.")
        if pq_missing:
            print(_PQ_PACKAGE_MISSING.format(did=did))

        print("\n--- PUBLIC KEY (Put this in vouch.json) ---")
        print(keys.public_key_jwk)
        _print_agent_quickstart(keys)
        return 0

    except Exception as e:
        print(f"Error generating keys: {e}", file=sys.stderr)
        return 1


def _signing_identity(args: argparse.Namespace) -> Optional[Tuple[str, str]]:
    """The (private key JWK, DID) to sign with: --key/--did, else
    VOUCH_PRIVATE_KEY/VOUCH_DID, else an identity from the local keystore.
    None when there is none (the error is already printed)."""
    # Get credentials
    private_key = args.key or os.environ.get("VOUCH_PRIVATE_KEY")
    did = args.did or os.environ.get("VOUCH_DID")

    # If key/did not in args/env, try loading from keystore
    if not private_key:
        km = KeyManager()
        identities = km.list_identities()

        if not identities:
            print(
                "Error: No identity found. Run 'vouch init' or set VOUCH_PRIVATE_KEY",
                file=sys.stderr,
            )
            return None

        # Select identity
        selected_did = did
        if not selected_did:
            if len(identities) == 1:
                selected_did = identities[0]["did"]
            else:
                print("Multiple identities found:")
                for i, ident in enumerate(identities):
                    print(f"{i + 1}. {ident['did']}")
                try:
                    choice = int(input("Select identity (number): ")) - 1
                    selected_did = identities[choice]["did"]
                except (ValueError, IndexError):
                    print("Invalid selection", file=sys.stderr)
                    return None

        # Load identity
        try:
            # Check if encrypted (naive check via list, or just try loading)
            # We'll just try loading. If it fails with password error, prompt.
            # But load_identity throws ValueError on password fail? No, if encrypted=True and password=None, it raises ValueError.

            # First, check if we need password
            # We can't easily check without parsing JSON, but load_identity handles it.
            # We'll assume we try with None, catch error, prompt.
            passphrase = None

            # Check if file is encrypted to prompt nicely
            # (Optimization: We could peek at the JSON, but let's just try/except)

            # Actually, KeyManager.load_identity raises ValueError("Password required") if needed.
            try:
                keys = km.load_identity(selected_did, None)
            except ValueError as e:
                if "Password required" in str(e) or "Decryption" in str(e):
                    passphrase = getpass.getpass(f"Enter passphrase for {selected_did}: ")
                    keys = km.load_identity(selected_did, passphrase)
                else:
                    raise e

            private_key = keys.private_key_jwk
            did = keys.did  # Update DID if we auto-selected

        except Exception as e:
            print(f"Error loading identity: {e}", file=sys.stderr)
            return None

    if not private_key:
        print("Error: Missing private key. Set VOUCH_PRIVATE_KEY or use --key", file=sys.stderr)
        return None

    if not did:
        print("Error: Missing DID. Set VOUCH_DID or use --did", file=sys.stderr)
        return None

    return private_key, did


def cmd_sign(args: argparse.Namespace) -> int:
    """Sign a message or JSON payload."""
    identity = _signing_identity(args)
    if identity is None:
        return 1
    private_key, did = identity

    try:
        # Build the intent to sign. With --json the message is an intent
        # object; otherwise the plain message becomes the action.
        if args.json:
            try:
                intent = json.loads(args.message)
            except json.JSONDecodeError as e:
                print(f"Error: Invalid JSON message: {e}", file=sys.stderr)
                return 1
        else:
            intent = {"action": args.message}

        # A Vouch Credential requires action, target, and resource. Fill any
        # that the caller did not provide with sensible defaults.
        intent.setdefault("action", "sign")
        intent.setdefault("target", did)
        intent.setdefault("resource", intent["action"])

        if args.header and getattr(args, "parent", None) and is_grant_intent(intent):
            # A sub-grant's output is the grant chain to hand on, which is
            # not one credential and so cannot go in a header.
            print(
                "Error: --header sends one credential; a sub-grant's output is a grant chain "
                "(a JSON list). Drop --header.",
                file=sys.stderr,
            )
            return 1

        # Create signer and issue a Verifiable Credential.
        # The person signing decides how long the credential stays valid.
        valid_seconds = None
        valid_for = getattr(args, "valid_for", None)
        if valid_for:
            from vouch.sidecar import parse_duration

            valid_seconds = parse_duration(valid_for)
            if valid_seconds < 1:
                raise ValueError("--valid-for must be at least one second, for example 10m")

        parent = None
        if getattr(args, "parent", None):
            parent = _read_parent_file(args.parent)
            if parent is None:
                return 1

        signer = Signer(private_key=private_key, did=did)
        credential = signer.sign(
            intent=intent, valid_seconds=valid_seconds, parent_credential=parent
        )
        if parent is not None and is_grant_intent(intent):
            # A sub-grant: its delegatee needs the whole grant chain, root
            # first, the same output as `vouch delegate --parent`.
            from vouch.grant_chain import grant_chain

            credential = grant_chain(parent, credential)
        out = json.dumps(credential, separators=(",", ":"))

        if args.header:
            print(f"Vouch-Credential: {out}")
        else:
            print(out)

        return 0

    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error signing message: {e}", file=sys.stderr)
        return 1


# A credential read from a file is a small JSON document; a larger file is
# not one.
_MAX_CREDENTIAL_FILE_BYTES = 1024 * 1024 + 64 * 1024


def _read_parent_file(path: str) -> Optional[Union[Dict[str, Any], List[Any]]]:
    """A grant file (one grant, a JSON object) or a grant chain file (a JSON
    list of grants, root first). None on error (the error is printed)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read(_MAX_CREDENTIAL_FILE_BYTES + 1)
        if len(text) > _MAX_CREDENTIAL_FILE_BYTES:
            raise ValueError("the file is too large to be a grant or a grant chain")
        parent = json.loads(text)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as e:
        print(f"Error reading {path}: {e}", file=sys.stderr)
        return None
    if not isinstance(parent, (dict, list)):
        print(
            f"Error: {path} is not a grant (a JSON object) or a grant chain (a JSON list)",
            file=sys.stderr,
        )
        return None
    return parent


def cmd_delegate(args: argparse.Namespace) -> int:
    """Issue a delegation grant to another agent's DID.

    Without --parent it writes the grant (a JSON object). With --parent (a
    grant file, or a grant chain file) it signs a sub-grant under it and
    writes the grant chain to hand the delegatee (a JSON list, root first).
    """
    from vouch.grant_chain import grant_chain

    identity = _signing_identity(args)
    if identity is None:
        return 1
    private_key, did = identity

    actions = [a.strip() for a in args.action.split(",") if a.strip()]
    if not actions:
        print("Error: --action names no action", file=sys.stderr)
        return 1
    intent: Dict[str, Any] = {
        "action": actions[0] if len(actions) == 1 else actions,
        "resource": args.resource,
        "delegatee": args.to,
    }
    if args.target:
        intent["target"] = args.target

    parent = None
    if args.parent:
        parent = _read_parent_file(args.parent)
        if parent is None:
            return 1

    try:
        valid_seconds = None
        if args.valid_for:
            from vouch.sidecar import parse_duration

            valid_seconds = parse_duration(args.valid_for)
            if valid_seconds < 1:
                raise ValueError("--valid-for must be at least one second, for example 1h")
        signer = Signer(private_key=private_key, did=did)
        grant = signer.sign(
            intent=intent,
            valid_seconds=valid_seconds or 3600,
            parent_credential=parent,
        )
        out = grant if parent is None else grant_chain(parent, grant)
    except (TypeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    if args.out:
        if not _write_json_file(out, args.out):
            return 1
        kind = "Grant" if parent is None else "Grant chain"
        print(f"{kind} for {args.to} written to: {args.out}")
    else:
        print(json.dumps(out, separators=(",", ":")))
    return 0


def _read_credential_argument(token: str) -> str:
    """The credential text: the argument itself, or the contents of the file
    it names (``vouch verify credential.json``)."""
    if token.lstrip().startswith(("{", "[")) or not os.path.isfile(token):
        return token
    with open(token, "r", encoding="utf-8") as f:
        text = f.read(_MAX_CREDENTIAL_FILE_BYTES + 1)
    if len(text) > _MAX_CREDENTIAL_FILE_BYTES:
        raise ValueError(f"{token} is too large to be a credential")
    return text


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify a Vouch Credential."""
    public_key = args.key or os.environ.get("VOUCH_PUBLIC_KEY")
    # --trust (repeatable); without it the verifier reads VOUCH_TRUSTED_ROOTS,
    # then the list saved with `vouch trust`.
    trusted_roots = list(args.trust) if getattr(args, "trust", None) else None
    # Each run is its own process, so an in-memory replay store would remember
    # nothing from one run to the next: this inspection check does not use one
    # (and so it can also show a long-lived credential such as a certificate).
    no_replay = {"replay_store": False}

    try:
        try:
            credential = json.loads(_read_credential_argument(args.token))
        except (OSError, UnicodeDecodeError, ValueError) as e:
            print(f"Error: credential is not valid JSON: {e}", file=sys.stderr)
            return 1

        if public_key:
            key_source = "the key you supplied"
            outcome = Verifier.verify(
                credential, public_key=public_key, trusted_roots=trusted_roots, **no_replay
            )
        else:
            # No key given: the signature is still checked. Use the key of an
            # identity held in the local keystore, otherwise resolve the
            # issuer's key from its DID (did:key offline, did:web over HTTPS).
            issuer = credential.get("issuer") if isinstance(credential, dict) else None
            local_key = KeyManager().get_public_key(issuer) if isinstance(issuer, str) else None
            if local_key:
                key_source = "your local keystore"
                outcome = Verifier.verify(
                    credential, public_key=local_key, trusted_roots=trusted_roots, **no_replay
                )
            else:
                key_source = "the issuer's DID"
                outcome = resolve_and_verify(credential, trusted_roots=trusted_roots, **no_replay)
        valid, passport = outcome

        if valid and passport:
            if args.json:
                result = {
                    "valid": True,
                    "key_source": key_source,
                    "sub": passport.sub,
                    "iss": passport.iss,
                    "valid_from": passport.valid_from,
                    "valid_until": passport.valid_until,
                    "credential_id": passport.credential_id,
                    "intent": passport.intent,
                }
                if passport.delegation_chain:
                    result["delegation_root"] = passport.delegation_chain[0].issuer
                if passport.parent_grant_digest is not None:
                    result["parent_grant_digest"] = passport.parent_grant_digest
                print(json.dumps(result, indent=2))
            else:
                print("✅ VALID")
                print(f"   Subject: {passport.sub}")
                print(f"   Issuer:  {passport.iss}")
                print(f"   Intent:  {json.dumps(passport.intent)}")
                if passport.delegation_chain:
                    print(f"   Chain:   starts at {passport.delegation_chain[0].issuer}")
                print(f"   Signature checked against {key_source}")
                if passport.parent_grant_digest is not None:
                    # Any digest, an empty string included, makes this a
                    # sub-grant.
                    print(f"   {SUB_GRANT_NOTE}")
            return 0
        else:
            reason = getattr(outcome, "reason", None)
            if args.json:
                print(json.dumps({"valid": False}))
            else:
                print("❌ INVALID")
                if reason:
                    print(f"   Reason: {reason}")
                if (
                    key_source == "the issuer's DID"
                    and reason == "no key to check the signature with"
                ):
                    print(
                        "   If the issuer's key is not published at its DID yet, "
                        "pass it with --key."
                    )
                if reason and reason.startswith("the chain's starting point is not trusted"):
                    print(
                        "   Name the starting point with --trust yourcompany.com, or save it "
                        "once with: vouch trust yourcompany.com"
                    )
                if reason == REASON_PARENT_MISMATCH:
                    print(
                        "   A grant in the chain was not made under the grant before it: "
                        "the chain was cut short or put together from other chains."
                    )
                if isinstance(credential, list):
                    print(f"   {JSON_LIST_HINT}")
            return 1

    except Exception as e:
        print(f"Error verifying credential: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


def cmd_trust(args: argparse.Namespace) -> int:
    """Save, list or remove trusted starting points for delegation chains."""
    from vouch import trusted_roots as roots

    try:
        if args.command == "untrust":
            removed = roots.remove_root(args.root)
            did = roots.normalize_root(args.root)
            if removed:
                print(f"No longer trusted: {did}")
                return 0
            print(f"{did} was not in your trusted roots.")
            return 1
        if args.root:
            did = roots.add_root(args.root)
            print(f"Trusted: {did}")
            print(f"   Saved in {roots.roots_file()}")
            return 0
    except roots.TrustedRootError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: cannot save the trusted roots: {e}", file=sys.stderr)
        return 1

    from_env = roots.env_roots()
    if from_env is not None:
        print(f"{roots.ENV_VAR} is set, so it is used instead of the saved list:")
        for did in from_env:
            print(f"   {did}")
        if not from_env:
            print("   (it names no roots)")
        return 0
    saved = roots.saved_roots()
    if not saved:
        print("No trusted roots saved. Add one with: vouch trust yourcompany.com")
        return 0
    print(f"Trusted roots ({roots.roots_file()}):")
    for did in saved:
        print(f"   {did}")
    return 0


# ---------------------------------------------------------------------------
# Root of Trust for Machine Identity (`vouch root ...`)
#
# Stand up a self-hostable trust anchor for AI agent and robot identity. Anyone
# runs `vouch root init` to create their own root, `vouch root recognize` to
# name an issuer that may attest identities, `vouch root issue-identity` to bind
# an agent DID to real attributes, and `vouch root verify-chain` to check an
# agent against a pinned root fully offline.
# ---------------------------------------------------------------------------


def _load_stored_signer(target_did):
    """Load a stored identity as a Signer, prompting for a passphrase if needed.

    Mirrors the keystore selection in ``cmd_sign``: pick ``target_did`` if
    given, else the single stored identity, else prompt from a numbered list.
    Returns a :class:`Signer`, or None on error (message already printed).
    """
    km = KeyManager()
    identities = km.list_identities()
    if not identities:
        print(
            "Error: No identity found. Run 'vouch root init' to create a root first.",
            file=sys.stderr,
        )
        return None

    selected_did = target_did
    if not selected_did:
        if len(identities) == 1:
            selected_did = identities[0]["did"]
        else:
            print("Multiple identities found:")
            for i, ident in enumerate(identities):
                print(f"{i + 1}. {ident['did']}")
            try:
                choice = int(input("Select identity (number): ")) - 1
                selected_did = identities[choice]["did"]
            except (ValueError, IndexError):
                print("Invalid selection", file=sys.stderr)
                return None

    try:
        try:
            keys = km.load_identity(selected_did, None)
        except ValueError as e:
            if "Password required" in str(e) or "Decryption" in str(e):
                passphrase = getpass.getpass(f"Enter passphrase for {selected_did}: ")
                keys = km.load_identity(selected_did, passphrase)
            else:
                raise
    except Exception as e:
        print(f"Error loading identity: {e}", file=sys.stderr)
        return None

    return Signer.from_keypair(keys)


def _write_json_file(obj, path) -> bool:
    """Write ``obj`` as pretty JSON to ``path``. Returns True on success."""
    try:
        with open(path, "w") as f:
            json.dump(obj, f, indent=2)
        return True
    except OSError as e:
        print(f"Error writing {path}: {e}", file=sys.stderr)
        return False


def _read_json_file(path):
    """Load and parse a JSON file. Returns the object, or None on error."""
    try:
        with open(path, "r") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error reading {path}: {e}", file=sys.stderr)
        return None


def cmd_root_init(args: argparse.Namespace) -> int:
    """Create a Vouch root identity and write its self-issued Root of Trust credential."""
    from vouch.root_of_trust import build_root_of_trust, generate_did_key_identity

    try:
        if args.domain:
            keys = generate_identity(args.domain)
        else:
            keys = generate_did_key_identity()
    except Exception as e:
        print(f"Error generating root identity: {e}", file=sys.stderr)
        return 1

    print("Vouch root of trust created")
    print(f"Root DID: {keys.did}")

    km = KeyManager()

    # Non-interactive when --yes is passed or stdin is not a TTY (CI, pipes), so
    # the command never hangs waiting for a passphrase.
    non_interactive = getattr(args, "yes", False) or not sys.stdin.isatty()
    if non_interactive:
        passphrase = None
    else:
        print("\nSecure storage")
        passphrase = getpass.getpass(
            f"Enter passphrase for {keys.did} (leave empty for no encryption): "
        )
        confirm = getpass.getpass("Confirm passphrase: ") if passphrase else ""
        if passphrase != confirm:
            print("Error: passphrases do not match", file=sys.stderr)
            return 1

    try:
        km.save_identity(keys, passphrase if passphrase else None)
        print(f"Root identity saved to: {km._get_filename(keys.did)}")
        if not passphrase:
            print("Warning: root key saved in plain text. Use a passphrase to encrypt it.")
    except Exception as e:
        print(f"Error saving root identity: {e}", file=sys.stderr)
        return 1

    signer = Signer.from_keypair(keys)
    try:
        credential = build_root_of_trust(
            signer,
            name=args.name,
            scope=args.scope or None,
        )
    except Exception as e:
        print(f"Error building Root of Trust credential: {e}", file=sys.stderr)
        return 1

    out_path = args.out or "root-of-trust.json"
    if not _write_json_file(credential, out_path):
        return 1
    print(f"Root of Trust credential written to: {out_path}")

    if args.reference:
        print(
            "\nReference root notice:\n"
            "  This is a self-hosted reference root for testing and evaluation.\n"
            "  It is not a vetted production authority. Verifiers must pin this\n"
            f"  root DID out of band before trusting it:\n    {keys.did}"
        )

    return 0


def cmd_root_recognize(args: argparse.Namespace) -> int:
    """Sign a recognized-issuer credential from the root."""
    from vouch.root_of_trust import build_recognized_issuer

    if not args.issuer:
        print("Error: --issuer DID is required", file=sys.stderr)
        return 1

    signer = _load_stored_signer(args.root_did)
    if signer is None:
        return 1

    actions = None
    if args.actions:
        actions = [a.strip() for a in args.actions.split(",") if a.strip()]

    try:
        credential = build_recognized_issuer(
            signer,
            issuer_did=args.issuer,
            recognized_actions=actions,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    out_path = args.out or "recognition.json"
    if not _write_json_file(credential, out_path):
        return 1

    print("Recognized-issuer credential created")
    print(f"Root DID:   {signer.did}")
    print(f"Issuer DID: {args.issuer}")
    print(f"Written to: {out_path}")
    return 0


def cmd_root_issue_identity(args: argparse.Namespace) -> int:
    """Sign an agent identity credential from a recognized issuer."""
    from vouch.root_of_trust import build_agent_identity

    if not args.subject:
        print("Error: --subject DID is required", file=sys.stderr)
        return 1

    attributes = {}
    for item in args.attr or []:
        if "=" not in item:
            print(f"Error: --attr must be KEY=VALUE, got {item!r}", file=sys.stderr)
            return 1
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            print(f"Error: --attr key is empty in {item!r}", file=sys.stderr)
            return 1
        attributes[key] = value
    if not attributes:
        print("Error: at least one --attr KEY=VALUE is required", file=sys.stderr)
        return 1

    signer = _load_stored_signer(args.issuer_did)
    if signer is None:
        return 1

    try:
        credential = build_agent_identity(
            signer,
            subject_did=args.subject,
            attributes=attributes,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    out_path = args.out or "identity.json"
    if not _write_json_file(credential, out_path):
        return 1

    print("Agent identity credential created")
    print(f"Issuer DID:  {signer.did}")
    print(f"Subject DID: {args.subject}")
    print(f"Attributes:  {json.dumps(attributes)}")
    print(f"Written to:  {out_path}")
    return 0


def cmd_root_verify_chain(args: argparse.Namespace) -> int:
    """Verify an agent identity against a pinned Vouch root DID."""
    from vouch.root_of_trust import verify_identity_chain

    identity = _read_json_file(args.identity)
    if identity is None:
        return 1
    recognition = _read_json_file(args.recognition)
    if recognition is None:
        return 1

    action_credential = None
    if args.action:
        action_credential = _read_json_file(args.action)
        if action_credential is None:
            return 1

    root_credential = None
    if args.root_cred:
        root_credential = _read_json_file(args.root_cred)
        if root_credential is None:
            return 1

    result = verify_identity_chain(
        identity,
        recognition,
        trusted_root=args.root,
        action_credential=action_credential,
        root_credential=root_credential,
        required_action=args.action_required,
    )

    if result.ok:
        print("Identity chain verified")
        print(f"Agent DID:  {result.agent_did}")
        print(f"Issuer DID: {result.issuer_did}")
        print(f"Root DID:   {result.root_did}")
        print(f"Attributes: {json.dumps(result.attributes)}")
        return 0

    print(f"Identity chain rejected: {result.reason}", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# One-command enroll and root-anchored verify (`vouch agent ...`)
#
# `vouch agent enroll` is the local self-host path: the operator holds the
# recognized issuer key, attests an agent DID, and writes a portable identity
# bundle. `vouch agent verify` pins a root DID and checks a bundle offline. A
# hosted issuer service (where a provider signs attestations for you) is a
# separate path and is not what these commands do.
# ---------------------------------------------------------------------------


def cmd_agent_enroll(args: argparse.Namespace) -> int:
    """Enroll an agent and write a portable identity bundle.

    Loads or mints the agent identity, has the recognized issuer attest it, then
    packages the identity plus the issuer recognition into one bundle a verifier
    can check against a pinned root. The issuer is always a parameter (the
    operator's own recognized issuer key), never a hardcoded authority.
    """
    from vouch.root_of_trust import (
        build_agent_identity,
        build_identity_bundle,
        generate_did_key_identity,
    )

    # 1. Determine the agent DID. If none was supplied, mint a fresh did:key
    #    agent identity, save it to the keystore, and print its DID.
    agent_did = args.agent_did
    if not agent_did:
        try:
            agent_keys = generate_did_key_identity()
        except Exception as e:
            print(f"Error generating agent identity: {e}", file=sys.stderr)
            return 1

        km = KeyManager()
        non_interactive = getattr(args, "yes", False) or not sys.stdin.isatty()
        if non_interactive:
            passphrase = None
        else:
            passphrase = getpass.getpass(
                f"Enter passphrase for {agent_keys.did} (leave empty for no encryption): "
            )
            confirm = getpass.getpass("Confirm passphrase: ") if passphrase else ""
            if passphrase != confirm:
                print("Error: passphrases do not match", file=sys.stderr)
                return 1

        try:
            km.save_identity(agent_keys, passphrase if passphrase else None)
        except Exception as e:
            print(f"Error saving agent identity: {e}", file=sys.stderr)
            return 1

        agent_did = agent_keys.did
        print(f"Generated agent identity: {agent_did}")
        if not passphrase:
            print("Warning: agent key saved in plain text. Use a passphrase to encrypt it.")

    # 2. Parse the identity attributes to bind (owner, model, and so on).
    attributes = {}
    for item in args.attr or []:
        if "=" not in item:
            print(f"Error: --attr must be KEY=VALUE, got {item!r}", file=sys.stderr)
            return 1
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            print(f"Error: --attr key is empty in {item!r}", file=sys.stderr)
            return 1
        attributes[key] = value
    if not attributes:
        print("Error: at least one --attr KEY=VALUE is required", file=sys.stderr)
        return 1

    # 3. Load the recognized issuer signer. This is a parameter (the operator's
    #    own issuer key from the keystore), never a fixed authority.
    signer = _load_stored_signer(args.issuer_did)
    if signer is None:
        return 1

    # 4. Load the recognition that proves this issuer is recognized by a root,
    #    so the bundle is verifiable against that root.
    recognition = _read_json_file(args.recognition)
    if recognition is None:
        return 1

    action_credential = None
    if args.action:
        action_credential = _read_json_file(args.action)
        if action_credential is None:
            return 1

    # 5. Attest the agent identity and package the bundle.
    try:
        identity = build_agent_identity(signer, subject_did=agent_did, attributes=attributes)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    bundle = build_identity_bundle(
        identity=identity,
        recognition=recognition,
        action=action_credential,
    )

    out_path = args.out or "identity-bundle.json"
    if not _write_json_file(bundle, out_path):
        return 1

    print("Agent enrolled")
    print(f"Agent DID:  {agent_did}")
    print(f"Issuer DID: {signer.did}")
    print(f"Bundle:     {out_path}")
    return 0


def cmd_agent_verify(args: argparse.Namespace) -> int:
    """Verify a portable identity bundle against a pinned root DID."""
    from vouch.root_of_trust import verify_bundle

    root = args.root or os.environ.get("VOUCH_TRUSTED_ROOT")
    if not root:
        print(
            "Error: a root DID is required. Pass --root or set VOUCH_TRUSTED_ROOT.",
            file=sys.stderr,
        )
        return 1

    bundle = _read_json_file(args.bundle)
    if bundle is None:
        return 1

    result = verify_bundle(
        bundle,
        trusted_root=root,
        required_action=args.action_required,
    )

    if result.ok:
        print("Identity bundle verified")
        print(f"Agent DID:  {result.agent_did}")
        print(f"Issuer DID: {result.issuer_did}")
        print(f"Root DID:   {result.root_did}")
        print(f"Attributes: {json.dumps(result.attributes)}")
        return 0

    print(f"Identity bundle rejected: {result.reason}", file=sys.stderr)
    return 1


def _export_vouch_key_to_ssh() -> tuple[str, str]:
    """Export Vouch identity to SSH key format.

    Returns:
        Tuple of (public_key_ssh, did)
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key_json = os.environ.get("VOUCH_PRIVATE_KEY")

    if not private_key_json:
        # Generate new key if none exists
        key = jwk.JWK.generate(kty="OKP", crv="Ed25519")
        private_key_json = key.export_private()
    else:
        key = jwk.JWK.from_json(private_key_json)

    # Convert JWK to cryptography key for SSH export
    # Export the key as JSON and parse for 'd' parameter
    key_dict = json.loads(key.export_private())
    d_bytes = base64.urlsafe_b64decode(key_dict.get("d") + "==")

    private_key = Ed25519PrivateKey.from_private_bytes(d_bytes)

    # Export to OpenSSH format
    ssh_public = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.OpenSSH, format=serialization.PublicFormat.OpenSSH
        )
        .decode()
        + " vouch-protocol"
    )

    ssh_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    # Save keys
    SSH_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SSH_KEY_PATH.write_text(ssh_public + "\n")
    PRIVATE_KEY_PATH.write_text(ssh_private)
    PRIVATE_KEY_PATH.chmod(0o600)

    # The trailer names the signing key itself: its did:key carries the whole
    # key, so a verifier binds the trailer to the commit's signature exactly.
    from vouch.verification import did_key_of_ed25519

    raw_public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ssh_public, did_key_of_ed25519(raw_public_bytes)


def _configure_git_signing(ssh_key_path: str, did: str) -> None:
    """Configure git to use SSH key for signing."""
    commands = [
        ["git", "config", "--global", "user.signingkey", ssh_key_path],
        ["git", "config", "--global", "gpg.format", "ssh"],
        ["git", "config", "--global", "commit.gpgsign", "true"],
        ["git", "config", "--global", "vouch.did", did],
    ]
    for cmd in commands:
        subprocess.run(cmd, check=True, capture_output=True)


def _install_commit_hook(skip_trailer: bool = False) -> bool:
    """Install prepare-commit-msg hook for Vouch trailers.

    Returns:
        True if hook was installed, False otherwise
    """
    if skip_trailer:
        return False

    # Find git directory
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--git-dir"], capture_output=True, text=True, check=True
        )
        git_dir = Path(result.stdout.strip())
    except subprocess.CalledProcessError:
        return False  # Not in a git repo

    hook_path = git_dir / "hooks" / "prepare-commit-msg"

    if hook_path.exists():
        # Append to existing hook
        existing = hook_path.read_text()
        if "Vouch Protocol" not in existing:
            hook_path.write_text(existing + "\n" + PREPARE_COMMIT_MSG_HOOK)
            print("   Appended Vouch trailer to existing hook")
    else:
        hook_path.write_text(PREPARE_COMMIT_MSG_HOOK)
        hook_path.chmod(0o755)
        print("   Installed new prepare-commit-msg hook")

    return True


def _inject_readme_badge() -> bool:
    """Inject Vouch badge into README.md if user agrees."""
    readme_path = Path("README.md")
    if not readme_path.exists():
        return False

    response = input("\n🏷️  Add 'Protected by Vouch' badge to README.md? [Y/n]: ").strip().lower()
    if response == "n":
        return False

    content = readme_path.read_text()
    if "Protected by Vouch" in content:
        print("   Badge already present in README")
        return False

    # Find first heading or add at top
    lines = content.split("\n")
    insert_idx = 0
    for i, line in enumerate(lines):
        if line.startswith("# "):
            insert_idx = i + 1
            break

    lines.insert(insert_idx, "")
    lines.insert(insert_idx + 1, VOUCH_BADGE_MARKDOWN)
    lines.insert(insert_idx + 2, "")

    readme_path.write_text("\n".join(lines))
    print("   ✅ Badge added to README.md")
    return True


def _upload_ssh_key(ssh_public: str) -> None:
    """Upload SSH key to GitHub via gh CLI or browser fallback."""
    # Check if gh CLI is available
    try:
        subprocess.run(["gh", "--version"], capture_output=True, check=True)
        gh_available = True
    except (subprocess.CalledProcessError, FileNotFoundError):
        gh_available = False

    if gh_available:
        print("\n🔑 Uploading signing key to GitHub...")
        try:
            result = subprocess.run(
                [
                    "gh",
                    "ssh-key",
                    "add",
                    str(SSH_KEY_PATH),
                    "--type",
                    "signing",
                    "--title",
                    "Vouch Protocol Identity",
                ],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                print("   ✅ SSH key uploaded to GitHub!")
                return
            else:
                print(f"   ⚠️  gh upload failed: {result.stderr.strip()}")
        except Exception as e:
            print(f"   ⚠️  gh upload failed: {e}")

    # Fallback: browser + manual
    print("\n📋 Add this SSH key to GitHub manually:")
    print("=" * 60)
    print(ssh_public)
    print("=" * 60)
    print("\n1. Opening GitHub SSH settings...")
    webbrowser.open("https://github.com/settings/ssh/new")
    print("2. Select 'Signing Key' as the Key type")
    print("3. Paste the key above and save")


def cmd_git_init(args: argparse.Namespace) -> int:
    """Configure SSH signing and Vouch branding for git."""
    print("🚀 Vouch Git Workflow Setup\n")

    try:
        # Step 1: Export SSH key
        print("1️⃣  Exporting Vouch identity to SSH key...")
        ssh_public, did = _export_vouch_key_to_ssh()
        print(f"   Key saved to: {SSH_KEY_PATH}")
        print(f"   DID: {did}")

        # Step 2: Configure git
        print("\n2️⃣  Configuring git for SSH signing...")
        _configure_git_signing(str(SSH_KEY_PATH), did)
        print("   ✅ Git configured: commit.gpgsign=true, gpg.format=ssh")

        # Step 3: Upload to GitHub
        _upload_ssh_key(ssh_public)

        # Step 4: Install hook (optional)
        if not args.no_trailer:
            print("\n3️⃣  Installing commit trailer hook...")
            _install_commit_hook(skip_trailer=False)

        # Step 5: Badge injection (optional)
        if not args.no_badge:
            _inject_readme_badge()

        print("\n" + "=" * 60)
        print("✅ Vouch Git Workflow configured!")
        print("   All future commits will be signed and show ✅ Verified on GitHub")
        print("=" * 60)

        return 0

    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        return 1


def cmd_git_status(args: argparse.Namespace) -> int:
    """Show current Vouch git signing configuration."""
    print("🔍 Vouch Git Status\n")

    # Check SSH key
    if SSH_KEY_PATH.exists():
        print(f"✅ SSH Key: {SSH_KEY_PATH}")
        # Show fingerprint
        try:
            result = subprocess.run(
                ["ssh-keygen", "-lf", str(SSH_KEY_PATH)], capture_output=True, text=True
            )
            if result.returncode == 0:
                print(f"   Fingerprint: {result.stdout.strip()}")
        except Exception:
            pass
    else:
        print("❌ SSH Key: Not configured")

    # Check git config
    configs = [
        ("user.signingkey", "Signing Key"),
        ("gpg.format", "GPG Format"),
        ("commit.gpgsign", "Auto-sign"),
        ("vouch.did", "Vouch DID"),
    ]

    print("\n📝 Git Configuration:")
    for key, label in configs:
        try:
            result = subprocess.run(
                ["git", "config", "--global", "--get", key], capture_output=True, text=True
            )
            value = result.stdout.strip() if result.returncode == 0 else "Not set"
            status = "✅" if result.returncode == 0 else "❌"
            print(f"   {status} {label}: {value}")
        except Exception:
            print(f"   ❌ {label}: Error checking")

    # Check hook
    try:
        result = subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True, text=True)
        if result.returncode == 0:
            hook_path = Path(result.stdout.strip()) / "hooks" / "prepare-commit-msg"
            if hook_path.exists() and "Vouch" in hook_path.read_text():
                print("\n✅ Commit Hook: Installed")
            else:
                print("\n❌ Commit Hook: Not installed")
    except Exception:
        print("\n⚠️  Commit Hook: Not in a git repository")

    return 0


def cmd_git_verify(args: argparse.Namespace) -> int:
    """Verify commit signatures match their Vouch-DID trailers.

    Uses vouch.verification: git's exit code decides the signature, and the
    trailer must be the did:key of the key that signed the commit. An older
    short ``did:vouch:`` trailer is reported as legacy, never as verified.
    """
    from vouch.verification import verify_commit_vouch_signature

    verbose = getattr(args, "verbose", False)

    if hasattr(args, "commit") and args.commit:
        # Single commit verification
        commits = [args.commit]
    else:
        # Get recent commits
        count = getattr(args, "count", 10)
        result = subprocess.run(
            ["git", "log", f"-{int(count)}", "--format=%H"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            print("❌ Error: Not in a git repository", file=sys.stderr)
            return 1
        commits = [h.strip() for h in result.stdout.strip().split("\n") if h.strip()]

    if not commits:
        print("No commits to verify")
        return 0

    print(f"🔐 Verifying Vouch signatures for {len(commits)} commit(s)...\n")

    verified = 0
    failed = 0
    skipped = 0
    legacy = 0

    for commit_hash in commits:
        short_hash = commit_hash[:8]
        verification = verify_commit_vouch_signature(
            commit_hash, SSH_KEY_PATH if SSH_KEY_PATH.exists() else None
        )
        subject = ""
        if verification.error != "Not a commit":
            result = subprocess.run(
                ["git", "log", "-1", "--format=%s", commit_hash, "--"],
                capture_output=True,
                text=True,
            )
            subject = result.stdout.strip()[:50] if result.returncode == 0 else ""

        if verification.verified:
            verified += 1
            print(f"  ✅ {short_hash} - {subject}")
            if verbose:
                print(f"     Vouch-DID: {verification.trailer_did}")
        elif verification.trailer_did is None and verification.error != "Not a commit":
            skipped += 1
            if verbose:
                print(f"  ⏭️  {short_hash} - {subject}")
                print("     No Vouch-DID trailer (skipped)")
        elif verification.legacy:
            legacy += 1
            print(f"  ⚪ {short_hash} - {subject}")
            print("     Legacy short Vouch-DID trailer: not bound to the signing key")
        else:
            failed += 1
            print(f"  ❌ {short_hash} - {subject}")
            if verification.error:
                print(f"     Error: {verification.error}")

    print("\n📊 Results:")
    print(f"   ✅ Verified: {verified}")
    if legacy > 0:
        print(f"   ⚪ Legacy trailers (not bound): {legacy}")
    if skipped > 0:
        print(f"   ⏭️  Skipped (no trailer): {skipped}")
    if failed > 0:
        print(f"   ❌ Failed: {failed}")

    strict = getattr(args, "strict", False)
    if strict and failed > 0:
        print(f"\n❌ FAILED: {failed} commit(s) failed verification")
        return 1

    if verified > 0 and failed == 0:
        print("\n✅ All Vouch-signed commits verified!")

    return 0


def cmd_media_sign(args: argparse.Namespace) -> int:
    """Sign an image with Vouch signature (native by default, or C2PA with --c2pa)."""

    # Check if C2PA mode requested
    if getattr(args, "c2pa", False):
        return _cmd_media_sign_c2pa(args)

    # Default: Use native Vouch signing (no certificates needed!)
    return _cmd_media_sign_native(args)


def _cmd_media_sign_native(args: argparse.Namespace) -> int:
    """Sign an image with native Vouch signature (no certificates)."""
    try:
        from vouch.media.native import (
            sign_image_native,
            generate_keypair,
            truncate_did,
            generate_verify_shortlink,
        )

        source_path = Path(args.image)
        if not source_path.exists():
            print(f"❌ Error: File not found: {source_path}", file=sys.stderr)
            return 1

        # Get identity from args or environment
        display_name = args.name or os.environ.get("VOUCH_DISPLAY_NAME", "Anonymous")
        email = args.email or os.environ.get("VOUCH_EMAIL")

        # Generate or load keypair
        private_key_json = args.key or os.environ.get("VOUCH_PRIVATE_KEY")

        if private_key_json:
            # Load from JWK
            key = jwk.JWK.from_json(private_key_json)
            private_bytes = base64.urlsafe_b64decode(key.d + "==")
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            private_key = Ed25519PrivateKey.from_private_bytes(private_bytes)
            did = args.did or os.environ.get(
                "VOUCH_DID",
                f"did:key:temp_{hashlib.sha256(display_name.encode()).hexdigest()[:16]}",
            )
        else:
            # Generate ephemeral keypair
            private_key, did = generate_keypair()
            print(
                "⚠️  Generated ephemeral keypair (set VOUCH_PRIVATE_KEY for persistent identity)",
                file=sys.stderr,
            )

        # Sign the image
        output_path = (
            args.output or source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
        )

        result = sign_image_native(
            source_path=source_path,
            private_key=private_key,
            did=did,
            display_name=display_name,
            email=email,
            credential_type="PRO" if args.pro else "FREE",
            output_path=output_path,
        )

        if result.success:
            # Show any warnings first
            if result.warning:
                print(result.warning, file=sys.stderr)

            print("✅ Image signed successfully!")
            print(f"   Source: {result.source_path}")
            print(f"   Output: {result.output_path}")
            print(f"   Sidecar: {result.sidecar_path}")
            print("\n🔐 Signer:")
            print(f"   Name:   {result.signature.display_name}")
            if result.signature.email:
                print(f"   Email:  {result.signature.email}")
            print(f"   DID:    {truncate_did(result.signature.did)}")
            print(f"   Tier:   {result.signature.credential_type}")
            print("\n📋 Claim:")
            print(f"   Type:   {result.signature.claim_type.upper()}")
            print(f"   Chain:  {result.signature.chain_id}")
            print(f"   Depth:  {result.signature.chain_depth}")
            print(f"   Trust:  {result.signature.chain_strength:.0%}")
            print(f"\n🔗 Verify: {generate_verify_shortlink(result.signature)}")
            return 0
        else:
            print(f"❌ Error signing image: {result.error}", file=sys.stderr)
            return 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def _cmd_media_sign_c2pa(args: argparse.Namespace) -> int:
    """Sign an image with C2PA manifest containing Vouch identity."""
    try:
        from vouch.media.c2pa import (
            MediaSigner,
            VouchIdentity,
            generate_self_signed_certificate,
            C2PA_AVAILABLE,
        )

        if not C2PA_AVAILABLE:
            print(
                "❌ Error: c2pa-python is required. Install with: pip install c2pa-python",
                file=sys.stderr,
            )
            return 1

        source_path = Path(args.image)
        if not source_path.exists():
            print(f"❌ Error: File not found: {source_path}", file=sys.stderr)
            return 1

        # Get identity from args or environment
        display_name = args.name or os.environ.get("VOUCH_DISPLAY_NAME", "Anonymous")
        email = args.email or os.environ.get("VOUCH_EMAIL")
        did = args.did or os.environ.get(
            "VOUCH_DID", f"did:key:temp_{hashlib.sha256(display_name.encode()).hexdigest()[:16]}"
        )

        # Load C2PA test certificates for development
        # These are ES256 (ECDSA P-256) certificates from c2pa-python repo
        certs_dir = Path(__file__).parent / "media" / "certs"
        cert_path = certs_dir / "es256_certs.pem"
        key_path = certs_dir / "es256_private.key"

        if not cert_path.exists() or not key_path.exists():
            print("❌ Error: C2PA test certificates not found.", file=sys.stderr)
            print("   Expected files at:", file=sys.stderr)
            print(f"   - {cert_path}", file=sys.stderr)
            print(f"   - {key_path}", file=sys.stderr)
            return 1

        print("⚠️  Using C2PA test certificates (FOR DEVELOPMENT ONLY)", file=sys.stderr)

        certificate_chain = cert_path.read_bytes()
        private_key_pem = key_path.read_bytes()

        # Create identity
        identity = VouchIdentity(
            did=did,
            display_name=display_name,
            email=email,
            credential_type="PRO" if args.pro else "FREE",
        )

        # Sign using ES256 (test certs) with callback-based signing
        import c2pa
        import c2pa.c2pa as c2pa_lib
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        # Load private key for callback
        from cryptography.hazmat.primitives import serialization

        private_key = serialization.load_pem_private_key(private_key_pem, password=None)

        # Create signing callback
        def sign_callback(data: bytes) -> bytes:
            return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

        # Create signer with tsa_url=None for offline signing
        signer = c2pa_lib.create_signer(
            callback=sign_callback,
            alg=c2pa.C2paSigningAlg.ES256,
            certs=certificate_chain.decode("utf-8"),
            tsa_url=None,
        )

        # Build the manifest
        manifest_json = {
            "claim_generator": "Vouch Protocol/1.0.0",
            "claim_generator_info": [
                {
                    "name": "Vouch Protocol",
                    "version": "1.0.0",
                }
            ],
            "title": args.title or source_path.name,
            "assertions": [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.created",
                                "softwareAgent": "Vouch Protocol/1.0.0",
                            }
                        ]
                    },
                },
                identity.to_assertion(),
            ],
        }

        output_path = (
            args.output or source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
        )

        # Sign the file
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            manifest_bytes = c2pa_lib.sign_file(
                source_path=source_path,
                dest_path=str(output_path),
                manifest=json.dumps(manifest_json),
                signer_or_info=signer,
                return_manifest_as_bytes=True,
            )

        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()[:16]

        print("✅ Image signed successfully!")
        print(f"   Source: {source_path}")
        print(f"   Output: {output_path}")
        print(f"   Signer: {identity.display_name}")
        if identity.email:
            print(f"   Email:  {identity.email}")
        print(f"   DID:    {identity.did}")
        print(f"   Hash:   {manifest_hash}")
        return 0

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def cmd_media_verify(args: argparse.Namespace) -> int:
    """Verify an image's Vouch signature (native by default, or C2PA with --c2pa)."""

    # Check if C2PA mode requested
    if getattr(args, "c2pa", False):
        return _cmd_media_verify_c2pa(args)

    # Default: Use native Vouch verification
    return _cmd_media_verify_native(args)


def _cmd_media_verify_native(args: argparse.Namespace) -> int:
    """Verify an image's native Vouch signature."""
    try:
        from vouch.media.native import verify_image_native, truncate_did

        image_path = Path(args.image)
        if not image_path.exists():
            print(f"❌ Error: File not found: {image_path}", file=sys.stderr)
            return 1

        result = verify_image_native(image_path)

        if args.json:
            output = {
                "is_valid": result.is_valid,
                "source": result.source,
                "error": result.error,
            }
            if result.signature:
                output["signer"] = {
                    "did": result.signature.did,
                    "display_name": result.signature.display_name,
                    "email": result.signature.email,
                    "credential_type": result.signature.credential_type,
                    "timestamp": result.signature.timestamp,
                }
                output["claim"] = {
                    "type": result.signature.claim_type,
                    "chain_id": result.signature.chain_id,
                    "chain_depth": result.signature.chain_depth,
                    "trust_strength": result.signature.chain_strength,
                }
            print(json.dumps(output, indent=2))
        else:
            if result.is_valid:
                print("✅ Valid Vouch signature found!")
                print(f"   Source: {result.source}")

                if result.signature:
                    print("\n🔐 Signer:")
                    print(f"   Name:  {result.signature.display_name}")
                    if result.signature.email:
                        print(f"   Email: {result.signature.email}")
                    print(f"   DID:   {truncate_did(result.signature.did)}")
                    print(f"   Tier:  {result.signature.credential_type}")
                    print("\n📋 Claim:")
                    print(f"   Type:  {result.signature.claim_type.upper()}")
                    print(f"   Chain: {result.signature.chain_id}")
                    print(f"   Depth: {result.signature.chain_depth}")
                    print(f"   Trust: {result.signature.chain_strength:.0%}")

                    # Show org credentials if present
                    if result.signature.credentials:
                        print("\n🏢 Organization:")
                        for cred in result.signature.credentials:
                            issuer_name = cred.get("issuer_name") or cred.get("issuer", "Unknown")
                            role = cred.get("role", "Unknown")
                            dept = cred.get("department")
                            expiry = cred.get("expiry", "N/A")

                            if dept:
                                print(f"   {issuer_name} ({dept})")
                            else:
                                print(f"   {issuer_name}")
                            print(f"   Role:   {role}")
                            print(f"   Expiry: {expiry[:10] if len(expiry) > 10 else expiry}")
            else:
                print("❌ No valid Vouch signature found")
                if result.error:
                    print(f"   Error: {result.error}")

        return 0 if result.is_valid else 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def _cmd_media_verify_c2pa(args: argparse.Namespace) -> int:
    """Verify an image's C2PA manifest and extract Vouch identity."""
    try:
        from vouch.media.c2pa import MediaVerifier, C2PA_AVAILABLE

        if not C2PA_AVAILABLE:
            print(
                "❌ Error: c2pa-python is required. Install with: pip install c2pa-python",
                file=sys.stderr,
            )
            return 1

        image_path = Path(args.image)
        if not image_path.exists():
            print(f"❌ Error: File not found: {image_path}", file=sys.stderr)
            return 1

        verifier = MediaVerifier()
        result = verifier.verify_image(image_path)

        if args.json:
            output = {
                "is_valid": result.is_valid,
                "claim_generator": result.claim_generator,
                "signed_at": result.signed_at,
                "error": result.error,
            }
            if result.signer_identity:
                output["signer"] = {
                    "did": result.signer_identity.did,
                    "display_name": result.signer_identity.display_name,
                    "email": result.signer_identity.email,
                    "credential_type": result.signer_identity.credential_type,
                }
            print(json.dumps(output, indent=2))
        else:
            if result.is_valid:
                print("✅ Valid C2PA manifest found!")
                print(f"   Claim Generator: {result.claim_generator}")
                if result.signed_at:
                    print(f"   Signed At: {result.signed_at}")

                if result.signer_identity:
                    print("\n🔐 Vouch Identity:")
                    print(f"   Name:  {result.signer_identity.display_name}")
                    if result.signer_identity.email:
                        print(f"   Email: {result.signer_identity.email}")
                    print(f"   DID:   {result.signer_identity.did}")
                    print(f"   Tier:  {result.signer_identity.credential_type}")
                else:
                    print("\n⚠️  No Vouch identity assertion found (standard C2PA manifest)")
            else:
                print("❌ No valid C2PA manifest found")
                if result.error:
                    print(f"   Error: {result.error}")

        return 0 if result.is_valid else 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def cmd_trifecta(args) -> int:
    """Check an agent's capability set for the lethal trifecta.

    Flags a set that combines private-data access, untrusted-input exposure,
    and an exfiltration vector. Exits non-zero when the trifecta is present.
    """
    import json as _json
    from vouch import trifecta

    if args.scopes:
        caps = [s.strip() for s in args.scopes.split(",") if s.strip()]
        result = trifecta.analyze(caps)
    elif args.path:
        try:
            credential = _json.loads(Path(args.path).read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Could not read credential: {exc}")
            return 2
        result = trifecta.analyze_credential(credential)
    else:
        print("Provide a credential file path or --scopes a,b,c")
        return 2

    if args.json:
        print(_json.dumps(result.to_dict(), indent=2))
    elif result.lethal:
        print("LETHAL TRIFECTA present. This capability set is dangerous:")
        for category in trifecta.CATEGORIES:
            caps = result.contributing.get(category, [])
            print(f"  {category}: {', '.join(caps)}")
        print("Remove one leg (private data, untrusted input, or exfiltration) to break it.")
    else:
        present = ", ".join(sorted(result.present)) or "none"
        print(
            f"No lethal trifecta. Present: {present}. Missing: {', '.join(sorted(result.missing))}."
        )

    return 1 if result.lethal else 0


def cmd_grade(args) -> int:
    """Grade one agent's trust posture and optionally emit an embeddable badge."""
    import json as _json
    from vouch import grade as grading

    report = grading.grade_domain(args.domain, timeout=args.timeout)

    if args.badge:
        Path(args.badge).write_text(grading.badge_svg(report), encoding="utf-8")

    if args.json:
        print(_json.dumps(report.to_dict(), indent=2))
        return 0

    print(f"Agent Trust grade for {report.domain}: {report.grade}  ({report.score}/100)")
    if report.signals.get("did"):
        print(f"  identity   : {report.signals['did']}")
    if report.signals.get("method"):
        print(f"  key        : {report.signals['method']}")
    reasons = report.signals.get("reasons") or {}

    def _why(key: str) -> str:
        return f"  ({reasons[key]})" if reasons.get(key) else ""

    print(f"  post-quantum: {'yes' if report.signals.get('pq_ready') else 'no'}{_why('pq_ready')}")
    print(
        f"  revocation  : {'yes' if report.signals.get('has_revocation') else 'no'}"
        f"{_why('has_revocation')}"
    )
    print(f"  agent card  : {report.signals.get('card_identity', 'no')}{_why('card_identity')}")
    if report.fixes:
        print("\nTo raise your grade:")
        for i, fix in enumerate(report.fixes, 1):
            print(f"  {i}. {fix}")
    if args.badge:
        print(f"\nBadge written to {args.badge}")
    return 0


def cmd_scan(args) -> int:
    """Scan a path for Vouch-shaped private key material.

    Implements the OSS detection stage of PAD-058. Use in pre-commit
    hooks, CI gates, or one-off audits.
    """
    from vouch.scan import scan_path, Severity
    from vouch.scan.detector import (
        findings_to_json,
        findings_to_text,
        has_severity_at_or_above,
    )

    try:
        findings = scan_path(args.path)
    except FileNotFoundError as e:
        print(f"vouch scan: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(findings_to_json(findings))
    else:
        print(findings_to_text(findings))

    threshold = Severity(args.exit_nonzero_on)
    if has_severity_at_or_above(findings, threshold):
        return 1
    return 0


def cmd_run(args) -> int:
    """Run a command inside a file-access fence (``vouch run -- <command>``).

    The command can reach its workspace, the system runtime folders, and the
    paths listed on the command line. The kernel refuses everything else,
    including the Vouch Protocol key store.
    """
    from vouch import fence

    command = list(args.agent_command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print(
            "vouch run: give the command after --, for example: vouch run -- python agent.py",
            file=sys.stderr,
        )
        return fence.EXIT_LAUNCHER_ERROR

    policy = fence.FencePolicy(
        workspace=args.workspace,
        read_only=tuple(args.ro),
        read_execute=tuple(args.rx),
        read_write=tuple(args.rw),
        protect=tuple(args.protect),
        drop_env=tuple(args.drop_env),
        system_paths=not args.no_system_paths,
    )
    try:
        if args.plan:
            plan = fence.plan_fence(command, policy)
            print(json.dumps(plan.to_dict(), indent=2, sort_keys=True))
            return 0
        return fence.run_fenced(
            command,
            policy,
            allow_unfenced=args.allow_unfenced,
            report_path=args.report,
        )
    except fence.FenceCommandNotFoundError as e:
        print(f"vouch run: {e}", file=sys.stderr)
        return fence.EXIT_NOT_FOUND
    except fence.FenceStartError as e:
        print(f"vouch run: could not start the command: {e}", file=sys.stderr)
        if "Permission denied" in str(e):
            print(
                "vouch run: if the program or its interpreter lives outside the fence, "
                "allow its folder with --rx",
                file=sys.stderr,
            )
        return fence.EXIT_CANNOT_START
    except fence.FenceUnavailableError as e:
        print(f"vouch run: {e}. Pass --allow-unfenced to run without one.", file=sys.stderr)
        return fence.EXIT_LAUNCHER_ERROR
    except fence.FenceError as e:
        print(f"vouch run: {e}", file=sys.stderr)
        return fence.EXIT_LAUNCHER_ERROR


def _guided_start() -> "list[str] | None":
    """Interactive picker shown when ``vouch`` is run with no subcommand.

    Turns a first-time user with no idea which command to run into a single
    choice. Returns the argv for the chosen action (fed back through the same
    parser), or ``None`` to exit.
    """
    print("Vouch Protocol\n")
    print("What would you like to do?\n")
    print("  1) Sign my git commits        (verified badge on GitHub)")
    print("  2) Give my agent an identity  (a DID and a keypair)")
    print("  3) Full guided setup          (identity, allow-list, verifier, heartbeat)")
    print("  4) Quit\n")
    mapping = {"1": ["git", "init"], "2": ["init"], "3": ["onboard"]}
    while True:
        choice = input("Choose 1-4 [1]: ").strip() or "1"
        if choice in mapping:
            return mapping[choice]
        if choice == "4" or choice.lower() in {"q", "quit", "exit"}:
            return None
        print("  Please enter 1, 2, 3, or 4.")


def _add_validator_arguments(parser: argparse.ArgumentParser) -> None:
    """The flags of `vouch validator`, defined without importing FastAPI."""
    from .validator_flags import add_arguments

    add_arguments(parser)


def main(argv: "list[str] | None" = None) -> int:
    """Main entry point for the CLI.

    ``argv`` defaults to ``sys.argv[1:]`` when None, and may be passed
    explicitly (e.g. from tests) to drive the CLI without touching the process
    arguments.
    """
    parser = argparse.ArgumentParser(
        prog="vouch", description="Vouch Protocol CLI - Identity & Reputation for AI Agents"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init command
    p_init = subparsers.add_parser("init", help="Generate a new agent identity")
    p_init.add_argument("--domain", help="Domain for the DID (e.g., example.com)")
    p_init.add_argument(
        "--webvh",
        metavar="DOMAIN",
        help=(
            "Make a did:webvh identity hosted on DOMAIN (example.com, example.com:8443 or "
            "example.com/a/path); `vouch did-log` writes the log to host"
        ),
    )
    p_init.add_argument("--env", action="store_true", help="Output as environment variables")
    p_init.add_argument(
        "--add-post-quantum-key",
        dest="add_post_quantum_key",
        action="store_true",
        help="Add the post-quantum key to the identity already saved for --domain (or --did), and nothing else",
    )
    p_init.add_argument(
        "--did",
        help="With --add-post-quantum-key: the saved identity to add the key to, for any DID method",
    )
    p_init.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Non-interactive: save the identity without prompting for a passphrase",
    )

    # did-log command
    p_did_log = subparsers.add_parser(
        "did-log", help="Write the did.jsonl log of a did:webvh identity made by init --webvh"
    )
    p_did_log.add_argument(
        "--did", help="The did:webvh identity (needed when more than one is saved)"
    )
    p_did_log.add_argument(
        "--out", metavar="FILE", help="Write to FILE (for example did.jsonl) instead of printing"
    )

    # sign command
    p_sign = subparsers.add_parser("sign", help="Sign a message or payload")
    p_sign.add_argument("message", help="The message to sign")
    p_sign.add_argument("--json", action="store_true", help="Parse message as JSON")
    p_sign.add_argument("--key", help="Private key (JWK JSON)")
    p_sign.add_argument("--did", help="Agent DID")
    p_sign.add_argument(
        "--valid-for",
        dest="valid_for",
        metavar="DURATION",
        help="How long the credential stays valid, for example 30s, 10m or 2h (default: 5m)",
    )
    p_sign.add_argument(
        "--header", action="store_true", help="Output with Vouch-Token header prefix"
    )
    p_sign.add_argument(
        "--parent",
        metavar="FILE",
        help=(
            "Sign under a grant: a grant file, or a grant chain file (a JSON list, root first). "
            "When the intent names a delegatee, the output is the grant chain to hand them"
        ),
    )

    # delegate command
    p_delegate = subparsers.add_parser(
        "delegate", help="Grant another agent's DID part of what you may do"
    )
    p_delegate.add_argument("--to", required=True, metavar="DID", help="The delegatee's DID")
    p_delegate.add_argument(
        "--action", required=True, help="The action, or a comma-separated list of actions"
    )
    p_delegate.add_argument("--resource", required=True, help="The resource the grant covers")
    p_delegate.add_argument("--target", help="The target (optional for a grant)")
    p_delegate.add_argument(
        "--parent",
        metavar="FILE",
        help=(
            "Pass on part of a grant you hold: your grant file, or your grant chain file. "
            "The output is then the grant chain to hand the delegatee"
        ),
    )
    p_delegate.add_argument(
        "--valid-for",
        dest="valid_for",
        metavar="DURATION",
        help="How long the grant stays valid, for example 30m or 8h (default: 1h)",
    )
    p_delegate.add_argument("--out", metavar="FILE", help="Write to FILE instead of printing")
    p_delegate.add_argument("--key", help="Private key (JWK JSON)")
    p_delegate.add_argument("--did", help="Your DID")

    # verify command
    p_verify = subparsers.add_parser("verify", help="Verify a Vouch Credential")
    p_verify.add_argument("token", help="The credential: a file such as credential.json, or JSON")
    p_verify.add_argument(
        "--key", help="Public key (Multikey or JWK JSON) for signature verification"
    )
    p_verify.add_argument(
        "--trust",
        action="append",
        metavar="DID_OR_DOMAIN",
        help=(
            "A trusted starting point for a delegation chain (repeatable). Without it, "
            "VOUCH_TRUSTED_ROOTS or the list saved with 'vouch trust' is used"
        ),
    )
    p_verify.add_argument("--json", action="store_true", help="Output as JSON")

    # trust / untrust: the saved trusted roots
    p_trust = subparsers.add_parser(
        "trust", help="Trust a starting point for delegation chains, or list the trusted ones"
    )
    p_trust.add_argument(
        "root", nargs="?", help="A DID or a domain (yourcompany.com means did:web:yourcompany.com)"
    )
    p_untrust = subparsers.add_parser("untrust", help="Stop trusting a delegation starting point")
    p_untrust.add_argument("root", help="The DID or domain to remove")

    # git subcommand group
    p_git = subparsers.add_parser("git", help="Git workflow commands")
    git_subparsers = p_git.add_subparsers(dest="git_command", help="Git commands")

    # git init
    p_git_init = git_subparsers.add_parser(
        "init", help="Configure SSH signing and Vouch branding for git"
    )
    p_git_init.add_argument(
        "--no-trailer", action="store_true", help="Skip commit trailer hook installation"
    )
    p_git_init.add_argument(
        "--no-badge", action="store_true", help="Skip README badge injection prompt"
    )

    # git status
    git_subparsers.add_parser("status", help="Show current Vouch git configuration")

    # git verify
    p_git_verify = git_subparsers.add_parser(
        "verify", help="Verify commit signatures match Vouch-DID trailers"
    )
    p_git_verify.add_argument(
        "commit", nargs="?", default=None, help="Specific commit hash to verify (optional)"
    )
    p_git_verify.add_argument(
        "-n", "--count", type=int, default=10, help="Number of commits to verify (default: 10)"
    )
    p_git_verify.add_argument(
        "--strict", action="store_true", help="Fail if any commit verification fails"
    )

    # media subcommand group
    p_media = subparsers.add_parser("media", help="Media signing commands")
    media_subparsers = p_media.add_subparsers(dest="media_command", help="Media commands")

    # media sign
    p_media_sign = media_subparsers.add_parser(
        "sign", help="Sign an image with Vouch (simple, no certificates needed)"
    )
    p_media_sign.add_argument("image", help="Path to image file to sign")
    p_media_sign.add_argument("-o", "--output", help="Output path for signed image")
    p_media_sign.add_argument("-n", "--name", help="Display name for signer")
    p_media_sign.add_argument("-e", "--email", help="Email address for signer")
    p_media_sign.add_argument("--did", help="DID for signer identity")
    p_media_sign.add_argument("--key", help="Private key (JWK JSON)")
    p_media_sign.add_argument("--title", help="Title for the image")
    p_media_sign.add_argument("--pro", action="store_true", help="Mark as PRO credential")
    p_media_sign.add_argument(
        "--c2pa", action="store_true", help="Use C2PA industry standard (requires certificates)"
    )

    # media verify
    p_media_verify = media_subparsers.add_parser("verify", help="Verify an image's Vouch signature")
    p_media_verify.add_argument("image", help="Path to image file to verify")
    p_media_verify.add_argument("--json", action="store_true", help="Output as JSON")
    p_media_verify.add_argument(
        "--c2pa", action="store_true", help="Verify C2PA manifest instead of Vouch signature"
    )

    # root subcommand group (Root of Trust for Machine Identity)
    p_root = subparsers.add_parser(
        "root",
        help="Root of Trust for machine identity (self-hostable trust anchor)",
    )
    root_subparsers = p_root.add_subparsers(dest="root_command", help="Root of trust commands")

    # root init
    p_root_init = root_subparsers.add_parser(
        "init", help="Create a root identity and write its Root of Trust credential"
    )
    p_root_init.add_argument(
        "--name",
        default="Vouch Machine Identity Root",
        help="Human-readable name for the root",
    )
    p_root_init.add_argument(
        "--scope",
        nargs="+",
        help="What the root anchors (default: ai-agent robot)",
    )
    p_root_init.add_argument(
        "--domain",
        help="Create a did:web root for this domain instead of a did:key root",
    )
    p_root_init.add_argument(
        "--out", help="Path to write the Root of Trust credential (default: root-of-trust.json)"
    )
    p_root_init.add_argument(
        "--reference",
        action="store_true",
        help="Print a notice that this is a self-hosted reference root for testing",
    )
    p_root_init.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Non-interactive: save the root without prompting for a passphrase",
    )

    # root recognize
    p_root_recognize = root_subparsers.add_parser(
        "recognize", help="Recognize an issuer that may attest agent or robot identity"
    )
    p_root_recognize.add_argument("--issuer", required=True, help="DID of the issuer to recognize")
    p_root_recognize.add_argument(
        "--actions",
        help="Comma-separated actions to grant (default: issueAgentIdentity)",
    )
    p_root_recognize.add_argument(
        "--root-did",
        dest="root_did",
        help="DID of the root to sign with (default: the stored root)",
    )
    p_root_recognize.add_argument(
        "--out", help="Path to write the recognition credential (default: recognition.json)"
    )

    # root issue-identity
    p_root_issue = root_subparsers.add_parser(
        "issue-identity", help="Issue an agent identity credential from a recognized issuer"
    )
    p_root_issue.add_argument("--subject", required=True, help="DID of the agent being identified")
    p_root_issue.add_argument(
        "--attr",
        action="append",
        metavar="KEY=VALUE",
        help="Identity attribute to bind (repeatable), e.g. --attr owner=Acme",
    )
    p_root_issue.add_argument(
        "--issuer-did",
        dest="issuer_did",
        help="DID of the recognized issuer to sign with (default: the stored issuer)",
    )
    p_root_issue.add_argument(
        "--out", help="Path to write the identity credential (default: identity.json)"
    )

    # root verify-chain
    p_root_verify = root_subparsers.add_parser(
        "verify-chain", help="Verify an agent identity against a pinned root DID"
    )
    p_root_verify.add_argument(
        "--identity", required=True, help="Path to the agent identity credential JSON"
    )
    p_root_verify.add_argument(
        "--recognition", required=True, help="Path to the recognized-issuer credential JSON"
    )
    p_root_verify.add_argument(
        "--root", required=True, help="The root DID the verifier pins as its trust anchor"
    )
    p_root_verify.add_argument(
        "--action", help="Optional path to an agent action credential to bind to the identity"
    )
    p_root_verify.add_argument(
        "--root-cred",
        dest="root_cred",
        help="Optional path to the Root of Trust credential to check for self-consistency",
    )
    p_root_verify.add_argument(
        "--action-required",
        dest="action_required",
        default="issueAgentIdentity",
        help="Action the issuer must be recognized for (default: issueAgentIdentity)",
    )

    # agent command group (one-command enroll and root-anchored verify)
    p_agent = subparsers.add_parser(
        "agent",
        help="Enroll an agent and verify its portable identity bundle",
    )
    agent_subparsers = p_agent.add_subparsers(dest="agent_command", help="Agent commands")

    # agent enroll
    p_agent_enroll = agent_subparsers.add_parser(
        "enroll",
        help="Attest an agent and write a portable identity bundle",
        description=(
            "Local self-host path: the operator holds the recognized issuer key, "
            "attests an agent identity, and writes a portable bundle a verifier "
            "can check against a pinned root. A hosted issuer service, where a "
            "provider signs attestations for you, is a separate path."
        ),
    )
    p_agent_enroll.add_argument(
        "--agent-did",
        dest="agent_did",
        help="DID of the agent to attest (default: generate a fresh did:key agent identity)",
    )
    p_agent_enroll.add_argument(
        "--issuer-did",
        dest="issuer_did",
        help="DID of the recognized issuer to sign with (default: the stored issuer)",
    )
    p_agent_enroll.add_argument(
        "--attr",
        action="append",
        metavar="KEY=VALUE",
        help="Identity attribute to bind (repeatable), e.g. --attr owner=Acme",
    )
    p_agent_enroll.add_argument(
        "--recognition",
        required=True,
        help="Path to the recognized-issuer credential proving the issuer is recognized by a root",
    )
    p_agent_enroll.add_argument(
        "--action",
        help="Optional path to an agent action credential to include in the bundle",
    )
    p_agent_enroll.add_argument(
        "--out",
        help="Path to write the identity bundle (default: identity-bundle.json)",
    )
    p_agent_enroll.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Non-interactive: save a generated agent key without prompting for a passphrase",
    )

    # agent verify
    p_agent_verify = agent_subparsers.add_parser(
        "verify",
        help="Verify a portable identity bundle against a pinned root DID",
    )
    p_agent_verify.add_argument("--bundle", required=True, help="Path to the identity bundle JSON")
    p_agent_verify.add_argument(
        "--root",
        help="The root DID the verifier pins (default: the VOUCH_TRUSTED_ROOT env var)",
    )
    p_agent_verify.add_argument(
        "--action-required",
        dest="action_required",
        default="issueAgentIdentity",
        help="Action the issuer must be recognized for (default: issueAgentIdentity)",
    )

    # scan command (PAD-058 detection stage; OSS leak scanner)
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan a path for Vouch-shaped private key material (PAD-058 detector)",
    )
    p_scan.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to scan (default: current directory)",
    )
    p_scan.add_argument("--json", action="store_true", help="Output findings as JSON")
    p_scan.add_argument(
        "--exit-nonzero-on",
        choices=["critical", "high", "medium", "low"],
        default="critical",
        help="Exit with non-zero status when any finding is at or above this severity (default: critical)",
    )

    from . import attribution_cli

    p_attr = attribution_cli.register(subparsers)

    p_trifecta = subparsers.add_parser(
        "trifecta",
        help="Check an agent's capability set for the lethal trifecta (PAD Phase 3)",
    )
    p_trifecta.add_argument(
        "path",
        nargs="?",
        help="Path to a Vouch credential JSON file to analyze",
    )
    p_trifecta.add_argument(
        "--scopes",
        help="Comma-separated capability/scope tokens to analyze instead of a file",
    )
    p_trifecta.add_argument("--json", action="store_true", help="Output the result as JSON")

    p_grade = subparsers.add_parser(
        "grade",
        help="Grade one agent's trust posture (the Agent Trust Index self-check)",
    )
    p_grade.add_argument("domain", help="Domain to grade, e.g. agent.example.com")
    p_grade.add_argument("--json", action="store_true", help="Output the report as JSON")
    p_grade.add_argument("--badge", metavar="FILE", help="Write an embeddable SVG badge to FILE")
    p_grade.add_argument("--timeout", type=int, default=5, help="Network timeout in seconds")

    p_run = subparsers.add_parser(
        "run",
        help="Run an agent inside a file-access fence (vouch run -- python agent.py)",
        description=(
            "Run a command where the kernel only lets it reach its workspace, the "
            "system runtime folders, and the paths listed here. The Vouch Protocol "
            "key store always stays outside."
        ),
    )
    p_run.add_argument(
        "--workspace",
        default=".",
        metavar="DIR",
        help="Folder the agent works in, with full access (default: current directory)",
    )
    p_run.add_argument(
        "--ro", action="append", default=[], metavar="PATH", help="Extra path the agent may read"
    )
    p_run.add_argument(
        "--rx",
        action="append",
        default=[],
        metavar="PATH",
        help="Extra path the agent may read and execute (an interpreter or toolchain)",
    )
    p_run.add_argument(
        "--rw",
        action="append",
        default=[],
        metavar="PATH",
        help="Extra path the agent may read and change",
    )
    p_run.add_argument(
        "--protect",
        action="append",
        default=[],
        metavar="PATH",
        help="Extra path that must stay outside the fence",
    )
    p_run.add_argument(
        "--drop-env",
        dest="drop_env",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra environment variable to remove from the agent's environment",
    )
    p_run.add_argument(
        "--no-system-paths",
        dest="no_system_paths",
        action="store_true",
        help="Leave the system runtime folders out of the fence",
    )
    p_run.add_argument(
        "--allow-unfenced",
        dest="allow_unfenced",
        action="store_true",
        help="Run the command even when this machine cannot enforce the fence",
    )
    p_run.add_argument(
        "--report",
        metavar="FILE",
        help="Write a JSON record of the fence that was applied (outside the fence)",
    )
    p_run.add_argument(
        "--plan",
        action="store_true",
        help="Print the fence that would be applied, then exit without running",
    )
    p_run.add_argument(
        "agent_command",
        nargs=argparse.REMAINDER,
        metavar="-- COMMAND ...",
        help="The command to run, after --",
    )

    p_sidecar = subparsers.add_parser(
        "sidecar",
        help="Run the signing sidecar: it holds the agent's key and signs what the agent is about to do",
    )
    from . import sidecar as sidecar_mod

    sidecar_mod.add_arguments(p_sidecar)

    p_validator = subparsers.add_parser(
        "validator",
        help="Run a heartbeat validator: it checks an agent's signed heartbeats and issues "
        "short-lived SessionVouchers",
    )
    _add_validator_arguments(p_validator)

    p_onboard = subparsers.add_parser(
        "onboard",
        help="Guided six-step wizard to adopt Vouch (identity, allow-list, verifier, heartbeat)",
    )
    p_onboard.add_argument("--domain", help="Issuer domain to preset, skips that prompt")
    p_onboard.add_argument("--tier", help="Sidecar tier to preset")
    p_onboard.add_argument(
        "--lang",
        choices=["python", "typescript", "go"],
        help="Language preset for the generated tool-wire and verifier",
    )
    p_onboard.add_argument(
        "--out-dir",
        dest="out_dir",
        default=".",
        help="Directory to write generated artifacts into (default: current directory)",
    )
    p_onboard.add_argument(
        "--resume", action="store_true", help="Resume a previously interrupted run"
    )
    p_onboard.add_argument(
        "--reset", action="store_true", help="Discard saved state and start over"
    )
    p_onboard.add_argument(
        "--non-interactive",
        dest="non_interactive",
        action="store_true",
        help="Do not prompt, use presets and defaults only",
    )
    p_onboard.add_argument(
        "--quick",
        action="store_true",
        help="Zero-question setup: accept every recommended default and generate a working config in one command",
    )
    p_onboard.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Show what would be written without creating files",
    )

    args = parser.parse_args(argv)

    setup_logging(args.verbose if hasattr(args, "verbose") else False)

    # Bare `vouch` at an interactive terminal: offer a short menu instead of a
    # wall of help. Piped/non-TTY runs keep the old behaviour (print help).
    if args.command is None and sys.stdin.isatty() and sys.stdout.isatty():
        chosen = _guided_start()
        if chosen is None:
            return 0
        args = parser.parse_args(chosen)

    if args.command == "init":
        return cmd_init(args)
    elif args.command == "did-log":
        return cmd_did_log(args)
    elif args.command == "sign":
        return cmd_sign(args)
    elif args.command == "delegate":
        return cmd_delegate(args)
    elif args.command == "verify":
        return cmd_verify(args)
    elif args.command in ("trust", "untrust"):
        return cmd_trust(args)
    elif args.command == "git":
        if args.git_command == "init":
            return cmd_git_init(args)
        elif args.git_command == "status":
            return cmd_git_status(args)
        elif args.git_command == "verify":
            return cmd_git_verify(args)
        else:
            p_git.print_help()
            return 0
    elif args.command == "media":
        if args.media_command == "sign":
            return cmd_media_sign(args)
        elif args.media_command == "verify":
            return cmd_media_verify(args)
        else:
            p_media.print_help()
            return 0
    elif args.command == "root":
        if args.root_command == "init":
            return cmd_root_init(args)
        elif args.root_command == "recognize":
            return cmd_root_recognize(args)
        elif args.root_command == "issue-identity":
            return cmd_root_issue_identity(args)
        elif args.root_command == "verify-chain":
            return cmd_root_verify_chain(args)
        else:
            p_root.print_help()
            return 0
    elif args.command == "agent":
        if args.agent_command == "enroll":
            return cmd_agent_enroll(args)
        elif args.agent_command == "verify":
            return cmd_agent_verify(args)
        else:
            p_agent.print_help()
            return 0
    elif args.command == "scan":
        return cmd_scan(args)
    elif args.command == "trifecta":
        return cmd_trifecta(args)
    elif args.command == "attribute":
        from . import attribution_cli

        return attribution_cli.dispatch(args, p_attr.print_help)
    elif args.command == "grade":
        return cmd_grade(args)
    elif args.command == "run":
        return cmd_run(args)
    elif args.command == "sidecar":
        return sidecar_mod.run(args)
    elif args.command == "validator":
        # Loaded only here: the validator needs the [server] extra (FastAPI),
        # and every other command must work without it.
        try:
            from . import validator_server as validator_mod
        except ImportError as e:
            if (e.name or "").split(".")[0] not in ("fastapi", "starlette", "uvicorn"):
                raise
            print(
                'vouch validator needs the server packages: pip install "vouch-protocol[server]"',
                file=sys.stderr,
            )
            return 1

        return validator_mod.run(args)
    elif args.command == "onboard":
        from . import onboard as onboard_mod

        return onboard_mod.cmd_onboard(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
