"""
Vouch Protocol Command Line Interface.

Provides commands for initializing identity, signing messages, verifying tokens,
and configuring git for cryptographic commit signing.
"""

from __future__ import annotations

import argparse
import codecs
import contextlib
import errno
import glob
import sys
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import logging
import subprocess
import time
import webbrowser
import hashlib
import importlib.util
import base64
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from jwcrypto import jwk
from cryptography.hazmat.primitives import serialization

from vouch._operator_grant import (
    MAX_GRANT_FILE_BYTES,
    NO_GRANT,
    OperatorGrantError,
    Under,
    grant_at_start,
    grant_for,
    parse_grant_text,
)
from vouch._paths import path_as_found
from vouch.exceptions import PolicyError
from vouch.signer import Signer
from vouch.delegation.grants import (
    REASON_PARENT_MISMATCH,
    SUB_GRANT_NOTE,
    is_grant_intent,
)
from vouch.verifier import (
    REASON_CHAIN_REQUIRED,
    REASON_NO_KEY,
    REASON_POLICY_GRANT_LIFETIME,
    REASON_POLICY_KEY_NOT_PINNED,
    REASON_UNPINNED_DID_KEY,
    MissingMLDSAKeyError,
    Verifier,
    _first_answer,
    _same_ed25519,
    _within_policy,
    showable_did,
    shown_did,
    verify as resolve_and_verify,
)
from vouch.trusted_roots import TrustedRootError
from vouch.keys import (
    MLDSA,
    MLDSA44,
    SLHDSA128,
    IdentityError,
    IdentityExistsError,
    IdentityLockedError,
    KeyManager,
    KeyPair,
    WrongPasswordError,
    ask_new_passphrase,
    generate_identity,
    NewIdentity,
    key_file_path as _key_file_path,
    make_identity,
    new_keys,
    passphrase_from_env,
    quiet_plaintext_log as _quiet_plaintext_log,
    write_key_file,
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


def setup_logging(verbose: bool = False, connect: bool = False) -> None:
    """Configure logging based on verbosity.

    ``vouch connect`` writes in the log of an AI assistant, so its lines say whose
    they are. With ``-v`` it tells more of its own, and nothing of the
    libraries': they write whole addresses, and one can hold a key.
    """
    level = logging.DEBUG if verbose else logging.WARNING
    if connect:
        logging.basicConfig(level=logging.WARNING, format="vouch connect: %(message)s")
        if verbose:
            logging.getLogger("vouch").setLevel(level)
    else:
        logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _print_agent_quickstart(keys, file=None, several: bool = False, locked: bool = False) -> None:
    """Print the lines that make an agent sign every tool call as this identity.

    Once an identity is saved (here) or exported, ``vouch.sign_tools`` resolves it
    automatically. The snippet runs as printed. With ``several`` identities
    saved, it says to name this one with VOUCH_DID first; when it is
    ``locked``, to set VOUCH_KEY_PASSPHRASE first.
    """
    file = file or sys.stdout  # resolve at call time, not import time
    print("\n🚀 You're set up. Sign every tool call your agent makes:\n", file=file)
    for line in (
        "from vouch import sign_tools, current_credential",
        "",
        "def search(query: str) -> str:      # one of your agent's tools",
        '    return "results for " + query',
        "",
        "tools = sign_tools([search])         # the list of tools your agent calls",
        'tools[0]("vouch protocol")          # signed before it runs, or refused',
        'print(current_credential()["issuer"])  # the identity that signed it',
    ):
        print(f"    {line}" if line else "", file=file)
    if several:
        print(
            f"\n   Several identities are saved, so set VOUCH_DID={keys.did} first: "
            "sign_tools() signs as the identity it names.",
            file=file,
        )
    if locked:
        print(
            "\n   This identity is locked with a passphrase, so set VOUCH_KEY_PASSPHRASE "
            "first: sign_tools() unlocks it with that.",
            file=file,
        )
    if not (several or locked):
        print(
            "\n   (sign_tools() finds this identity in your keystore: no wiring needed)",
            file=file,
        )


def _print_commands_for(did: str, file=None) -> None:
    """With several identities saved, the commands that work on this one, each
    naming it with --did."""
    file = file or sys.stdout
    print(
        "\n   Several identities are saved, so commands name this one with --did:",
        file=file,
    )
    print(f"    vouch whoami --did {did}", file=file)
    print(f'    vouch sign --did {did} "hello"', file=file)
    print(
        f"    vouch delegate --did {did} --to <DID> --action <action> --resource <resource>",
        file=file,
    )


def _write_key_file(km: KeyManager, keys: KeyPair) -> Optional[str]:
    """Write the identity as a key file (see ``vouch.keys.write_key_file``).
    Returns the path, or None when it could not be written (the reason is
    printed; the identity itself is saved either way)."""
    path, problem = write_key_file(km, keys)
    if problem is not None:
        print(f"Warning: the key file was not written ({problem})", file=sys.stderr)
    return path


def _refresh_key_file(
    km: KeyManager, did: str, passphrase: Optional[str]
) -> Tuple[Optional[str], bool]:
    """Bring the identity's key file, when it has one, up to date with the
    saved identity, so a post-quantum key added later is in the file too.

    The file is rewritten only when it holds this identity's Ed25519 key and
    either no post-quantum key or the same one. The new file replaces the old
    one in a single step and is readable only by its owner. A file that is a
    link, cannot be read, or holds other keys is left as it is (the reason is
    printed). Returns (the path when the file now holds the identity's keys,
    whether it was rewritten).
    """
    from vouch.keys import keyfile

    path = _key_file_path(km, did)
    if not os.path.lexists(path):
        return None, False
    if os.path.islink(path) or not os.path.isfile(path):
        print(
            f"Warning: {path} is not a plain file, so it was left as it is. "
            "Write a new key file with `vouch keys convert`.",
            file=sys.stderr,
        )
        return None, False
    wanted = keyfile.from_key_pair(km.load_identity(did, passphrase))
    if os.name == "posix":
        # This identity's own key file, loosened so others can read it (but
        # not change it): make it private again before it is read, since a
        # readable key file is refused.
        st = os.stat(path)
        if st.st_uid == os.getuid() and st.st_mode & 0o044 and not st.st_mode & 0o022:
            os.chmod(path, stat.S_IMODE(st.st_mode) & 0o700)
    try:
        current = keyfile.load(path)
    except (keyfile.KeyFileError, OSError, ValueError) as e:
        print(f"Warning: the key file {path} was left as it is ({e})", file=sys.stderr)
        return None, False
    if current.did != wanted.did or current.ed25519_seed != wanted.ed25519_seed:
        print(
            f"Warning: the key file {path} holds a different key, so it was left as it is.",
            file=sys.stderr,
        )
        return None, False
    if (current.mldsa is not None and current.mldsa != wanted.mldsa) or (
        current.slhdsa128 is not None and current.slhdsa128 != wanted.slhdsa128
    ):
        print(
            f"Warning: the key file {path} holds a different post-quantum key, so it was "
            "left as it is.",
            file=sys.stderr,
        )
        return None, False
    owner_only = (os.stat(path).st_mode & 0o077) == 0
    if current.mldsa == wanted.mldsa and current.slhdsa128 == wanted.slhdsa128 and owner_only:
        return path, False
    folder = os.path.dirname(path)
    temp = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.{os.urandom(4).hex()}")
    try:
        keyfile.save(temp, wanted)
        with open(temp, "rb") as f:
            os.fsync(f.fileno())
        os.replace(temp, path)
    except OSError as e:
        try:
            os.unlink(temp)
        except OSError:
            pass
        print(f"Warning: the key file {path} was not updated ({e})", file=sys.stderr)
        return None, False
    return path, True


#: Shown for delegation_chain_required: the verifier trusts other names, and
#: this signer is not one of them and carries no grant from one.
_NOT_TRUSTED_NO_GRANT = (
    "the signer is not one of the names you trust, and it carries no grant from one"
)


def _home_short(path: str) -> str:
    """Show a path under the home folder as ~/..., so a screen recording or a
    pasted log does not reveal the home folder's name. The shell expands ~
    back, so the export line still works as printed."""
    home = os.path.expanduser("~")
    if home and home != "~" and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home) :]
    return path


def _print_key_file_note(path: Optional[str], locked: bool, file=None) -> None:
    """How to point VOUCH_KEY (or the sidecar's --key) at this identity."""
    file = file or sys.stdout
    if locked:
        print(
            "Locked identities get no key file, since a key file is not locked. Commands use "
            "the saved identity with VOUCH_KEY unset; set VOUCH_KEY_PASSPHRASE to unlock it.",
            file=file,
        )
    elif path:
        shown = _home_short(path)
        print(f"🗝️  Key file: {shown}", file=file)
        plain = f"~/{shlex.quote(shown[2:])}" if shown.startswith("~/") else shlex.quote(shown)
        print(f"   To sign as this identity anywhere: export VOUCH_KEY={plain}", file=file)


#: What `vouch init --replace-old-identity` adds to the name of an identity
#: file made before Vouch Protocol 5.0 when it moves the file aside.
_BEFORE_5_0 = ".before-5.0"


def _made_before_5_0(km: KeyManager, did: str) -> bool:
    """Whether the identity saved for ``did`` was made before Vouch Protocol
    5.0. Those versions wrote the ML-DSA key in base58btc (it starts with z);
    5.0 reads only base64url (it starts with u). Only the file is read, so a
    locked identity is told without its passphrase."""
    from vouch.keys import MLDSA_ALGORITHMS

    try:
        rows = km._read_identity(did).get("keys")
    except (OSError, IdentityError, ValueError):
        return False
    return isinstance(rows, list) and any(
        isinstance(row, dict)
        and row.get("alg") in MLDSA_ALGORITHMS
        and isinstance(row.get("public_key"), str)
        and row["public_key"].startswith("z")
        for row in rows
    )


def _print_made_before_5_0(km: KeyManager, did: str, args: argparse.Namespace) -> None:
    """Say that the identity was made before Vouch Protocol 5.0, and print
    the one command that makes it again and keeps the old file."""
    command = "vouch init --replace-old-identity"
    if getattr(args, "domain", None) is not None:
        command += f" --domain {shlex.quote(args.domain)}"
    elif not did.startswith("did:key:"):
        command += f" --did {shlex.quote(did)}"
    elif len(_saved_dids(km, did_key_only=True)) > 1:
        command += f" --did {shlex.quote(did)}"
    # The choices this run was given, so the new identity is saved the same way.
    suite = _init_suite(args)
    if suite != "mldsa44-jcs-2024":
        command += f" --post-quantum-suite {suite}"
    if getattr(args, "env", False):
        command += " --env"
    if getattr(args, "yes", False):
        command += " --yes"
    if getattr(args, "no_passphrase", False):
        command += " --no-passphrase"
    old = os.path.basename(km._get_filename(did))
    then = (
        "It gets a new DID, so update anything that names the old one."
        if did.startswith("did:key:")
        else "It keeps its DID with new keys, so host its new DID document."
    )
    print(
        f"❌ The identity {did} was made before Vouch Protocol 5.0, which saves the "
        "post-quantum key in a new form, so this version cannot use it.\n"
        f"   Make it again with this command. The old file is kept as {old}{_BEFORE_5_0}. "
        f"{then}\n"
        f"    {command}",
        file=sys.stderr,
    )


def _aside_name(path: str, count: int) -> str:
    """The name a file made before Vouch Protocol 5.0 is moved to: ".before-5.0"
    added, then "-2", "-3" and on."""
    return path + _BEFORE_5_0 if count == 1 else f"{path}{_BEFORE_5_0}-{count}"


def _one_file(a: str, b: str) -> bool:
    """Whether ``a`` and ``b`` are two names of one plain file (a move that
    was cut short between its two steps)."""
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino) and stat.S_ISREG(sa.st_mode)


def _move_aside_one(path: str) -> str:
    """Move ``path`` to the first free aside name, never over a file that is
    there, even one made a moment ago. A move cut short between its two
    steps (the file under both names) is finished. Returns the new name.

    Raises:
      OSError: it could not be moved; nothing was lost.
    """
    count = 1
    while True:
        target = _aside_name(path, count)
        try:
            if os.name == "nt":
                # Windows never renames over a file that is there.
                os.rename(path, target)
                return target
            # A new name for the same file, made only when the name is free,
            # then the old name taken away.
            os.link(path, target)
        except FileExistsError:
            if _one_file(path, target):
                os.unlink(path)
                return target
            count += 1
            continue
        os.unlink(path)
        return target


def _move_aside_before_5_0(km: KeyManager, did: str) -> Optional[str]:
    """Move the identity file made before Vouch Protocol 5.0, and its key
    file, aside: the same name with ".before-5.0" added (then "-2", "-3" and
    on when that name is taken). Nothing is deleted or written over. The key
    file goes first, so a move cut short leaves the identity file in its
    place, and running the command again finishes it. Returns the new name
    of the identity file, or None when it could not be moved (the reason is
    printed)."""
    moved: Optional[str] = None
    for path in (_key_file_path(km, did), km._get_filename(did)):
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        try:
            moved = _move_aside_one(path)
        except OSError as e:
            print(
                f"❌ Error: could not move {path} aside: {e.strerror or e}. Nothing was lost: "
                "run the same command again to finish.",
                file=sys.stderr,
            )
            return None
    return moved


def _was_moved_aside(path: str) -> bool:
    """Whether the file at ``path`` is gone and a copy of it was moved aside."""
    return not os.path.lexists(path) and (
        os.path.lexists(_aside_name(path, 1))
        or bool(glob.glob(glob.escape(path) + _BEFORE_5_0 + "-*"))
    )


def _finish_moves_cut_short(km: KeyManager) -> bool:
    """Finish a move an earlier run cut short: a key file left in place whose
    identity file was already moved aside belongs to the old identity, so it
    is moved aside too. Otherwise a new identity with the same DID (a
    did:web keeps its DID) would find the old key file at its own key
    file's place. Returns False when one could not be moved (the reason is
    printed)."""
    # Where key files go, as vouch.keys.key_file_path puts them.
    folder = os.path.join(os.path.dirname(path_as_found(km.key_dir)), "keyfiles")
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return True
    for name in names:
        key_file = os.path.join(folder, name)
        if not name.endswith(".json") or os.path.islink(key_file) or not os.path.isfile(key_file):
            continue
        if not _was_moved_aside(os.path.join(km.key_dir, name)):
            continue
        try:
            _move_aside_one(key_file)
        except OSError as e:
            print(
                f"❌ Error: could not move {key_file} aside: {e.strerror or e}. Nothing was lost: "
                "run the same command again to finish.",
                file=sys.stderr,
            )
            return False
    return True


def _replace_old_identities(
    km: KeyManager, did: Optional[str], out: Any = None
) -> Tuple[bool, Optional[str]]:
    """`vouch init --replace-old-identity`: move aside the identity made
    before Vouch Protocol 5.0, so a new one is made in its place. That is the
    identity for ``did`` (--domain or --did), else every saved did:key
    identity made before 5.0. An identity made with 5.0 or later is kept. A
    move an earlier run cut short is finished first. What was moved is said
    on ``out`` (stdout by default).

    Returns (whether every such file was moved; the reason is printed when
    not, the DID to make the new identity for: ``did`` for a did:web, None
    for a new did:key).
    """
    if not _finish_moves_cut_short(km):
        return False, did
    targets = [did] if did else _saved_dids(km, did_key_only=True)
    for each in targets:
        if km.get_public_key(each) is None or not _made_before_5_0(km, each):
            continue
        moved = _move_aside_before_5_0(km, each)
        if moved is None:
            return False, did
        print(
            f"Moved the identity made before Vouch Protocol 5.0 aside: {_home_short(moved)}",
            file=out or sys.stdout,
        )
    if did is not None and did.startswith("did:key:"):
        return True, None
    # The new identity keeps this DID, so its key file goes where the old
    # one's was: that place must be free.
    if did is not None and not os.path.lexists(km._get_filename(did)):
        key_file = _key_file_path(km, did)
        if os.path.lexists(key_file):
            print(
                f"❌ Error: {key_file} still holds a key file with no identity beside it, so no "
                "new identity was made. Move it aside, then run the same command again.",
                file=sys.stderr,
            )
            return False, did
    return True, did


def _keep_existing_identity(did: str, args: argparse.Namespace) -> int:
    """`vouch init` for an identity that already exists: keep its keys and add
    the post-quantum key if it is missing.

    With --add-post-quantum-key the exit code says whether the identity ends up
    with the key; a plain rerun of `vouch init` succeeds either way. An
    identity made before Vouch Protocol 5.0 cannot be used: the command that
    makes it again is printed instead, and the exit code is 1.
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
    if _made_before_5_0(km, did):
        _print_made_before_5_0(km, did, args)
        return 1
    print(f"An identity for {did} already exists. Its key is kept.")
    if not add_only:
        print(
            "   For a second identity, use --domain, or a folder of its own: "
            "VOUCH_DIR=~/.vouch-second vouch init (see vouch init --help)."
        )
    # A passphrase in the environment is for a locked identity only.
    passphrase = passphrase_from_env() if km.is_locked(did) else None
    try:
        try:
            had_key = km.load_identity(did, passphrase).key_for(MLDSA) is not None
        except IdentityLockedError:
            if getattr(args, "yes", False) or not sys.stdin.isatty():
                print(
                    "It is locked with a passphrase. Run this in a terminal, or set "
                    "VOUCH_KEY_PASSPHRASE, to add its post-quantum key."
                )
                return 1 if add_only else 0
            try:
                passphrase = getpass.getpass(f"Enter passphrase for {did}: ")
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.", file=sys.stderr)
                return 1 if add_only else 0
            had_key = km.load_identity(did, passphrase).key_for(MLDSA) is not None
        if not had_key:
            km.ensure_post_quantum_key(did, passphrase, suite=_init_suite(args))
    except Exception as e:
        print(f"❌ Error reading identity: {e}", file=sys.stderr)
        return 1
    added = not had_key
    if had_key:
        print("It already has a post-quantum key.")
    else:
        level = "ML-DSA-65" if _init_suite(args).startswith("mldsa65") else "ML-DSA-44"
        print(f"✅ Added a post-quantum key ({level}) and saved it with the identity.")
    if getattr(args, "slh_dsa", False):
        try:
            had_slh = km.load_identity(did, passphrase).key_for(SLHDSA128) is not None
            if not had_slh:
                km.ensure_slhdsa128_key(did, passphrase)
        except Exception as e:
            print(f"❌ Error adding the SLH-DSA key: {e}", file=sys.stderr)
            return 1
        if had_slh:
            print("It already has an SLH-DSA key.")
        else:
            added = True
            print(
                "✅ Added an SLH-DSA key (SLH-DSA-SHA2-128s, #key-3) and saved it with the "
                "identity."
            )
    if added and did.startswith("did:key:"):
        print(
            "   Grants it holds do not name the new key. Ask for each of them again, with the line "
            "that vouch whoami --keys prints now. A server that pins its keys needs that line too."
        )
    print(f"Saved at: {km._get_filename(did)}")
    # A key file written before the post-quantum key was added gets it now.
    try:
        refreshed, rewritten = _refresh_key_file(km, did, passphrase)
    except Exception as e:  # noqa: BLE001 - the identity itself is saved
        print(f"Warning: the key file was not updated ({e})", file=sys.stderr)
        refreshed, rewritten = None, False
    if rewritten:
        count = "all three keys" if getattr(args, "slh_dsa", False) else "both keys"
        print(f"Updated the key file, which now holds {count}: {refreshed}")
    if passphrase is None:
        # An unlocked identity saved before key files existed gets one now.
        existing = _key_file_path(km, did)
        written = existing if os.path.exists(existing) else None
        if written is None and not add_only:
            try:
                written = _write_key_file(km, km.load_identity(did))
            except Exception:  # noqa: BLE001 - the identity itself is fine
                written = None
        if written:
            _print_key_file_note(written, False)
    return 0


def _did_web_url(did: str) -> str:
    """Where a did:web DID document must be served, for the hint printed after
    `vouch init --domain`."""
    from vouch.did.web import did_web_to_url

    try:
        return did_web_to_url(did)
    except ValueError:
        return f"https://{did[len('did:web:') :]}/.well-known/did.json"


def _print_did_web_hosting(did: str, saved: bool, file=None, several: bool = False) -> None:
    """Say what a did:web identity needs before anyone can verify it: its DID
    document, served at the URL the DID names."""
    file = file or sys.stdout
    print(
        f"\n🌐 Before anyone can verify what {did} signs, host its DID document at:",
        file=file,
    )
    print(f"    {_did_web_url(did)}", file=file)
    if saved:
        name = f" --did {did}" if several else ""
        print(f"   Make the file with: vouch did-document{name} --out did.json", file=file)
    else:
        print(
            "   The DID document lists the public key above under the id "
            f"{did}#key-1. With the identity saved by `vouch init --domain`, "
            "`vouch did-document` writes it for you.",
            file=file,
        )


def _print_did_key_note(file=None) -> None:
    """Say what a did:key identity needs: nothing hosted."""
    file = file or sys.stdout
    print("\nThis DID needs nothing hosted.", file=file)
    print(
        "   To be given permission by someone, send them the file this makes: "
        "vouch whoami --keys > agent.txt",
        file=file,
    )
    print("   For an identity on your own domain, run: vouch init --domain your.domain", file=file)


def _new_did_key_identity(post_quantum: bool) -> Any:
    """A fresh did:key identity, its DID made from its Ed25519 public key the
    same way vouch.AgentIdentity() makes it."""
    return generate_identity(None, post_quantum=post_quantum)


def _saved_dids(km: KeyManager, did_key_only: bool = False) -> List[str]:
    """The DIDs saved in the keystore, sorted; only the did:key ones when
    ``did_key_only``."""
    dids = {entry["did"] for entry in km.list_identities()}
    if did_key_only:
        dids = {did for did in dids if did.startswith("did:key:")}
    return sorted(dids)


def _did_for_domain(domain: str) -> Tuple[Optional[str], Optional[str]]:
    """(the did:web DID for ``vouch init --domain``, None), or (None, why the
    domain is refused).

    The domain is checked the way ``vouch trust`` checks one: a lower-case host
    name with no scheme, no slashes and no "did:" prefix. A port goes after a
    colon and is written the did:web way, as ``vouch trust`` writes it
    (agent.example.org:8443 makes did:web:agent.example.org%3A8443). Path
    segments go after further colons (agent.example.org:agents:alice), as in
    the DID itself. localhost is refused: no verifier can fetch its DID
    document.
    """
    from vouch.did.web import parse_did_web

    if not domain or domain != domain.strip() or any(ch.isspace() for ch in domain):
        return None, f"--domain {domain!r} is not a domain name: it is empty or holds spaces"
    if domain.lower().startswith("did:"):
        return None, (
            "--domain takes a domain name, not a DID. For a did:key identity, run "
            "`vouch init` without --domain"
        )
    if "://" in domain or "/" in domain or "\\" in domain:
        return None, (
            "--domain takes a domain name with no scheme or slashes, for example "
            "agent.example.org (a path goes after colons: agent.example.org:agents:alice)"
        )
    host = domain.split(":", 1)[0].split("%", 1)[0]
    if host != host.lower():
        return None, f"--domain is written in lower case: {host.lower()}{domain[len(host) :]}"
    if host == "localhost" or host.endswith(".localhost"):
        return None, (
            f"--domain {host} names this machine only, so verifiers elsewhere cannot fetch "
            "its DID document. Use a domain you can host https://<domain>/.well-known/did.json "
            "on, or run `vouch init` without --domain for a did:key identity, which needs "
            "nothing hosted"
        )
    parts = domain.split(":")
    if len(parts) > 1 and re.fullmatch(r"[0-9]+", parts[1]):
        # host:8443 is a port, encoded as did:web encodes it (host%3A8443),
        # the same DID `vouch trust host:8443` saves.
        parts[:2] = [f"{parts[0]}%3A{parts[1]}"]
    did = "did:web:" + ":".join(parts)
    try:
        parse_did_web(did)
    except ValueError as e:
        return None, f"--domain {domain!r} is not a domain name: {e}"
    return did, None


def _asks_for_passphrase(args: argparse.Namespace) -> bool:
    """Whether to ask for a new identity's passphrase, when there is no OS
    vault and none is set: never with --no-passphrase, and never without a
    terminal, so a script does not hang. --yes asks no other question, but a
    person at a terminal (input and output both) is asked this one, since
    nothing could be saved otherwise."""
    if getattr(args, "no_passphrase", False) or not sys.stdin.isatty():
        return False
    return not getattr(args, "yes", False) or sys.stdout.isatty()


class _NothingSaved(Exception):
    """No identity was saved; the reason is already printed."""


#: How long ``vouch init`` waits for each passphrase typed at a terminal.
PASSPHRASE_WAIT = 120.0


def _passphrase_terminal() -> Optional[int]:
    """This program's terminal, opened to read a passphrase, or None."""
    from vouch._person import _open_terminal

    return _open_terminal()


def _read_passphrase(prompt: str) -> str:
    """Read one passphrase at the terminal without showing it, waiting at most
    :data:`PASSPHRASE_WAIT` seconds. With no terminal of its own to open, it
    reads as ``getpass`` does.

    Raises:
      TimeoutError: no answer came in time.
      EOFError: the end of the input.
    """
    fd = _passphrase_terminal()
    if fd is None:
        return getpass.getpass(prompt)
    try:
        import termios

        from vouch._person import read_line

        before = termios.tcgetattr(fd)
        quiet = termios.tcgetattr(fd)
        quiet[3] &= ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSAFLUSH, quiet)
        try:
            os.write(fd, prompt.encode("utf-8"))
            line = read_line(fd, time.monotonic() + PASSPHRASE_WAIT)
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, before)
            with contextlib.suppress(OSError):
                os.write(fd, b"\n")
    finally:
        os.close(fd)
    if line is None:
        raise TimeoutError
    return line


def _locked_save(args: argparse.Namespace, did: str, save: Any, out=None) -> Optional[str]:
    """Run ``save(passphrase, plain)`` the way `vouch init` locks a new
    identity, and return how it was locked ("locked by <vault>", "encrypted"
    or "plaintext"). None when nothing was saved; the reason is printed.

    The lock, in this order: none at all with --no-passphrase; a random lock
    kept in the OS vault; VOUCH_KEY_PASSPHRASE; a passphrase typed at a
    terminal (with --yes too, when both its input and its output are a
    terminal; never without one). Each passphrase is waited for
    :data:`PASSPHRASE_WAIT` seconds at most. Any other error of ``save`` is
    raised.
    """
    from vouch.keys.vault import NoVaultError, no_vault_refusal, rerun_command

    out = out or sys.stdout
    rerun = rerun_command(list(getattr(args, "argv_given", None) or sys.argv[1:]))
    try:
        return save(None, bool(getattr(args, "no_passphrase", False)))
    except NoVaultError as e:
        if not _asks_for_passphrase(args):
            print(f"❌ Error: {no_vault_refusal(rerun, e.reason)}", file=sys.stderr)
            return None
        said = f" that it can use ({e.reason})" if e.reason else ""
    print(
        f"\nThis computer has no OS vault to keep the identity's lock in{said}, so it is locked "
        "with a passphrase.",
        file=out,
    )
    answered, passphrase = ask_new_passphrase(did, out, read=_read_passphrase)
    if not answered:
        print("   Nothing was saved. Run the same command again to try once more.", file=sys.stderr)
        return None
    if not passphrase:
        print(
            "❌ Error: no passphrase was given, so nothing was saved. To save it with no lock "
            f"at all, run `{rerun}`",
            file=sys.stderr,
        )
        return None
    return save(passphrase, False)


def _print_vault_note(vault: str, file=None) -> None:
    """Say that a new identity's lock is in the OS vault, and that the file
    alone is no backup."""
    print(
        f"🔒 Its lock is kept in {vault}: it opens on this computer, for you, with no "
        "passphrase to type.\n"
        "   It has no backup: a copy of the file opens nowhere else, and it is lost with this "
        "computer or your user account. To keep a copy, export it once with\n"
        "   `vouch keys convert --from-keystore <did> --out <file>` and store that file "
        "somewhere safe.",
        file=file or sys.stdout,
    )


def _print_how_locked(how: str, what: str = "Key") -> None:
    """Say how a new identity was locked."""
    if how.startswith("locked by "):
        _print_vault_note(how[len("locked by ") :])
    elif how == "plaintext":
        print(f"⚠️  Warning: {what} saved in PLAIN TEXT. Use a passphrase for security.")


def _save_new_identity(
    km: KeyManager, keys: KeyPair, args: argparse.Namespace, out, key_file: bool = True
) -> Optional[NewIdentity]:
    """Save a new identity with ``vouch.keys.make_identity``. Returns what
    was saved, or None when nothing was (the reason is printed).

    The lock, in this order: none at all with --no-passphrase; a random lock
    kept in the OS vault, with nothing to type; VOUCH_KEY_PASSPHRASE; a
    passphrase typed at a terminal (never with --yes or without a terminal,
    so `vouch init` never hangs). With none of these nothing is saved, and
    the message says how to go on.

    Raises:
      IdentityExistsError: another program saved this identity a moment ago.
    """
    try:
        made = _locked_save(
            args,
            keys.did,
            lambda passphrase, plain: make_identity(
                passphrase, km, keys, key_file=key_file, plain=plain
            ),
            out,
        )
    except IdentityExistsError:
        raise
    except Exception as e:
        print(f"❌ Error saving identity: {e}", file=sys.stderr)
        return None
    if made is None:
        return None
    if made.key_file_problem is not None:
        print(f"Warning: the key file was not written ({made.key_file_problem})", file=sys.stderr)
    return made


def _print_env_exports(keys: KeyPair, note: str) -> None:
    """`vouch init --env`: the identity's DID and private key as shell
    variables on stdout, and what they are on stderr."""
    print(f"export VOUCH_DID='{keys.did}'")
    print(f"export VOUCH_KEY='{keys.private_key_jwk}'")
    print(note, file=sys.stderr)
    print(f"# Public key: {keys.public_key_jwk}", file=sys.stderr)
    if keys.did.startswith("did:web:"):
        _print_did_web_hosting(keys.did, saved=True, file=sys.stderr)
    else:
        _print_did_key_note(file=sys.stderr)
    _print_agent_quickstart(keys, file=sys.stderr)


def _may_hold_an_identity(km: KeyManager) -> bool:
    """Whether something here cannot be read that may be the identity that is
    looked for. A new one in its place would be noticed late. Says so."""
    from vouch.keys import _IS_A_LINK, _LEADS_NOWHERE

    problem = km.file_problem()
    if problem is not None:
        then = (
            ""
            if problem.endswith((_IS_A_LINK, _LEADS_NOWHERE))
            else " To make one, move that away first."
        )
        print(f"❌ Error: {problem}. No new identity was made.{then}", file=sys.stderr)
    return problem is not None


def _init_env(args: argparse.Namespace, did: Optional[str]) -> int:
    """`vouch init --env`: print a saved identity's key as environment
    variables, creating and saving the identity first when there is none.

    The identity is the one --domain or --did names, else the one VOUCH_DID
    names, else the only saved identity. It is always the saved key that is
    printed, so a DID never ends up with a second key.
    """
    km = KeyManager()
    if did is None:
        env_did = os.environ.get("VOUCH_DID") or None
        saved = _saved_dids(km)
        if env_did:
            if km.get_public_key(env_did) is None:
                print(
                    f"❌ Error: {km.file_problem(env_did)}"
                    if km.file_problem(env_did)
                    else f"❌ Error: VOUCH_DID is {_given_did(env_did)}, but no identity is saved for it. Unset "
                    "VOUCH_DID to export the saved identity, or to create one.",
                    file=sys.stderr,
                )
                return 1
            did = env_did
        elif len(saved) == 1:
            did = saved[0]
        elif saved:
            print(
                "❌ Error: several identities are saved; choose the one to export with --did:",
                file=sys.stderr,
            )
            for each in saved:
                print(f"   {each}", file=sys.stderr)
            return 1
        elif _may_hold_an_identity(km):
            return 1
    elif getattr(args, "did", None) and km.get_public_key(did) is None:
        why = km.file_problem(did) or f"no identity is saved for {_given_did(did)}"
        print(f"❌ Error: {why}", file=sys.stderr)
        return 1

    if did is not None and km.get_public_key(did) is not None:
        if _made_before_5_0(km, did):
            _print_made_before_5_0(km, did, args)
            return 1
        keys = _open_saved_identity(km, did)
        if keys is None:
            return 1
        _print_env_exports(
            keys,
            f"# Your saved identity {did}, from {km._get_filename(did)}. These variables "
            "sign with the same key as the keystore.",
        )
        return 0
    if did is not None and os.path.exists(km._get_filename(did)):
        print(
            f"❌ Error: {km._get_filename(did)} already holds a different or damaged identity, "
            "so it was left as it is. Move it aside to create a new one.",
            file=sys.stderr,
        )
        return 1

    # Nothing saved yet: create the identity and save it, then print it.
    keys = new_keys(did)
    locked = False
    vault: Optional[str] = None
    try:
        made = _save_new_identity(km, keys, args, out=sys.stderr, key_file=False)
        if made is None:
            return 1
        locked = made.locked
        vault = made.vault
    except IdentityExistsError:
        # Another program created it a moment ago. Print that one instead.
        existing = _open_saved_identity(km, keys.did)
        if existing is None:
            return 1
        keys, locked = existing, km.is_locked(keys.did)
    note = f"# New identity {keys.did}, saved to {km._get_filename(keys.did)}"
    if vault:
        note += f", its lock kept in {vault}"
    elif not locked:
        note += " without a passphrase"
    _print_env_exports(keys, note)
    return 0


def _webvh_log_path(km: KeyManager, did: str) -> str:
    """Where `vouch init --webvh` keeps a did:webvh identity's log: beside
    the identity file, as <name>.did.jsonl. It holds no secret."""
    return km._get_filename(did)[: -len(".json")] + ".did.jsonl"


def _split_webvh_target(target: str) -> Tuple[str, Optional[str]]:
    """``example.com[:port][/path/...]`` as (domain, path or None)."""
    domain, slash, path = target.partition("/")
    return domain, (path if slash else None)


def _same_log_url(a: str, b: str) -> bool:
    """Whether two did:webvh log URLs name the same place (port 443 is the
    https default, so it counts as no port)."""
    from urllib.parse import urlsplit

    def place(url: str) -> Tuple[str, int, str]:
        parts = urlsplit(url)
        return ((parts.hostname or "").lower(), parts.port or 443, parts.path)

    return place(a) == place(b)


def _saved_webvh_dids(km: KeyManager) -> List[str]:
    return sorted(
        ident["did"] for ident in km.list_identities() if ident["did"].startswith("did:webvh:")
    )


def _print_webvh_next_steps(did: str) -> None:
    from vouch.did import webvh as did_webvh

    print("\nPublish its DID log, then sign as usual:")
    print(f"    vouch did-log --did {did} --out did.jsonl")
    print("Host did.jsonl at:")
    print(f"    {did_webvh.did_webvh_to_url(did)}")


def _init_webvh(args: argparse.Namespace) -> int:
    """`vouch init --webvh DOMAIN`: a new did:webvh identity. The DID comes
    from the first entry of its log, so the log is made here and saved beside
    the identity for `vouch did-log` to write out."""
    from vouch.did import webvh as did_webvh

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
        if any(ord(c) > 127 for c in args.webvh):
            print(
                "   Write an internationalized domain in its A-label (xn--) form, for example "
                "xn--mnchen-3ya.de for münchen.de",
                file=sys.stderr,
            )
        return 1
    if "%" in args.webvh:
        print(
            "❌ Error: give --webvh the domain and path as plain text, without %XX escapes "
            "(for example example.com:8443 or example.com/a/path)",
            file=sys.stderr,
        )
        return 1
    url = did_webvh.did_webvh_to_url(did_webvh.PREFIX + did_webvh._STAND_IN_SCID + ":" + location)

    km = KeyManager()
    # One identity per log URL: a second log there would replace the first,
    # so an identity already saved for that URL is kept.
    for existing in _saved_webvh_dids(km):
        try:
            same = _same_log_url(did_webvh.did_webvh_to_url(existing), url)
        except (TypeError, ValueError):
            continue
        if same:
            print(
                f"A did:webvh identity whose log goes at {did_webvh.did_webvh_to_url(existing)} "
                "already exists. Its key is kept."
            )
            print(f"DID: {existing}")
            _print_webvh_next_steps(existing)
            return 0

    # The first log entry lists the ML-DSA key as #key-2, so verifiers that
    # read the log require its proof.
    keys = generate_identity(post_quantum_suite=_init_suite(args))
    mldsa = keys.mldsa_keypair()
    did, log = did_webvh.create_log(
        keys, domain, path, mldsa_public_key=None if mldsa is None else mldsa[0]
    )
    keys.did = did

    log_path = _webvh_log_path(km, did)
    wrote_log = False
    how: Optional[str] = None
    try:
        with open(log_path, "xb") as f:
            wrote_log = True
            f.write(log)

        def save(passphrase: Optional[str], plain: bool) -> str:
            with _quiet_plaintext_log():
                return km.create_identity(keys, passphrase, plain=plain)

        how = _locked_save(args, did, save)
        if how is None:
            raise _NothingSaved()
    except _NothingSaved:
        if wrote_log and not os.path.exists(km._get_filename(did)):
            os.remove(log_path)
        return 1
    except Exception as e:
        # Remove only the log this run wrote, and only when no identity
        # was saved with it.
        if wrote_log and not os.path.exists(km._get_filename(did)):
            os.remove(log_path)
        print(f"❌ Error saving identity: {e}", file=sys.stderr)
        return 1

    print("🔑 NEW AGENT IDENTITY GENERATED\n")
    print(f"DID: {did}")
    print(f"✅ Identity saved to: {km._get_filename(did)}")
    _print_how_locked(how)
    _print_webvh_next_steps(did)
    several = len(_saved_dids(km)) > 1
    if several:
        _print_commands_for(did)
    _print_agent_quickstart(keys, several=several, locked=how == "encrypted")
    return 0


def cmd_did_log(args: argparse.Namespace) -> int:
    """`vouch did-log`: write the did.jsonl of a saved did:webvh identity."""
    from vouch.did import webvh as did_webvh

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
        print(f"❌ Error: no identity is saved for {_given_did(did)}", file=sys.stderr)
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


def _init_suite(args: argparse.Namespace) -> str:
    """The --post-quantum-suite of `vouch init`: mldsa44-jcs-2024 (the default)
    or mldsa65-jcs-2024. mldsa87-jcs-2024 is refused while it is off.

    Raises:
      ValueError: any other value.
    """
    from vouch.crypto import data_integrity_hybrid as hybrid

    suite = getattr(args, "post_quantum_suite", None) or hybrid.CRYPTOSUITE_MLDSA44
    if suite == hybrid.CRYPTOSUITE_MLDSA87:
        raise ValueError(hybrid.REASON_SUITE_NOT_DEFINED)
    if suite not in (hybrid.CRYPTOSUITE_MLDSA44, hybrid.CRYPTOSUITE_MLDSA65):
        raise ValueError(
            f"--post-quantum-suite is {hybrid.CRYPTOSUITE_MLDSA44} or "
            f"{hybrid.CRYPTOSUITE_MLDSA65}, not {suite!r}"
        )
    return suite


def cmd_init(args: argparse.Namespace) -> int:
    """Generate a new agent identity: an Ed25519 key and an ML-DSA key
    (ML-DSA-44, or ML-DSA-65 with --post-quantum-suite mldsa65-jcs-2024).

    With --domain the identity is did:web:<domain>, which needs its DID
    document hosted. Without it the identity is a did:key, which carries its
    own public key and needs nothing hosted. Running it again keeps the
    identity it saved. With --env it prints the saved identity's key as
    environment variables, creating and saving the identity first if needed.
    A new identity also gets its heartbeat lineage file, starting at
    "genesis" (KeyManager.create_identity).
    """
    try:
        _init_suite(args)
    except ValueError as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1
    replace_old = bool(getattr(args, "replace_old_identity", False))
    if replace_old and (
        getattr(args, "webvh", None) or getattr(args, "add_post_quantum_key", False)
    ):
        print(
            "❌ Error: --replace-old-identity makes a new did:key or did:web identity, so it "
            "goes without --webvh and --add-post-quantum-key",
            file=sys.stderr,
        )
        return 1
    if getattr(args, "webvh", None):
        try:
            return _init_webvh(args)
        except Exception as e:
            print(f"Error generating keys: {e}", file=sys.stderr)
            return 1
    try:
        add_only = getattr(args, "add_post_quantum_key", False)
        given_did = getattr(args, "did", None)
        if given_did and args.domain is not None:
            print("❌ Error: give either --domain or --did, not both", file=sys.stderr)
            return 1
        if given_did and not (add_only or args.env or replace_old):
            print(
                "❌ Error: --did goes with --add-post-quantum-key, --env or --replace-old-identity",
                file=sys.stderr,
            )
            return 1
        if add_only and args.env:
            print(
                "❌ Error: --add-post-quantum-key works on a saved identity, not --env",
                file=sys.stderr,
            )
            return 1
        if getattr(args, "slh_dsa", False) and not add_only:
            print("❌ Error: --slh-dsa goes with --add-post-quantum-key", file=sys.stderr)
            return 1

        # The DID: did:web for --domain, the given one for --did, and otherwise
        # a did:key made from the new key (None until the key exists).
        did: Optional[str] = None
        if args.domain is not None:
            did, problem = _did_for_domain(args.domain)
            if problem:
                print(f"❌ Error: {problem}", file=sys.stderr)
                return 1
        elif given_did:
            did = given_did

        if replace_old:
            # With --env, standard output holds only the variables.
            moved, did = _replace_old_identities(
                KeyManager(), did, out=sys.stderr if args.env else sys.stdout
            )
            if not moved:
                return 1

        if args.env:
            return _init_env(args, did)

        km = KeyManager()
        if did is None:
            # No --domain: the did:key identity already saved is kept, so a
            # second run does not leave two identities to choose between.
            if add_only:
                saved = _saved_dids(km)
                if len(saved) == 1:
                    return _keep_existing_identity(saved[0], args)
                if not saved:
                    none_yet = (
                        "no identity is saved yet, so there is nothing to add a key to. "
                        "Run `vouch init` first."
                    )
                    print(f"❌ Error: {km.file_problem() or none_yet}", file=sys.stderr)
                else:
                    print(
                        f"❌ Error: several identities are saved ({', '.join(saved)}): choose "
                        "one with --did",
                        file=sys.stderr,
                    )
                return 1
            saved = _saved_dids(km, did_key_only=True)
            if len(saved) == 1:
                return _keep_existing_identity(saved[0], args)
            if saved:
                print("Several did:key identities are already saved, so no new one was made:")
                for each in saved:
                    print(f"   {each}")
                print("Commands that sign take the one to use with --did.")
                return 0
            if _may_hold_an_identity(km):
                return 1
        else:
            # An identity that already exists for this domain is kept. Creating
            # a new one would replace its private key. It gains a post-quantum
            # key if it has none yet.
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
                    f"❌ Error: no identity is saved for {_given_did(did)}, so there is nothing to "
                    "add a "
                    "key to.",
                    file=sys.stderr,
                )
                return 1

        # Generate keys: the Ed25519 key and, saved beside it, the ML-DSA key.
        keys = new_keys(did, post_quantum_suite=_init_suite(args))
        did = keys.did
        path = km._get_filename(did)
        try:
            made = _save_new_identity(km, keys, args, out=sys.stdout)
        except IdentityExistsError:
            # Another program created it a moment ago. Keep that one.
            return _keep_existing_identity(did, args)
        if made is None:
            return 1
        locked, key_file = made.locked, made.key_file
        print("🔑 NEW AGENT IDENTITY GENERATED\n")
        print(f"DID: {keys.did}")
        print(f"✅ Identity saved to: {path}")
        if made.vault:
            _print_vault_note(made.vault)
        elif not locked:
            print("⚠️  Warning: Key saved in PLAIN TEXT. Use a passphrase for security.")
        _print_key_file_note(key_file, locked)

        several = len(_saved_dids(km)) > 1
        if did.startswith("did:web:"):
            print(f"\nPublic key: {keys.public_key_jwk}")
            _print_did_web_hosting(did, saved=True, several=several)
        else:
            _print_did_key_note()
        if several:
            _print_commands_for(did)
        _print_agent_quickstart(keys, several=several, locked=locked)
        return 0

    except IdentityError as e:  # a saved identity under that name cannot be used
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error generating keys: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


def _saved_identity_did(
    km: KeyManager,
    did: Optional[str],
    none_message: str = "Error: No identity found. Run 'vouch init' to create one.",
    flag: str = "--did",
    reads_key: bool = False,
) -> Optional[str]:
    """The saved identity a command works on: ``did`` (or VOUCH_DID) when it
    is saved, else the only identity in the keystore. None when there is none
    to pick (the error is already printed): with several saved and none named,
    it lists them and the flag to pass, and never picks one itself."""
    from vouch.keys import with_key_advice

    did = did or os.environ.get("VOUCH_DID") or None
    if did:
        if km.get_public_key(did) is None:
            why = km.file_problem(did) or f"no identity is saved for {_given_did(did)}"
            print(f"Error: {with_key_advice(why) if reads_key else why}", file=sys.stderr)
            return None
        return did
    saved = _saved_dids(km)
    if not saved:
        problem = km.file_problem()
        if problem is not None and reads_key:
            problem = with_key_advice(problem)
        print(none_message if problem is None else f"Error: {problem}", file=sys.stderr)
        return None
    if len(saved) > 1:
        print(
            f"Error: several identities are saved; choose one with {flag} or VOUCH_DID:",
            file=sys.stderr,
        )
        for each in saved:
            print(f"   {each}", file=sys.stderr)
        return None
    return saved[0]


def _open_saved_identity(km: KeyManager, did: str) -> Optional[KeyPair]:
    """The saved identity for ``did``, opened. A locked one opens with
    VOUCH_KEY_PASSPHRASE, else with a passphrase typed
    at the terminal. None on error (the error is printed, never a traceback)."""
    locked = km.is_locked(did)
    # A passphrase in the environment is for a locked identity only.
    passphrase = passphrase_from_env() if locked else None
    try:
        if locked and not passphrase:
            if not sys.stdin.isatty():
                print(
                    f"Error: the identity {did} is locked with a passphrase. Set "
                    "VOUCH_KEY_PASSPHRASE to it, or run this in a terminal to be asked for it.",
                    file=sys.stderr,
                )
                return None
            try:
                passphrase = getpass.getpass(f"Enter passphrase for {did}: ")
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.", file=sys.stderr)
                return None
        return km.load_identity(did, passphrase or None)
    except WrongPasswordError as e:
        if "not locked" in str(e):
            print(f"Error: {e}", file=sys.stderr)
        else:
            print(f"Error: wrong passphrase for {did}", file=sys.stderr)
    except IdentityLockedError:
        print(f"Error: the identity {did} is locked, and no passphrase was given", file=sys.stderr)
    except Exception as e:
        print(f"Error loading identity: {e}", file=sys.stderr)
    return None


def _warn_if_not_the_saved_key(private_key: str, did: str, source: str) -> None:
    """Say so when a key given on the command line or in the environment is not
    the key the keystore holds for the same DID: a verifier that uses the saved
    key would refuse everything it signs."""
    try:
        saved = KeyManager().get_public_key(did)
    except OSError:
        return
    if not saved:
        return
    try:
        given_x = json.loads(jwk.JWK.from_json(private_key).export_public())["x"]
        saved_x = json.loads(saved)["x"]
    except Exception:  # an unusable key is reported when it signs
        return
    if given_x.rstrip("=") != saved_x.rstrip("="):
        fix = "Leave out --key" if source == "--key" else "Unset VOUCH_KEY"
        print(
            f"Warning: the key in {source} is not the key saved for {did} in your keystore, so "
            f"a verifier that uses the saved key refuses what it signs. {fix} to sign with the "
            "saved key.",
            file=sys.stderr,
        )


def _own_did_key_if_different(private_key: str, did: str) -> Optional[str]:
    """For a did:key DID that is not the did:key of ``private_key``, the
    did:key of ``private_key``; otherwise None. An unusable key is reported
    when it signs."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from jwcrypto.common import base64url_decode

    from vouch.crypto import multikey as vouch_multikey

    if not did.startswith("did:key:"):
        return None
    try:
        key = jwk.JWK.from_json(private_key)
        public = Ed25519PrivateKey.from_private_bytes(base64url_decode(key["d"])).public_key()
    except Exception:
        return None
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    own = "did:key:" + vouch_multikey.encode_ed25519_public(raw)
    return own if own != did else None


def _ephemeral_identity(domain: str = "", source: str = "VOUCH_KEY") -> Tuple[str, str]:
    """A throwaway identity for VOUCH_KEY=ephemeral (or ephemeral:<domain>, or
    the same in --key): a fresh key made for this run and never saved. Says so
    on stderr."""
    from vouch.keys import generate_identity

    keys = generate_identity(domain=domain or None)
    _remember_post_quantum_keys(keys.private_key_jwk, keys.mldsa_keypair(), None)
    named = "VOUCH_KEY=ephemeral" if source == "VOUCH_KEY" else "--key ephemeral"
    print(
        f"Note: {named}, so this signs with a throwaway identity ({keys.did}) "
        "made for this run only and never saved. Nothing it signs can be tied to you later. "
        "Run `vouch init` for an identity that lasts.",
        file=sys.stderr,
    )
    return keys.private_key_jwk, keys.did


#: The help for a signing command's --key.
_KEY_OPTION_HELP = (
    "Where the signing key is, in the VOUCH_KEY forms: a key file path "
    "or ephemeral[:<domain>]. The key itself is never taken on the command line "
    "(default: VOUCH_KEY, else the saved identity)"
)

#: The refusal for a key typed on the command line. It never repeats the value.
_KEY_OPTION_INLINE = (
    "--key takes where the key is, never the key itself: a key typed on the command line "
    "is kept in shell history and shown in the process list. Give a key file path "
    "(`vouch keys convert` writes one) or ephemeral, or put the key in "
    "VOUCH_KEY"
)


def _key_option_spec(value: str) -> Any:
    """Read a signing command's --key, which takes the VOUCH_KEY forms that say
    where the key is: a key file path, or ephemeral[:<domain>].

    A key given inline (a JWK, a private Multikey, or anything that looks like
    raw key material) is refused, and so is kms: (only the sidecar signs with a
    cloud key).

    Raises:
      KeySourceError: the value is not one of those forms; the message never
        repeats it.
    """
    from vouch.keys.source import RAW_KEY_MESSAGE, KeySourceError, parse_key_spec

    text = value.strip()
    if text.startswith(("{", "[", '"')):
        raise KeySourceError(_KEY_OPTION_INLINE)
    if text.startswith("z") and os.sep not in text and not os.path.exists(text):
        # A private Multikey given inline, as VOUCH_KEY would read it.
        raise KeySourceError(_KEY_OPTION_INLINE)
    try:
        spec = parse_key_spec(text)
    except KeySourceError as e:
        if str(e) == RAW_KEY_MESSAGE:
            raise KeySourceError(_KEY_OPTION_INLINE) from None
        raise KeySourceError(str(e).replace("VOUCH_KEY", "--key", 1)) from None
    if spec.kind == "inline":
        raise KeySourceError(_KEY_OPTION_INLINE)
    if spec.kind == "kms":
        raise KeySourceError(
            "--key kms: is a cloud key, which only `vouch sidecar` signs with; use a key "
            "file or ephemeral"
        )
    return spec


#: The post-quantum keys found with each signing key this run, by the key's
#: private JWK: (ML-DSA pair, SLH-DSA pair). Filled by _signing_identity.
_POST_QUANTUM_KEYS: Dict[str, Tuple[Any, Any]] = {}


def _remember_post_quantum_keys(private_key: str, mldsa: Any, slhdsa128: Any) -> None:
    _POST_QUANTUM_KEYS[private_key] = (mldsa, slhdsa128)


def _cli_signer(private_key: str, did: str) -> Signer:
    """A Signer for the key _signing_identity found, holding the post-quantum
    keys saved with it (the key file's, the keyring entry's or the saved
    identity's). Without one it signs post-quantum by refusing, with the fix."""
    mldsa, slhdsa128 = _POST_QUANTUM_KEYS.get(private_key, (None, None))
    if mldsa is None:
        mldsa, slhdsa128 = _saved_post_quantum_keys(private_key, did)
    return Signer(
        private_key=private_key, did=did, mldsa_keypair=mldsa, slhdsa128_keypair=slhdsa128
    )


def _saved_post_quantum_keys(private_key: str, did: str) -> Tuple[Any, Any]:
    """The post-quantum keys of the saved identity ``did`` when it holds the
    same Ed25519 key (a key file from before its post-quantum key was added),
    else (None, None). A locked identity opens with VOUCH_KEY_PASSPHRASE only."""
    from vouch.autosign import _public_x

    try:
        km = KeyManager()
        stored = km.get_public_key(did)
        if stored is None or _public_x(stored) != _public_x(
            Signer(private_key=private_key, did=did).get_public_key_jwk()
        ):
            return None, None
        passphrase = passphrase_from_env() if km.is_locked(did) else None
        keys = km.load_identity(did, passphrase)
    except (OSError, ValueError):
        return None, None
    if keys is None:
        return None, None
    return keys.mldsa_keypair(), keys.slhdsa128_keypair()


def _add_post_quantum_option(parser: argparse.ArgumentParser, what: str) -> None:
    """The two-way --post-quantum / --no-post-quantum switch of a signing command."""
    parser.add_argument(
        "--post-quantum",
        dest="post_quantum",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            f"Sign the {what} with two proofs, Ed25519 and ML-DSA (the default). "
            "--no-post-quantum signs with Ed25519 alone; verifiers then need "
            "requirePostQuantum false"
        ),
    )


def _post_quantum_choice(args: argparse.Namespace) -> Dict[str, bool]:
    """--post-quantum or --no-post-quantum as a signing option, or none when
    neither is given, so the signer's default (both proofs) holds."""
    chosen = getattr(args, "post_quantum", None)
    return {} if chosen is None else {"post_quantum": bool(chosen)}


def _signing_identity(args: argparse.Namespace) -> Optional[Tuple[str, str]]:
    """The (private key JWK, DID) to sign with: the key --key names (a key file
    path or ephemeral, never the key itself), else the key
    VOUCH_KEY names (with --did, VOUCH_DID, the DID its file names, or its
    did:key), else
    the saved identity that --did or VOUCH_DID names, or the only one in the
    keystore folder. None when
    there is none (the error is already printed)."""
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_keys
    from vouch.keys.source import check_private_half

    key_option = getattr(args, "key", None)
    key_source = "--key" if key_option else "VOUCH_KEY"
    private_key: Optional[str] = None
    key_did: Optional[str] = None
    try:
        spec = _key_option_spec(key_option) if key_option else key_spec()
        if spec is not None and spec.kind == "ephemeral":
            return _ephemeral_identity(spec.value, key_source)
        if spec is not None and spec.kind == "kms":
            print(
                "Error: VOUCH_KEY=kms: is a cloud key, which only `vouch sidecar` signs "
                "with; use a key file or an inline key",
                file=sys.stderr,
            )
            return None
        elif spec is not None:
            try:
                private_key, key_did, mldsa, slhdsa128 = load_keys(spec, passphrase_from_env())
                _remember_post_quantum_keys(private_key, mldsa, slhdsa128)
            except KeySourceError as e:
                if key_option:
                    raise KeySourceError(str(e).replace("VOUCH_KEY", "--key", 1)) from None
                raise
            check_private_half(private_key, spec, key_source)
            key_did = key_did or did_key_for(private_key, spec, key_source)
    except KeySourceError as e:
        print(f"Error: {e}", file=sys.stderr)
        return None
    if private_key:
        did = args.did or os.environ.get("VOUCH_DID") or key_did
        if not did:
            print("Error: Missing DID. Set VOUCH_DID or use --did", file=sys.stderr)
            return None
        own = _own_did_key_if_different(private_key, did)
        if own:
            did_source = "--did" if args.did else "VOUCH_DID"
            print(
                f"Error: {did_source} {did} is the did:key of a different key; the key in "
                f"{key_source} has the did:key {own}. A did:key names its own key, so "
                "everything signed with another key fails to verify.",
                file=sys.stderr,
            )
            return None
        _warn_if_not_the_saved_key(private_key, did, key_source)
        return private_key, did

    try:
        km = KeyManager()
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return None
    did = _saved_identity_did(
        km,
        args.did,
        none_message="Error: No identity found. Run 'vouch init' or set VOUCH_KEY",
        reads_key=True,
    )
    if did is None:
        return None
    keys = _open_saved_identity(km, did)
    if keys is None:
        return None
    _remember_post_quantum_keys(
        keys.private_key_jwk, keys.mldsa_keypair(), keys.slhdsa128_keypair()
    )
    return keys.private_key_jwk, keys.did


#: A plain `vouch sign` message that reads as an action name (one word, such
#: as read, send_email or calendar.read) is signed as that action.
_ACTION_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:/-]{0,127}")

#: The action a free-text message is signed under.
MESSAGE_ACTION = "sign_message"


def _intent_for_message(message: str) -> Optional[Dict[str, Any]]:
    """The intent `vouch sign` signs for a plain (not --json) message.

    A message that reads as an action name is that action. Any other text is
    a statement: it is signed as the action ``sign_message`` with the text as
    its resource, and a note on stderr says so. An empty message is refused.
    None on error (the error is printed).
    """
    text = message.strip()
    if not text:
        print(
            "Error: the message is empty. Give an action name (vouch sign read), a message to "
            'sign (vouch sign "the report is final"), or a whole intent with --json',
            file=sys.stderr,
        )
        return None
    if _ACTION_NAME.fullmatch(text):
        return {"action": text}
    print(
        f"Note: the message is not an action name, so it is signed as the action "
        f"{MESSAGE_ACTION} with the message as its resource. Use --json to sign a whole "
        "intent.",
        file=sys.stderr,
    )
    return {"action": MESSAGE_ACTION, "resource": message}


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
            intent = _intent_for_message(args.message)
            if intent is None:
                return 1

        # A Vouch Credential requires action, target, and resource. Fill any
        # that the caller did not provide with sensible defaults.
        if not isinstance(intent, dict):
            print(
                "Error: with --json the message must be an intent, a JSON object such as "
                '{"action": "read", "target": "calendar", "resource": "calendar:today"}',
                file=sys.stderr,
            )
            return 1
        under = _command_grant(args, did)
        if under is None:
            return 1
        intent.setdefault("action", "sign")
        intent.setdefault("target", _granted_target(under.parent) or did)
        intent.setdefault("resource", intent["action"])

        if args.header and under.parent is not None and is_grant_intent(intent):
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
            from vouch.servers.common import parse_duration

            valid_seconds = parse_duration(valid_for)
            if valid_seconds < 1:
                raise ValueError("--valid-for must be at least one second, for example 10m")

        parent = under.parent
        signer = _cli_signer(private_key, did)
        if parent is not None:
            _check_parent_grants(signer, parent, under.path or args.parent)
        try:
            credential = signer.sign(
                intent=intent,
                valid_seconds=valid_seconds,
                parent_credential=parent,
                **_post_quantum_choice(args),
            )
        except ValueError as e:
            raise ValueError(f"{e}{_no_parent_hint(under)}") from e
        if parent is not None and is_grant_intent(intent):
            # A sub-grant: its delegatee needs the whole grant chain, root
            # first, the same output as `vouch delegate --parent`.
            from vouch.delegation.grants import grant_chain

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


def _check_parent_grants(signer: Signer, parent: Any, path: str) -> None:
    """Have ``signer`` check the grants in ``path`` before it signs under
    them, with the keys the policy pins, and say on stderr what it could not
    check. Signing fetches nothing."""
    from vouch.delegation.grants import unchecked_grant_note
    from vouch.policy.personal import check_grants_with_pinned_keys

    problem = check_grants_with_pinned_keys(signer)
    if problem is not None:
        print(f"Note: the keys your policy pins were not used: {problem}", file=sys.stderr)
    command = f"vouch verify {shlex.quote(path)}"
    first = parent[0] if isinstance(parent, list) and parent else parent
    root = (_chain_issuers(first) or [_credential_issuer(first)])[0]
    if showable_did(root):
        command += f" --trust {root}"

    def note(unchecked: Dict[str, Any]) -> None:
        check = command
        did = unchecked.get("did")
        if unchecked.get("what") == "post-quantum proof" and showable_did(did):
            # A did:key names its Ed25519 key alone: the ML-DSA key is pinned.
            check += (
                " --mldsa-key agent.txt (make agent.txt where that identity is: "
                "vouch whoami --keys > agent.txt)"
            )
        print(f"Note: {unchecked_grant_note(unchecked)}; check it with: {check}", file=sys.stderr)

    signer._on_unchecked_grant = note


def _read_parent_file(path: str) -> Optional[Union[Dict[str, Any], List[Any]]]:
    """A grant file (one grant, a JSON object) or a grant chain file (a JSON
    list of grants, root first). None on error (the error is printed)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return parse_grant_text(f.read(MAX_GRANT_FILE_BYTES + 1))
    except (OSError, ValueError) as e:
        print(f"Error reading {path}: {e}", file=sys.stderr)
        return None


def _command_grant(args: argparse.Namespace, did: str) -> Optional[Under]:
    """What `vouch sign` and `vouch delegate` sign under: the --parent file, or
    nothing with --no-parent, or the grant VOUCH_GRANT names. None on error
    (the error is printed)."""
    if getattr(args, "parent", None):
        parent = _read_parent_file(args.parent)
        return None if parent is None else grant_for(did, parent)
    if getattr(args, "no_parent", False):
        return NO_GRANT
    try:
        return grant_for(
            did,
            own=not (getattr(args, "key", None) or args.did),
            tell=lambda text: print(f"Note: {text}", file=sys.stderr),
        )
    except OperatorGrantError as e:
        file = "" if e.path is None else f" ({_plain(e.path)})"
        print(f"Error: {e}{file}. To sign without a grant, add --no-parent", file=sys.stderr)
        return None


def _granted_target(parent: Any) -> Optional[str]:
    from vouch.autosign import _parent_intent

    target = _parent_intent(parent).get("target")
    return target if isinstance(target, str) else None


def _no_parent_hint(under: Under) -> str:
    """For a refusal: which grant it was, when the command did not name it."""
    if under.path is None:
        return ""
    return (
        f"\n   This is under the grant VOUCH_GRANT names ({_plain(under.path)}). To sign "
        "without it, add --no-parent"
    )


def _grant_text_problem(actions: List[str], resource: str) -> Optional[str]:
    """Why a grant with these words would cover nothing, and what to type
    instead, or None. In a grant * is an ordinary character."""
    from vouch.delegation.grants import GRANT_STAR

    if not actions:
        return "--action names no action"
    if not resource:
        return "--resource names nothing. A resource covers everything under it: --resource reports"
    segments = resource.split("/")
    # What to type instead: what stands before the first *, without . and .. parts.
    before = next((i for i, s in enumerate(segments) if "*" in s), len(segments))
    plain = "/".join(s for s in segments[:before] if s not in (".", "..")).rstrip("/")
    if any("*" in action for action in actions) or not plain:
        return (
            f"{GRANT_STAR}. Name the actions (--action read,write) and the resource. A grant "
            "covers everything under its resource: --resource reports covers reports/q3"
        )
    if "*" in resource:
        return (
            f"{GRANT_STAR}. A grant covers everything under its resource, so grant "
            f"{_plain(plain)}: --resource {shlex.quote(plain)} (for less, name the exact one)"
        )
    if any(s in (".", "..") for s in segments):
        clean = posixpath.normpath(resource)
        known = "//" not in resource and clean.split("/")[0] not in (".", "..")
        return (
            "a resource is a name, and . and .. do not count in one. Write it as the service does"
            + (f": --resource {shlex.quote(clean)}" if known else "")
        )
    return None


def cmd_delegate(args: argparse.Namespace) -> int:
    """Issue a delegation grant to another agent's DID.

    With no grant to sign under it writes the grant (a JSON object). Under one
    (--parent, or the file VOUCH_GRANT names) it signs a sub-grant and writes
    the grant chain to hand the delegatee (a JSON list, root first).
    """
    from vouch.cli._agent_line import read_named
    from vouch.delegation.grants import grant_chain

    actions = [a.strip() for a in args.action.split(",") if a.strip()]
    resource = args.resource.strip()
    problem = _grant_text_problem(actions, resource)
    if problem is not None:
        print(f"Error: {problem}", file=sys.stderr)
        return 1
    identity = _signing_identity(args)
    if identity is None:
        return 1
    private_key, did = identity
    try:
        to = read_named(args.to)
        if to is None:
            raise ValueError(
                "--to takes the agent's DID, the line vouch whoami --keys prints for it, or a "
                ".txt file with that line"
            )
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    args.to_did = to.did
    intent: Dict[str, Any] = {
        "action": actions[0] if len(actions) == 1 else actions,
        "resource": resource,
        "delegatee": to.did,
    }
    if to.keys and getattr(args, "post_quantum", None) is not False:
        intent["delegateeKeys"] = to.keys
    if args.target:
        intent["target"] = args.target
    if getattr(args, "max_spend", None) is not None:
        intent["policy"] = {"maxSpend": args.max_spend}

    under = _command_grant(args, did)
    if under is None:
        return 1
    parent = under.parent

    try:
        valid_seconds = None
        if args.valid_for:
            from vouch.servers.common import parse_duration

            valid_seconds = parse_duration(args.valid_for)
            if valid_seconds < 1:
                raise ValueError("--valid-for must be at least one second, for example 1h")
        signer = _cli_signer(private_key, did)
        if parent is not None:
            _check_parent_grants(signer, parent, under.path or args.parent)
        terms = {
            "intent": intent,
            "valid_seconds": valid_seconds or 3600,
            "parent_credential": parent,
            **_post_quantum_choice(args),
        }
        listed: List[str] = []
        if args.new_list and not args.status_list:
            raise ValueError("--new-list goes with --status-list ADDRESS")
        if args.status_list:
            grant, listed = _grant_with_a_slot(signer, args, terms)
        else:
            grant = signer.sign(**terms)
        out = grant if parent is None else grant_chain(parent, grant)
    except OSError as e:
        print(f"Error: cannot write {e.filename}: {e.strerror or e}", file=sys.stderr)
        return 1
    except (PolicyError, TypeError, ValueError) as e:
        print(f"Error: {e}{_no_parent_hint(under)}", file=sys.stderr)
        return 1

    if args.out:
        if not _write_json_file(out, args.out):
            return 1
        kind = "Grant" if parent is None else "Grant chain"
        say = sys.stderr if _is_a_stream(args.out) else sys.stdout
        print(f"{kind} for {to.did} written to: {args.out}", file=say)
    else:
        print(json.dumps(out, separators=(",", ":")))
    start, end = (
        datetime.fromisoformat(grant[name].replace("Z", "+00:00"))
        for name in ("validFrom", "validUntil")
    )
    if (end - start).total_seconds() < (valid_seconds or 3600):  # cut short to fit
        longer = ", because the grant it is made from ends then"
    else:
        longer = "" if args.valid_for else ". For longer, add for example --valid-for 30d"
    if under.path is not None:
        print(
            f"   Made from the grant VOUCH_GRANT names ({_plain(under.path)}). For one that "
            "starts with you, add --no-parent",
            file=sys.stderr,
        )
    print(f"   It ends {grant['validUntil'][:16].replace('T', ' ')} UTC{longer}", file=sys.stderr)
    if to.needs_key and _has_post_quantum_proof(grant):
        print(
            "   A server must pin this agent's ML-DSA key, as the grant does not name it. To avoid "
            f"that, run vouch whoami --keys > agent.txt where the agent is, then: "
            f"{_delegate_command(args)}",
            file=sys.stderr,
        )
    for line in listed:
        print(f"   {line}", file=sys.stderr)
    return 0


def _has_post_quantum_proof(credential: Dict[str, Any]) -> bool:
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    return any(p.get("cryptosuite") != "eddsa-jcs-2022" for p in proofs if isinstance(p, dict))


def _delegate_command(args: argparse.Namespace) -> str:
    """The ``vouch delegate`` this run was, with the agent's line in place of
    its bare DID."""
    words = ["vouch", "delegate", "--to", "agent.txt", "--action", args.action]
    words += ["--resource", args.resource]
    for flag, value in (
        ("--target", args.target),
        ("--parent", getattr(args, "parent", None)),
        ("--valid-for", args.valid_for),
        ("--max-spend", getattr(args, "max_spend", None)),
        ("--status-list", args.status_list),
        ("--key", getattr(args, "key", None)),
        ("--did", getattr(args, "did", None)),
        ("--out", args.out),
    ):
        if value is not None:
            words += [flag, str(value)]
    if getattr(args, "no_parent", False):
        words.append("--no-parent")
    return " ".join(shlex.quote(w) for w in words)


def _grant_with_a_slot(
    signer: Signer, args: argparse.Namespace, terms: Dict[str, Any]
) -> Tuple[Dict[str, Any], List[str]]:
    """`vouch delegate --status-list URL`: the grant, with a slot of its own in
    the list this computer keeps for that address, and what to tell the user."""
    from vouch.delegation.grants import _rule
    from vouch.policy._edit import in_turns
    from vouch.status._issued import IssuedList, IssuedListError, published
    from vouch.timefmt import parse_protocol_time

    first, new = IssuedList.at(args.status_list, signer.get_did())
    if new:
        seen = published(first.url)
        if seen.there:
            stem, dot, ending = first.url.rpartition(".")
            other = f"{stem}-2.{ending}" if dot and "/" not in ending else f"{first.url}-2"
            raise IssuedListError(
                f"there is a list at {first.url} already, and this computer has no record of it. "
                "A new one in its place would let in again whoever it stops. Run this on the "
                f"computer that keeps it, or use another address: --status-list {other}"
            )
        if seen.moved and not args.new_list:
            raise IssuedListError(
                f"your website sends {first.url} on to another address, and servers do not follow "
                "that. Use the address it ends at. If your website does that only while the file "
                "is not there yet, add --new-list"
            )
        if seen.there is None and not args.new_list:
            raise IssuedListError(
                f"your website did not say whether there is a list at {first.url} already. A new "
                "one in its place would let in again whoever it stops. Try again when the "
                "website answers. If you never put a list there, add --new-list"
            )
    os.makedirs(os.path.dirname(first.path), mode=0o700, exist_ok=True)
    seen = published(first.url) if not new and _to_sign_again(first) else None

    def give() -> Tuple[Any, Dict[str, Any], datetime, bool]:
        with first.one_at_a_time():
            held, _ = IssuedList.at(first.url, first.issuer)
            slot = held.take_slot()
            grant = signer.sign(**terms, credential_status=held.entry(slot))
            ends = parse_protocol_time(grant["validUntil"])
            held.open[slot] = {
                "to": args.to_did,
                "until": grant["validUntil"],
                "grant": _rule("contentDigest", grant=grant),
            }
            # Signed again in good time, so that most grants need no new copy on
            # the web server.
            sign = _to_sign_again(held)
            if sign:
                held.save()  # first, so the list is never there without its record
                _add_what_is_published(held, seen, signer)
                held.sign(signer)
            held.save()
        return held, grant, ends, sign

    held, grant, ends, sign = in_turns(give)
    lines = _publish_lines(held, "Before the agent uses it, put") if sign else []
    if held.good_until is not None and ends > held.good_until:
        lines.append(
            f"Servers take that file until {held.good_until:%Y-%m-%d}. Before then, sign it "
            "again: vouch revoke --refresh"
        )
    named = args.out if args.out and args.out.endswith(".json") else args.to_did
    lines.append(f"To stop it on every server later: vouch revoke {shlex.quote(named)}")
    return grant, lines


def _to_sign_again(held: Any) -> bool:
    from vouch.timefmt import utc_now

    return held.good_until is None or held.good_until - utc_now() < timedelta(days=15)


def _add_what_is_published(held: Any, seen: Optional[Any], signer: Signer) -> None:
    """Before a list is signed again: what the website's copy (``seen``)
    revokes stays revoked, also when this computer's record of it came from a
    backup. Says what that changed, or that it is not known. ``seen`` is None
    when the website was not asked."""
    if seen is None:
        return
    new = held.add_published(seen.listed, signer) if seen.there else 0
    alone = (
        "The new one is made from this computer's record alone. If you put that record back from "
        "a backup, {}. Then run vouch revoke --refresh, and only then put the file there"
    )
    if seen.moved:
        note = (
            f"your website sends {held.url} on to another address, and servers do not follow "
            "that: they refuse each grant that names it. Make your website answer there itself. "
            + alone.format("wait until it does")
        )
    elif seen.there is None:
        note = (
            f"your website did not show the list at {held.url}, so it is not known what it says "
            "now. " + alone.format("wait until it does")
        )
    elif not seen.there:
        note = f"there is no list at {held.url} now. " + alone.format(
            "first put the list that was there back on your website"
        )
    elif new is None:
        note = (
            f"the list on your website at {held.url} is not signed with the key you have here. "
            "What it revokes is not in the new one, unless this computer's record says so"
        )
    elif new:
        note = (
            f"your website's list revokes {new} {'grant' if new == 1 else 'grants'} that this "
            "computer's record did not know of. The new list revokes them too"
        )
    else:
        return
    print(f"Note: {note}", file=sys.stderr)


def _publish_lines(held: Any, start: str) -> List[str]:
    return [f"{start} this file on your web server, as {held.url}:", f"   {held.path}"]


def cmd_bind(args: argparse.Namespace) -> int:
    """`vouch bind CERTIFICATE`: say which workspace this agent runs in, signed
    by the agent, in the file a server reads (``SpiffeBindings``)."""
    from vouch.identity import spiffe
    from vouch.policy._edit import one_at_a_time, still_held
    from vouch.servers.common import parse_duration

    given = args.certificate
    try:
        workspace: Any = given
        if given.startswith("spiffe://"):
            spiffe._workload_id(given)
        else:
            with open(os.path.expanduser(given), "rb") as f:
                workspace = spiffe.x509_svid_facts(f.read())
        seconds = parse_duration(args.valid_for or "1d")
        if not 1 <= seconds <= spiffe.MAX_BINDING_SECONDS:
            raise ValueError("--valid-for takes one second to 30 days, for example 7d")
    except OSError as e:
        print(f"Error: cannot read {given}: {e.strerror or e}", file=sys.stderr)
        return 1
    except spiffe.SpiffeError as e:
        why = {
            spiffe.REASON_SVID_EXPIRED: "it has expired",
            spiffe.REASON_SVID_NOT_YET_VALID: "it is not valid yet",
            spiffe.REASON_SPIFFE_ID_MALFORMED: "a workspace's name is like "
            "spiffe://example.org/alice, in small letters",
        }.get(e.reason, "it is not the certificate (PEM) of a workspace, with a spiffe:// name")
        print(f"Error: cannot use {given}: {why}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    identity = _signing_identity(args)
    if identity is None:
        return 1
    private_key, did = identity
    out = os.path.expanduser(args.out)
    try:
        binding = spiffe.issue_binding(
            _cli_signer(private_key, did),
            workspace,
            valid_seconds=seconds,
            **_post_quantum_choice(args),
        )
        name = binding["credentialSubject"]["spiffeId"]
        # A pipe, or this program's own output, is nobody else's to change.
        in_a_file = not _is_a_stream(out)
        with one_at_a_time(out) if in_a_file else contextlib.nullcontext():
            held: List[Any] = []
            if os.path.isfile(out) and os.path.getsize(out):
                with open(out, encoding="utf-8-sig") as f:
                    text = json.load(f)
                held = [text] if isinstance(text, dict) else text
                if not isinstance(held, list) or not all(map(spiffe.is_binding, held)):
                    raise ValueError(
                        f"{out} holds something other than bindings, so it was left as it is. "
                        "Name another file: --out bindings.json"
                    )

            def said_before(one: Any) -> bool:
                subject = one.get("credentialSubject") if isinstance(one, dict) else None
                return (
                    isinstance(subject, dict)
                    and one.get("issuer") == did
                    and subject.get("spiffeId") == name
                )

            kept = [one for one in held if not said_before(one)]
            if in_a_file:
                still_held(out)
            if not _write_json_file([*kept, binding], out, anew=True):
                return 1
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        print(f"Error: {out} is not JSON. Move it away, or name another --out", file=sys.stderr)
        return 1
    except (OSError, PolicyError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    # What goes to another program is the bindings alone.
    say = sys.stdout if in_a_file else sys.stderr
    did_what = "Renewed in" if len(kept) < len(held) else "Added to" if held else "Wrote"
    print(f"{did_what} {out}\n   {did}\n   runs in {name}", file=say)
    longer = "" if args.valid_for else ". For longer, add for example --valid-for 30d"
    print(f"   Until {binding['validUntil'][:16].replace('T', ' ')} UTC{longer}", file=say)
    if in_a_file:
        print(f"   The server reads this file: SpiffeBindings({json.dumps(os.path.basename(out))})")
        if not held:
            print(
                "   One file holds all your agents. If the server has one already, copy it here "
                "first and run this again: it adds to it"
            )
    return 0


def _add_parent_options(parser: argparse.ArgumentParser, what: str) -> None:
    """--parent and --no-parent, which say what a command signs under."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--parent",
        metavar="FILE",
        help=f"{what} (default: the file VOUCH_GRANT names, when it is set)",
    )
    group.add_argument(
        "--no-parent",
        dest="no_parent",
        action="store_true",
        help="Sign without a grant, even when VOUCH_GRANT is set",
    )


def _spend_cap(text: str) -> Union[int, float]:
    """What --max-spend takes: a number of zero or more."""
    from vouch.autosign import check_amount

    try:
        return check_amount(int(text) if text.isdigit() else float(text), "--max-spend")
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of zero or more") from None


class _CredentialFileError(ValueError):
    """The argument named a credential file that is missing or empty."""


def _read_credential_argument(token: str) -> str:
    """The credential text: the argument itself, or the contents of the file
    it names (``vouch verify credential.json``).

    An argument that is not JSON text is a file name, so a missing or empty
    file is reported as that rather than as JSON that does not parse."""
    if token.lstrip().startswith(("{", "[")):
        return token
    if not os.path.isfile(token):
        raise _CredentialFileError(f"file not found: {token}")
    with open(token, "r", encoding="utf-8") as f:
        text = f.read(_MAX_CREDENTIAL_FILE_BYTES + 1)
    if len(text) > _MAX_CREDENTIAL_FILE_BYTES:
        raise ValueError(f"{token} is too large to be a credential")
    if not text.strip():
        raise _CredentialFileError(f"the file is empty: {token}")
    return text


def _plain(text: Any) -> str:
    """Text read from a file, on one line and without control characters."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(text))


def _trust_lines(did: Any, policy_file: Optional[str] = None) -> List[str]:
    """How to accept what ``did`` signs, for one check or from now on.
    ``policy_file`` is the ``--policy`` of this check."""
    if not showable_did(did):
        return ["   Its signer's DID has unusual characters, so there is no command to trust it"]
    into = f" --policy {shlex.quote(policy_file)}" if policy_file else ""
    return [
        f"   To accept it, run `vouch trust {did}{into}`",
        f"   (or pass --trust {did} to trust it for this check only)",
    ]


def _mldsa_pin_lines(did: Any, token: str) -> List[str]:
    """How to give the ML-DSA key of the did:key ``did``, whose post-quantum
    proof this check had no key for. Nothing for another kind of DID: its
    DID document lists the key."""
    if not isinstance(did, str) or not did.startswith("did:key:") or not showable_did(did):
        return []
    shown = (
        shlex.quote(token) if len(token) < 200 and not token.lstrip().startswith("{") else "FILE"
    )
    return [
        "   A did:key names its Ed25519 key alone. Ask its signer for its keys file,",
        "   made where that identity is with: vouch whoami --keys > agent.txt",
        "   Then check it with:",
        f"   vouch verify {shown} --trust agent.txt",
    ]


def _not_looked_up(host: Optional[str], network: Any) -> Optional[str]:
    """Which setting of the policy keeps ``vouch verify`` from looking at a
    website, or None."""
    from vouch.net.hosts import host_listed

    if network is None or host is None:
        return None
    if not network.did_resolution:
        return "network.didResolution is off in your policy, so nothing is fetched"
    if network.fetch_hosts and not host_listed(host, network.fetch_hosts):
        return f"{host} is not in network.fetchHosts of your policy, so nothing is fetched there"
    return None


def _no_key_lines(
    did: str, signed: str, can_pass_key: bool, network: Any = None, not_listed: bool = False
) -> List[str]:
    """What `vouch verify` says when no key was found for ``did``: who it is,
    where its key is looked for, and how to fix it. ``not_listed``: its
    document was read, and does not list the key."""
    from vouch.net.hosts import did_host

    lines = [f"   Reason: no key was found for {shown_did(did)}, which signed {signed}"]
    if not showable_did(did):
        return lines
    barred = None if not_listed else _not_looked_up(did_host(did), network)
    if barred is not None:
        return [*lines, f"   {barred}. Pin its key in trust.keys, or change that setting"]
    if not_listed and did.startswith(("did:web:", "did:webvh:")):
        what, where = "DID document", _did_web_url(did)
        if did.startswith("did:webvh:"):
            from vouch.did import webvh as did_webvh

            what, where = "DID log", did_webvh.did_webvh_to_url(did)
        return [
            *lines,
            f"   Its {what} at {where} was read, and it does not list the key that signed this, "
            "or that DID is no longer in use",
            "   Its owner can sign again with a key that is listed there, or list this one",
        ]
    if did.startswith("did:web:"):
        lines.append(
            f"   Its key is read from its DID document at {_did_web_url(did)}, and none could be "
            "read there. To fix it:"
        )
        lines.append(
            "     - host the DID document there: `vouch did-document --out did.json` writes it, "
            "on the machine where that identity is saved"
        )
        lines.append("     - or use did:key identities, which need nothing hosted: `vouch init`")
        if can_pass_key:
            lines.append("     - or pass the issuer's public key with --key")
    elif did.startswith("did:webvh:"):
        from vouch.did import webvh as did_webvh

        try:
            url = did_webvh.did_webvh_to_url(did)
        except (TypeError, ValueError):
            url = None
        where = f"its DID log at {url}" if url else "its DID log"
        lines.append(f"   Its key is read from {where}, and none could be read there. To fix it:")
        lines.append(
            "     - host the log there: `vouch did-log --out did.jsonl` writes it, on the "
            "machine where that identity is saved"
        )
        lines.append("     - or give this check the log file: --did-log did.jsonl")
        if can_pass_key:
            lines.append("     - or pass the issuer's public key with --key")
    elif did.startswith("did:key:"):
        lines.append("   That did:key does not hold a usable Ed25519 public key.")
    else:
        lines.append("   Only did:key, did:web and did:webvh DIDs are looked up.")
        if can_pass_key:
            lines.append("   Pass the issuer's public key with --key.")
    return lines


def _did_log_dids(body: bytes) -> List[str]:
    """The did:webvh DIDs a DID log names (the ``id`` of each entry's
    state), in order and without repeats. Lines that are not entries are
    skipped: the log itself is checked when it is used."""
    from vouch.did import webvh as did_webvh

    dids: List[str] = []
    for line in body.splitlines():
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        state = entry.get("state") if isinstance(entry, dict) else None
        did = state.get("id") if isinstance(state, dict) else None
        if did_webvh.is_did_webvh(did) and did not in dids:
            dids.append(did)
    return dids


def _read_did_log(path: str) -> bytes:
    """A did:webvh log file, at most the hard byte cap.

    Raises:
      OSError: it cannot be read.
      ValueError: it is larger than the cap.
    """
    from vouch.did import webvh as did_webvh

    with open(path, "rb") as f:
        body = f.read(did_webvh.HARD_MAX_BYTES + 1)
    if len(body) > did_webvh.HARD_MAX_BYTES:
        raise ValueError("it is larger than a DID log may be (5 MiB)")
    return body


_REVOCATION_OFF = "   Not checked: whether it was revoked (checks.revocation is off)"


def _status_lists_of(*credentials: Any) -> List[str]:
    """The status lists named by credentials and the grants they carry."""
    found: List[str] = []
    for credential in credentials:
        if not isinstance(credential, dict):
            continue
        subject = credential.get("credentialSubject")
        links = subject.get("delegationChain") if isinstance(subject, dict) else None
        for link in links if isinstance(links, list) else []:
            found += _status_lists_of(link.get("parentCredential") if isinstance(link, dict) else 0)
        status = credential.get("credentialStatus")
        for entry in status if isinstance(status, list) else [status]:
            url = entry.get("statusListCredential") if isinstance(entry, dict) else None
            if isinstance(url, str) and url not in found:
                found.append(url)
    return found


def _status_lines(network: Any, *credentials: Any) -> List[str]:
    """What `vouch verify` says when it could not find out whether something
    was revoked: where the answer should be, and what to do."""
    from urllib.parse import urlsplit

    lines = ["   Reason: whether it was revoked could not be checked (status_unavailable)"]
    lists, asked = _status_lists_of(*credentials), False
    for url in lists[:5]:
        try:
            host = urlsplit(url).netloc.lower()
        except ValueError:
            host = None
        barred = _not_looked_up(host, network)
        asked = asked or barred is None
        lines.append(
            f"   Its status list: {_plain(url)}" + (f" ({_plain(barred)})" if barred else "")
        )
    if len(lists) > 5:
        lines.append(f"   and {len(lists) - 5} more")
    if not lists:
        lines.append("   Its credentialStatus names no status list")
    elif asked:
        lines.append(
            "   If the list is yours, put it at that address. Otherwise try again later: the "
            "website may be down, or the list there may be out of date"
        )
    return lines


def _policy_lookups(policy: Any) -> Dict[str, Any]:
    """What a policy says about a signature, as options of ``vouch.verify``:
    the keys it pins, the proofs it requires, its clock skew, and where it
    lets a look-up go."""
    if policy is None:
        return {}
    pins, network = policy.trust.keys, policy.network

    def pinned(kind: str) -> Any:
        return lambda did: getattr(pins.get(did), kind, None)

    return {
        "key_resolver": pinned("ed25519"),
        "mldsa_key_resolver": pinned("mldsa"),
        "slhdsa128_key_resolver": pinned("slhdsa128"),
        "allow_did_resolution": network.did_resolution,
        "fetch_hosts": network.fetch_hosts,
        "fetch_budget_seconds": network.fetch_budget,
        "require_post_quantum": policy.credential.require_post_quantum,
        "require_suites": policy.credential.require_suites,
        "clock_skew_seconds": policy.credential.clock_skew,
        "check_status": policy.checks.revocation,
    }


def _takes_no_grants(trust: Any) -> Optional[str]:
    """Why a policy lets in nobody who holds a grant, or None when it does. A
    policy that names no one has no say here, and one that lets in anyone
    lets in a holder too."""
    if trust.delegates_accepted or trust.allow_any_issuer or not trust.chain_roots():
        return None
    if trust.roots:
        return "your policy accepts no grants (trust.acceptDelegates is false)"
    return (
        "your policy lets in the names in trust.issuers and trust.keys, and nobody who holds a "
        "grant from them"
    )


def _chain_issuers(credential: Any) -> List[str]:
    """The issuers of a credential's delegation chain, root first."""
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    if not isinstance(chain, list):
        return []
    return [
        link["issuer"]
        for link in chain
        if isinstance(link, dict) and isinstance(link.get("issuer"), str)
    ]


def _credential_issuer(credential: Any) -> str:
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) else "the issuer"


def _proof_suites_of(*credentials: Any) -> Dict[str, Set[str]]:
    """The cryptosuites that each issuer's proofs name, in the credentials and
    in the grants they carry."""
    suites: Dict[str, Set[str]] = {}
    for one in credentials:
        subject = one.get("credentialSubject") if isinstance(one, dict) else None
        chain = subject.get("delegationChain") if isinstance(subject, dict) else None
        links = chain if isinstance(chain, list) else []
        for signed in (one, *(k.get("parentCredential") for k in links if isinstance(k, dict))):
            proof = signed.get("proof") if isinstance(signed, dict) else None
            named = suites.setdefault(_credential_issuer(signed), set())
            for member in proof if isinstance(proof, list) else [proof]:
                suite = member.get("cryptosuite") if isinstance(member, dict) else None
                if isinstance(suite, str):
                    named.add(suite)
    return suites


#: Why a credential with an ML-DSA proof is refused when no ML-DSA key for
#: its issuer is known (the verifier's own words).
_NO_MLDSA_KEY = "no ML-DSA key to check the post-quantum proof with"

#: The proofs that need a post-quantum key of a saved identity.
_POST_QUANTUM_PROOFS = {
    "post_quantum_public_key": {"mldsa44-jcs-2024", "mldsa65-jcs-2024"},
    "slhdsa128_public_key": {"slhdsa128-jcs-2024"},
}


def _saved_key(km: Optional[KeyManager], kind: str, carried: Dict[str, Set[str]]) -> Any:
    """``did -> key`` for a post-quantum key of the did:web and did:key
    identities in the local keystore whose proofs ``carried`` names, or None
    when it names no such proof. A did:key names its Ed25519 key alone, so
    its saved identity is where its ML-DSA key is known here."""
    signers = {did for did, suites in carried.items() if suites & _POST_QUANTUM_PROOFS[kind]}
    if km is None or not signers:
        return None

    def find(did: Any) -> Optional[str]:
        if not isinstance(did, str) or did not in signers:
            return None
        if not did.startswith(("did:web:", "did:key:")):
            return None
        if km.get_public_key(did) is None:
            return None
        passphrase = passphrase_from_env() if km.is_locked(did) else None
        try:
            return getattr(km, kind)(did, passphrase)
        except (FileNotFoundError, IdentityError):
            return None

    return find


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify a Vouch Credential.

    The signature is always checked. With --key that key is used for the
    credential's issuer. Otherwise each signer's key comes from its DID
    (did:key offline, did:web from its DID document, did:webvh from its
    DID log), except a did:web identity saved in the local keystore: its
    saved public key is used, and the output says so. A policy counts as it
    does for a server: a key it pins is that DID's only key, the proofs it
    requires have to be there, a call has to keep its limits, and nothing is
    fetched where it lets nothing be fetched. The policy in your home folder
    is no server's, so it sets no limits on a call. A did:key issuer is
    trusted only when it is pinned: --key, --trust (or trust.roots), or an
    identity saved in the local keystore. A did:webvh log is
    read from a --did-log file, or from beside a did:webvh identity saved by
    `vouch init --webvh`, before it is fetched; the log is checked either
    way, and the output says where it came from.
    """
    from vouch.keys.source import removed_settings

    stale = removed_settings()
    if stale:
        for name, new in stale.items():
            print(f"Error: {name} was removed in release 4.0: use {new}", file=sys.stderr)
        return 1
    public_key = args.key
    # --trust (repeatable); without it, those the command-line policy trusts to
    # start a chain (--policy, VOUCH_POLICY, ./vouch-policy.json,
    # $VOUCH_DIR/policy.json).
    from vouch.net.hosts import did_host
    from vouch.policy._edit import is_personal
    from vouch.policy._revoked import RevokedList, refused_by, words

    trusted_roots: Optional[List[str]] = None
    trust_pins: Dict[str, Dict[str, str]] = {}
    any_issuer, no_grants, callers = False, None, set()
    policy_file = getattr(args, "policy", None)
    revoked: Optional[str] = None
    try:
        policy = _cli_policy(policy_file)
        listed = None if policy is None else RevokedList.of(policy)
        revoked = None if listed is None else listed.text()
        if getattr(args, "trust", None):
            trusted_roots, trust_pins = _trust_arguments(args.trust)
        elif policy is not None:
            trusted_roots = policy.trust.chain_roots() or None
            any_issuer = policy.trust.allow_any_issuer
            no_grants = _takes_no_grants(policy.trust)
            callers = {*policy.trust.issuers, *policy.trust.keys, *policy.trust.roots}
    except (PolicyError, TrustedRootError, OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    lookups = _policy_lookups(policy)
    network = None if policy is None else policy.network
    try:
        pins = _key_pins(getattr(args, "mldsa_key", None))
        for did, keys in trust_pins.items():
            mine = pins.setdefault(did, {})
            for kind, key in keys.items():
                if mine.setdefault(kind, key) != key:
                    name = "SLH-DSA" if kind == "slhdsa128" else "ML-DSA"
                    raise ValueError(
                        f"--trust and --mldsa-key give two different {name} keys for {did}, so "
                        "neither is used. Give that identity's keys once, with --trust and the "
                        f"file it made. {_MAKE_KEYS_FILE}"
                    )
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    if pins:
        # The policy's own pins come first; then the ones given here.
        lookups = dict(lookups) if lookups else {"key_resolver": lambda did: None}
        for kind in ("mldsa", "slhdsa128"):
            given = {did: keys[kind] for did, keys in pins.items() if kind in keys}
            name = f"{kind}_key_resolver"
            if given:
                lookups[name] = _first_answer(lookups.get(name), given.get)
    try:
        try:
            from vouch.keys import _load_json_text

            # A member named twice is refused: readers differ on which copy wins.
            credential = _load_json_text(_read_credential_argument(args.token), unique_members=True)
        except _CredentialFileError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except (OSError, UnicodeDecodeError, ValueError) as e:
            print(f"Error: credential is not valid JSON: {e}", file=sys.stderr)
            return 1

        if isinstance(credential, list):
            found = refused_by(revoked, *credential)
            if found is not None:
                return _print_refused(words(*found), _credential_issuer(credential[-1]), args.json)
            if public_key:
                print(
                    "Error: --key is for one credential. Use --trust for a chain", file=sys.stderr
                )
                return 1

        try:
            km: Optional[KeyManager] = KeyManager()
        except OSError:
            km = None
        # The did:web DIDs whose key came from the local keystore, in the order
        # they were used, and every DID whose key was looked up.
        from_keystore: List[str] = []
        looked_up: List[str] = []
        # The did:key identities saved in the local keystore that were used:
        # saving one is pinning it on this machine.
        saved_did_keys: List[str] = []

        pinned: List[str] = []  # those whose key the policy pins

        def keystore_key(did: Any) -> Optional[str]:
            if not isinstance(did, str):
                return None
            looked_up.append(did)
            pin = lookups["key_resolver"](did) if lookups else None
            if pin is not None:
                pinned.append(did)
                return pin
            if km is not None and did.startswith("did:key:"):
                key = km.get_public_key(did)
                if key and did not in saved_did_keys:
                    saved_did_keys.append(did)
                return key
            if km is None or not did.startswith("did:web:"):
                return None
            key = km.get_public_key(did)
            if key and did not in from_keystore:
                from_keystore.append(did)
            return key

        # did:webvh logs this check reads here instead of fetching them: each
        # --did-log file, then the log `vouch init --webvh` saved beside a
        # did:webvh identity in the local keystore. url -> (DID, log, where).
        from vouch.did import webvh as did_webvh

        local_logs: Dict[str, Tuple[str, bytes, str]] = {}
        for path in getattr(args, "did_log", None) or []:
            try:
                body = _read_did_log(path)
            except (OSError, ValueError) as e:
                print(f"Error: cannot use --did-log {path}: {e}", file=sys.stderr)
                return 1
            dids = _did_log_dids(body)
            if not dids:
                print(
                    f"Error: --did-log {path} is not a did:webvh log (no entry names a "
                    "did:webvh DID)",
                    file=sys.stderr,
                )
                return 1
            for did in dids:
                local_logs[did_webvh.did_webvh_to_url(did)] = (did, body, path)
        if km is not None:
            for did in _saved_webvh_dids(km):
                url = did_webvh.did_webvh_to_url(did)
                if url in local_logs:
                    continue
                try:
                    body = _read_did_log(_webvh_log_path(km, did))
                except (OSError, ValueError):
                    continue
                local_logs[url] = (did, body, "your local keystore")
        # The DIDs whose log was read here, in the order they were used.
        logs_used: List[str] = []

        def fetch_hosted(url: str) -> bytes:
            return did_webvh._fetch_log(url, 10.0, did_webvh.WebvhLimits().max_bytes, True)

        def barred(did: str) -> bool:
            return _not_looked_up(did_host(did), network) is not None

        def did_log_fetcher(url: str) -> bytes:
            hit = local_logs.get(url)
            if hit is None:
                return fetch_hosted(url)
            if hit[2] == "your local keystore" and not barred(hit[0]):
                # The hosted log wins when there is one: it has any rotation
                # or deactivation made since. The saved copy stands in only
                # while nothing is hosted (or it cannot be reached).
                try:
                    return fetch_hosted(url)
                except did_webvh.DIDWebVHError as e:
                    if e.code not in (
                        did_webvh.NOT_FOUND,
                        did_webvh.FETCH_FAILED,
                        did_webvh.TIMEOUT,
                    ):
                        raise
            if hit[0] not in logs_used:
                logs_used.append(hit[0])
            return hit[1]

        # A log given here is read whatever the policy says about look-ups.
        # So is a saved one, when the policy keeps this check off the network.
        held = {did for did, _, where in local_logs.values() if where != "your local keystore"}
        held |= {did for did, _, _ in local_logs.values() if barred(did)}
        did_log_fetcher.holds = held.__contains__  # type: ignore[attr-defined]

        # Each run is its own process, so an in-memory replay store would
        # remember nothing from one run to the next: this inspection check
        # does not use one (and so it can also show a long-lived credential
        # such as a certificate).
        # A post-quantum key a lookup answers makes its proof required. The
        # local keystore answers only for an issuer whose proofs here have
        # that one: a saved identity also signs classical credentials (with the
        # key `vouch init --env` exports), and this inspection check reads
        # those as they are.
        is_chain = isinstance(credential, list)
        carried = _proof_suites_of(*(credential if is_chain else [credential]))
        grant_delegatee = _delegatee_of(credential)
        issuer = _credential_issuer(credential[0] if is_chain and credential else credential)
        pin = lookups["key_resolver"](issuer) if lookups else None
        if public_key and pin is not None and not _same_ed25519(public_key, pin):
            return _print_refused(REASON_POLICY_KEY_NOT_PINNED, issuer, args.json)
        given = {
            **lookups,
            "did_log_fetcher": did_log_fetcher if local_logs else None,
            "key_resolver": keystore_key,
            "mldsa_key_resolver": _first_answer(
                lookups.get("mldsa_key_resolver"),
                _saved_key(km, "post_quantum_public_key", carried),
            ),
            "slhdsa128_key_resolver": _first_answer(
                lookups.get("slhdsa128_key_resolver"),
                _saved_key(km, "slhdsa128_public_key", carried),
            ),
        }
        chain_root = issuer if is_chain else next(iter(_chain_issuers(credential)), None)
        if grant_delegatee is not None and not is_chain and chain_root is None:
            chain_root = issuer
        if no_grants is not None and chain_root in (trusted_roots or ()):
            # Someone the policy names may still call, whatever grant they hold.
            holder = _delegatee_of(credential[-1]) if is_chain and credential else grant_delegatee
            if (holder or issuer) not in callers:
                # Trusting the giver as a root turns grants on, unless the
                # policy says no to them itself.
                off = policy.trust.roots or policy.trust.accept_delegates is False
                lines = () if off else _trust_lines(chain_root, policy_file)
                return _print_refused(no_grants, issuer, args.json, lines)
        if any_issuer and not trusted_roots and grant_delegatee is not None and not is_chain:
            # Anyone may call, and a grant still counts only from a root.
            return _print_refused(
                "the chain's starting point is not trusted",
                issuer,
                args.json,
                _trust_lines(chain_root, policy_file),
            )

        def keystore_notes(valid: bool) -> List[str]:
            """What was read here and not where other machines read it."""
            notes = [
                f"   Key from your local keystore for {did}; other machines resolve it from "
                f"{_did_web_url(did)}"
                for did in from_keystore
            ]
            by_did = {entry[0]: entry for entry in local_logs.values()}
            for did in logs_used:
                _, body, where = by_did[did]
                url = did_webvh.did_webvh_to_url(did)
                if valid:
                    notes.append(
                        f"   DID log for {did} read from {where}; other machines fetch it from {url}"
                    )
                    continue
                # Say exactly why a local log was not good enough.
                try:
                    did_webvh.verify_did_webvh_log(did, body)
                except Exception as e:  # noqa: BLE001 - shown to the user as the reason
                    notes.append(f"   The DID log for {did} from {where} does not verify: {e}")
                else:
                    notes.append(f"   DID log for {did} read from {where}")
            return notes

        from vouch.policy._names import callers_by_name, names_document
        from vouch.verifier import _agents_of, _policy_refusal, _policy_status_fetch

        by_name = callers_by_name(names_document(policy)) if policy is not None else []

        # The rules a server has for a call. A grant is no call, and the
        # personal policy is no server's.
        named = policy_file or os.environ.get("VOUCH_POLICY")
        a_server = policy is not None and (named or not is_personal(policy.source))
        # credential.maxGrantLifetime, from a server's policy.
        grant_limit = policy.credential.max_grant_lifetime if a_server else None
        if is_chain:

            def grant_refusal(grant: Any) -> Optional[str]:
                # The policy's credential limits and checks, then its target
                # and rules, as vouch.verify applies them with as_grant=True.
                broken = _within_policy(policy, grant, True)
                if isinstance(broken, str):
                    return broken
                intent = grant["credentialSubject"].get("intent")
                return _policy_refusal(policy, intent, "", True, chain=())

            held: Optional[Callable[[Any], Optional[str]]] = None
            if a_server and credential:
                # Every grant in the chain is held to the policy as
                # vouch.verify holds one grant with as_grant=True.
                given["status_fetch"] = _policy_status_fetch(policy, credential[-1], True)
                held = grant_refusal
            code = _verify_grant_chain(
                credential,
                trusted_roots,
                given,
                network,
                as_json=args.json,
                file=policy_file,
                from_keystore=from_keystore,
                policy_refusal=held,
                grant_limit=grant_limit,
                by_name=by_name,
            )
            if not args.json:
                for note in keystore_notes(code == 0):
                    print(note)
            return code
        a_call = grant_delegatee is None and _is_a_call(credential)
        servers = a_server and a_call
        # A grant under a server's policy, held to its rules as vouch.verify
        # holds one with as_grant=True.
        servers_grant = a_server and grant_delegatee is not None
        status_fetch = None
        if servers or servers_grant:
            # The policy's credential limits and checks, for a call and a
            # grant alike, as vouch.verify applies them.
            broken = _within_policy(policy, credential, servers_grant)
            if isinstance(broken, str):
                return _print_refused(broken, issuer, args.json)
        if servers or servers_grant:
            # A status list older than the statusMaxAge of the rule's tier is
            # not used, as in vouch.verify and a guard.
            status_fetch = _policy_status_fetch(policy, credential, grant_delegatee is not None)
        try:
            outcome = resolve_and_verify(
                credential,
                public_key=public_key or None,
                **given,
                trusted_root=trusted_roots,
                require_pinned_did_key=not (any_issuer and a_call),
                replay_store=False,
                # A grant is recognised by itself: it names a delegatee.
                as_grant=grant_delegatee is not None,
                status_fetch=status_fetch,
                # Named below, with the lines that pin the ML-DSA key.
                _mldsa_key_error=True,
                _callers_by_name=by_name,
            )
        except MissingMLDSAKeyError:
            # --key gave the Ed25519 key alone, and the credential carries an
            # ML-DSA proof too: a refusal, never a crash.
            return _print_refused(
                _NO_MLDSA_KEY, issuer, args.json, _mldsa_pin_lines(issuer, args.token)
            )
        valid, passport = outcome
        found = refused_by(revoked, credential) if valid else None
        if found is not None:
            return _print_refused(words(*found), issuer, args.json)
        if valid and passport is not None and grant_limit is not None:
            from vouch.policy import grant_too_long

            windows = [(link.valid_from, link.valid_until) for link in passport.delegation_chain]
            if grant_delegatee is not None:
                windows.append((passport.valid_from, passport.valid_until))
            if grant_too_long(windows, grant_limit) is not None:
                return _print_refused(
                    REASON_POLICY_GRANT_LIFETIME, issuer, args.json, _grant_limit_lines(grant_limit)
                )
        if (servers or servers_grant) and valid and passport is not None:
            # The policy's target and rules, as a server reading it applies them.
            refusal = _policy_refusal(
                policy,
                passport.intent,
                passport.issuer,
                bool(servers_grant),
                chain=_agents_of(passport),
            )
            if refusal is not None:
                return _print_refused(refusal, issuer, args.json)
        if public_key:
            key_source = "the key you supplied"
        elif issuer in pinned:
            key_source = "the key your policy pins"
        elif issuer in from_keystore or issuer in saved_did_keys:
            key_source = "your local keystore"
        else:
            key_source = "the issuer's DID"

        if valid and passport:
            if args.json:
                result = {
                    "valid": True,
                    "key_source": key_source,
                    "sub": passport.sub,
                    "issuer": passport.issuer,
                    "valid_from": passport.valid_from,
                    "valid_until": passport.valid_until,
                    "credential_id": passport.credential_id,
                    "intent": passport.intent,
                }
                if passport.delegation_chain:
                    result["delegation_root"] = passport.delegation_chain[0].issuer
                if passport.key_named_by is not None:
                    result["key_named_by"] = passport.key_named_by
                if passport.parent_grant_digest is not None:
                    result["parent_grant_digest"] = passport.parent_grant_digest
                if grant_delegatee is not None:
                    result["grant_to"] = grant_delegatee
                if from_keystore:
                    result["keys_from_local_keystore"] = list(from_keystore)
                print(json.dumps(result, indent=2))
            else:
                print("✅ VALID")
                print(f"   Subject: {_plain(passport.sub)}")
                print(f"   Issuer:  {_plain(passport.issuer)}")
                print(f"   Intent:  {json.dumps(passport.intent)}")
                if grant_delegatee is not None:
                    print(
                        f"   A grant: it lets {_plain(grant_delegatee)} act, within the intent "
                        f"above, until {passport.valid_until}"
                    )
                if passport.delegation_chain:
                    print(f"   Chain:   starts at {_plain(passport.delegation_chain[0].issuer)}")
                print(f"   Signature checked against {key_source}")
                if passport.key_named_by is not None:
                    print(f"   Its second key was named by {_plain(passport.key_named_by)}")
                if not lookups.get("check_status", True) and _status_lists_of(credential):
                    print(_REVOCATION_OFF)
                for note in keystore_notes(True):
                    print(note)
                if passport.parent_grant_digest is not None:
                    # Any digest, an empty string included, makes this a
                    # sub-grant.
                    print(f"   {SUB_GRANT_NOTE}")
            return 0

        reason = getattr(outcome, "reason", None)
        sub_grant_alone = _names_parent_grant(credential) and reason in (
            REASON_CHAIN_REQUIRED,
            REASON_UNPINNED_DID_KEY,
        )
        if args.json:
            # Same reason the plain output gives, so a script can tell a
            # tampered credential from an expired one or an unnamed signer.
            shown = reason or "verification_failed"
            if sub_grant_alone:
                shown = _SUB_GRANT_ALONE
            elif reason == REASON_CHAIN_REQUIRED:
                shown = _NOT_TRUSTED_NO_GRANT
            refusal = {"valid": False, "reason": shown}
            if issuer:
                refusal["issuer"] = issuer
            if reason in _NO_STATUS:
                refusal["status_lists"] = _status_lists_of(credential)
            _with_help(refusal, shown, reason)
            print(json.dumps(refusal, indent=2))
            return 1
        print("❌ INVALID")
        chain_issuers = _chain_issuers(credential)
        if reason == REASON_NO_KEY:
            lines = _no_key_lines(
                issuer,
                "this credential",
                can_pass_key=True,
                network=network,
                not_listed=outcome.key_not_listed,
            )
        elif reason in _NO_STATUS:
            lines = _status_lines(network, credential)
        elif reason == _NO_MLDSA_KEY and not chain_issuers:
            lines = [f"   Reason: {reason}", *_mldsa_pin_lines(issuer, args.token)]
        elif sub_grant_alone:
            # Never advise trusting its issuer: that agent holds a grant, and
            # would become a starting point of its own.
            lines = [
                f"   Reason: {_SUB_GRANT_ALONE}",
                "   Check the whole grant chain: the file `vouch delegate --parent` wrote",
            ]
        elif reason == REASON_CHAIN_REQUIRED:
            lines = [f"   Reason: {_NOT_TRUSTED_NO_GRANT}", *_trust_lines(issuer, policy_file)]
        elif reason == REASON_UNPINNED_DID_KEY:
            lines = [
                f"   Reason: {reason}",
                "   Anyone can make a did:key, so this check trusts one only when you name it",
                *_trust_lines(issuer, policy_file),
            ]
        elif reason == "delegation_issuer_key_unresolved":
            # Grants are checked root first, and each one's key is looked up
            # just before it is checked, so the last chain issuer looked up is
            # the one with no key.
            unresolved = next((d for d in reversed(looked_up) if d in chain_issuers), None)
            if unresolved is None:
                unresolved = chain_issuers[0] if chain_issuers else "a grant's issuer"
            lines = _no_key_lines(
                unresolved,
                "a grant in the chain",
                can_pass_key=False,
                network=network,
                not_listed=outcome.key_not_listed,
            )
        elif reason and reason.startswith("the chain's starting point is not trusted"):
            lines = [
                "   Reason: the chain's starting point is not trusted",
                *_trust_lines(chain_issuers[0] if chain_issuers else None, policy_file),
            ]
        else:
            lines = [f"   Reason: {reason}"] if reason else []
            if reason == REASON_PARENT_MISMATCH:
                lines.append(f"   {_PARENT_MISMATCH_NOTE}")
        for line in lines + keystore_notes(False):
            print(line)
        # The same help --json gives: for the reason as shown, else the code.
        if sub_grant_alone:
            _say_help(_refusal_help(_SUB_GRANT_ALONE, reason))
        elif reason == REASON_CHAIN_REQUIRED:
            _say_help(_refusal_help(_NOT_TRUSTED_NO_GRANT, reason))
        else:
            _say_help(_refusal_help(reason or "verification_failed"))
        return 1

    except Exception as e:
        print(f"Error verifying credential: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


def _is_a_call(credential: Any) -> bool:
    """Whether it says what its signer does, as a call does."""
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    return isinstance(subject, dict) and isinstance(subject.get("intent"), dict)


#: The status list of a credential, or of a grant it carries, was not had.
_NO_STATUS = ("status_unavailable", "delegation_status_unavailable")


def _delegatee_of(credential: Any) -> Optional[str]:
    """Who a grant lets act, or None when the credential is not a grant."""
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return intent["delegatee"] if is_grant_intent(intent) else None


_PARENT_MISMATCH_NOTE = (
    "A grant in the chain was not made under the grant before it: a grant was changed, or the "
    "chain was cut short or put together from other chains."
)


_SUB_GRANT_ALONE = "this is a sub-grant, and the grants above it are not in this file"


def _names_parent_grant(credential: Any) -> bool:
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    return isinstance(subject, dict) and "parentGrantDigest" in subject


_ORDINALS = "first second third fourth fifth sixth seventh eighth ninth tenth".split()


def _nth(index: int) -> str:
    return f"the {_ORDINALS[index]} grant" if index < len(_ORDINALS) else f"grant {index + 1}"


def _not_a_grant_chain(grants: List[Any]) -> Optional[str]:
    """Why the list is not one `vouch delegate --parent` would write, from the
    entries alone, or None."""
    if not grants:
        return "the file holds no grants"
    for index, grant in enumerate(grants):
        if not isinstance(grant, dict):
            return f"entry {index + 1} in the file is not a grant"
        if _delegatee_of(grant) is None:
            return (
                f"entry {index + 1} in the file is not a grant: it names nobody it lets act, "
                "as a credential for one call does. A chain file holds only grants"
            )
    return _SUB_GRANT_ALONE if _names_parent_grant(grants[0]) else None


def _chain_reason(
    grants: List[Any], reason: str, lookups: Dict[str, Any], network: Any
) -> List[str]:
    """What is wrong with a grant chain, in words."""
    if reason.endswith(REASON_PARENT_MISMATCH):
        return [f"   Reason: {_PARENT_MISMATCH_NOTE}"]
    found = re.match(r"credential (\d+)\b", reason)
    if found and reason.endswith("failed verification"):
        grant = grants[int(found.group(1))]
        issuer = _credential_issuer(grant)
        outcome = resolve_and_verify(
            grant, as_grant=True, replay_store=False, require_pinned_did_key=False, **lookups
        )
        detail = outcome.reason
        if detail == REASON_NO_KEY:
            return _no_key_lines(
                issuer,
                "a grant in the chain",
                can_pass_key=False,
                network=network,
                not_listed=outcome.key_not_listed,
            )
        if detail in _NO_STATUS:
            return _status_lines(network, grant)
        return [f"   Reason: the grant from {shown_did(issuer)} was refused: {detail}"]
    if found and int(found.group(1)) and not _names_parent_grant(grants[int(found.group(1))]):
        return [
            f"   Reason: {_nth(int(found.group(1)))} was not made under the one before it, so this "
            "is not one chain",
            "   Check each grant by itself, in a file of its own",
        ]
    if found:
        return [f"   Reason: {_nth(int(found.group(1)))} is not written the way a grant is"]
    link = re.match(r"link (\d+): (.*)", reason, re.DOTALL)
    if link is None:
        return [f"   Reason: {_plain(reason)}"]
    upper, lower = _nth(int(link.group(1))), _nth(int(link.group(1)) + 1)
    said = link.group(2)
    wider = re.match(r"(\w+) .* is not within the granted", said, re.DOTALL)
    if wider:
        given, asked = (
            json.dumps(
                (grants[int(link.group(1)) + step]["credentialSubject"]["intent"]).get(wider[1])
            )
            for step in (0, 1)
        )
        return [
            f"   Reason: {lower} allows more than the one before it: {wider[1]} {asked}, where "
            f"{given} was granted"
        ]
    if "child validity" in said:
        return [f"   Reason: {lower} is valid outside the time of the one before it"]
    if "child issuer" in said:
        return [
            f"   Reason: {lower} is signed by {shown_did(_credential_issuer(grants[int(link.group(1)) + 1]))}, "
            f"and {upper} was given to {shown_did(_delegatee_of(grants[int(link.group(1))]))}"
        ]
    return [f"   Reason: {_plain(reason)}"]


def _grant_limit_lines(limit: Optional[float]) -> List[str]:
    """What to do about a grant longer than credential.maxGrantLifetime."""
    from vouch.policy import _human

    most = _human(limit) if limit is not None else "the limit"
    return [
        f"   This server's policy lets a grant last at most {most}, and every grant must end",
        f"   Ask whoever gave the grant to make it again with --valid-for {most} on vouch delegate",
    ]


def _verify_grant_chain(
    grants: List[Any],
    roots: Optional[List[str]],
    lookups: Dict[str, Any],
    network: Any,
    *,
    as_json: bool,
    file: Optional[str] = None,
    from_keystore: Sequence[str] = (),
    policy_refusal: Optional[Callable[[Any], Optional[str]]] = None,
    grant_limit: Optional[float] = None,
    by_name: Sequence[str] = (),
) -> int:
    """`vouch verify` on a grant chain: a JSON list of grants, root first, as
    `vouch delegate --parent` writes it. Every grant is checked, from a root
    you trust down to the agent that holds the chain. With ``grant_limit``
    (the policy's credential.maxGrantLifetime), each verified grant must also
    end, and last no longer than that. ``policy_refusal`` (a server's policy)
    then says why it refuses a grant, or None."""
    from vouch._help import grant_code_for
    from vouch.identity.fleet import KEY_FROM_DID, _verify_delegated_chain
    from vouch.policy import grant_too_long

    root = _credential_issuer(grants[0]) if grants else None
    trusted = {_root_did(r) for r in roots or []}
    lines: List[str] = []
    leaf = None
    code: Optional[str] = None
    reason = _not_a_grant_chain(grants)
    if reason is not None:
        code = grant_code_for(reason)
        lines = [f"   Reason: {reason}"]
        if reason == _SUB_GRANT_ALONE:
            # Never advise trusting its issuer, which holds a grant itself.
            lines.append("   Check the whole file `vouch delegate --parent` wrote")
    elif root not in trusted:
        reason = "the chain's starting point is not trusted"
        lines = [f"   Reason: {reason}", *_trust_lines(root, file)]
    else:
        result = _verify_delegated_chain(
            grants,
            {did: KEY_FROM_DID for did in trusted},
            lookups,
            replay_store=False,
            grants_only=True,
            callers_by_name=by_name,
        )
        leaf = result.leaf if result.ok else None
        if leaf is None:
            reason = result.reason or "verification_failed"
            code = result.code
            lines = _chain_reason(grants, reason, lookups, network)
        elif (
            grant_too_long([(g.get("validFrom"), g.get("validUntil")) for g in grants], grant_limit)
            is not None
        ):
            # Every grant verified, so these are the windows their issuers signed.
            leaf = None
            reason = REASON_POLICY_GRANT_LIFETIME
            lines = [f"   Reason: {reason}", *_grant_limit_lines(grant_limit)]
        elif policy_refusal is not None:
            # Every grant has verified: each one is held to the policy.
            for grant in grants:
                reason = policy_refusal(grant)
                if reason is not None:
                    leaf = None
                    lines = [f"   Reason: {reason}"]
                    break
    if leaf is None:
        if as_json:
            refusal = {"valid": False, "reason": reason}
            if root is not None:
                refusal["delegation_root"] = root
            _with_help(refusal, reason, code=code)
            print(json.dumps(refusal, indent=2))
        else:
            print("❌ INVALID")
            for line in lines:
                print(line)
            _say_help(_refusal_help(reason))
        return 1
    holder = (leaf.intent or {}).get("delegatee")
    if as_json:
        answer = {
            "valid": True,
            "delegation_root": root,
            "grants": len(grants),
            "grant_to": holder,
            "intent": leaf.intent,
            "valid_from": leaf.valid_from,
            "valid_until": leaf.valid_until,
        }
        if from_keystore:
            answer["keys_from_local_keystore"] = list(from_keystore)
        print(json.dumps(answer, indent=2))
        return 0
    count = "one grant" if len(grants) == 1 else f"{len(grants)} grants"
    print("✅ VALID")
    print(f"   Chain:   {count}, starting at {_plain(root)}")
    print(f"   Intent:  {json.dumps(leaf.intent)}")
    print(f"   It lets {_plain(holder)} act, within the intent above, until {leaf.valid_until}")
    if not lookups.get("check_status", True) and _status_lists_of(*grants):
        print(_REVOCATION_OFF)
    return 0


#: Said after a keys line or file that cannot be used: how to make a good one.
_MAKE_KEYS_FILE = "Make it where that identity is: vouch whoami --keys > agent.txt"


def _trust_arguments(given: Sequence[str]) -> Tuple[List[str], Dict[str, Dict[str, str]]]:
    """The DIDs ``vouch verify --trust`` names, and the post-quantum keys a
    keys file or line gave with them (``{did: {"mldsa", "slhdsa128"}}``).

    A value is a DID, a domain or its web address, the line ``vouch whoami
    --keys`` prints, or a file with that line (``agent.txt``). A file or a
    line names the DID and its keys at once, so a did:key needs no
    ``--mldsa-key`` too.

    Raises:
      ValueError: a keys file or line that cannot be read.
      OSError: the file cannot be read.
    """
    from vouch.cli._agent_line import is_file_name, read_named

    roots: List[str] = []
    keys: Dict[str, Dict[str, str]] = {}
    for value in given:
        text = value.strip()
        # A .txt file or a path: a file. acme.com stays the domain it reads
        # as, even beside a file of that name.
        as_keys = is_file_name(text) or (text.startswith("did:") and "=" in text)
        if not as_keys:
            roots.append(_root_did(value))
            continue
        try:
            named = read_named(text)
        except ValueError as e:
            if str(e.args[0] if e.args else "").endswith(_MAKE_KEYS_FILE):
                raise
            raise ValueError(f"--trust {value}: {e}. {_MAKE_KEYS_FILE}") from None
        if named is None:
            raise ValueError(f"--trust {value}: the file holds no DID. {_MAKE_KEYS_FILE}")
        roots.append(named.did)
        if named.keys and named.keys.get("mldsa"):
            if keys.get(named.did, named.keys) != named.keys:
                raise ValueError(
                    f"--trust names {named.did} twice, with two different keys, so neither is "
                    f"used. Give it once. {_MAKE_KEYS_FILE}"
                )
            keys[named.did] = dict(named.keys)
    return roots, keys


def _root_did(value: str) -> str:
    """The DID a --trust or --root names: a DID, a domain, or the web address
    a domain was copied from."""
    from vouch.policy._edit import typed_root

    return typed_root(value)


def _print_refused(
    reason: Optional[str], issuer: Optional[str], as_json: bool, more: Iterable[str] = ()
) -> int:
    if as_json:
        shown: Dict[str, Any] = {"valid": False, "reason": reason}
        print(
            json.dumps(
                _with_help({**shown, **({"issuer": issuer} if issuer else {})}, reason), indent=2
            )
        )
    else:
        print("❌ INVALID")
        print(f"   Reason: {reason}")
        for line in more:
            print(line)
        _say_help(_refusal_help(reason))
    return 1


def _refusal_help(*reasons: Optional[str]) -> Optional[str]:
    """The help for the first of ``reasons`` the help table knows, else None.
    The help is fixed text, never anything the credential says."""
    from vouch._help import help_for

    for reason in reasons:
        found = help_for(reason)
        if found is not None:
            return found
    return None


def _with_help(
    refusal: Dict[str, Any], *reasons: Optional[str], code: Optional[str] = None
) -> Dict[str, Any]:
    """``refusal`` with ``code`` and then ``help`` added as its last keys, when
    the help table has them for one of ``reasons``. ``code`` is the exact code
    when the check gave one. The keys before them stay as they were."""
    from vouch._help import code_for

    code = code or next(filter(None, map(code_for, reasons)), None)
    if code is not None:
        refusal["code"] = code
    found = _refusal_help(*reasons)
    if found is not None:
        refusal["help"] = found
    return refusal


def _say_help(found: Optional[str]) -> None:
    """The "What to do" line on stderr, after the verdict on stdout."""
    from vouch.cli import _help_line

    sys.stdout.flush()
    _help_line.say(found)


def _cli_policy(path: Optional[str] = None) -> Optional[Any]:
    """The command-line policy, or None when there is no policy file at all.

    Raises:
      PolicyError: a policy file is named or found but does not load.
    """
    from vouch.policy import load_policy

    try:
        return load_policy(path, cli=True)
    except PolicyError as e:
        if str(e).startswith("no policy file"):
            return None
        raise


def _short_root(given: str) -> str:
    """A root as a person can type it again: the file for a long line."""
    return "root.txt" if "=" in given else shlex.quote(given)


def _say_no_such_file(given: str) -> None:
    """Say that a root written like a file was taken as a domain."""
    from vouch.cli._agent_line import reads_as_domain

    if reads_as_domain(given):
        name = _plain(given.strip())
        print(f"   There is no file {name} here, so this trusts the web domain {name}")


def _say_roots_without_a_key(policy: Any, dids: Iterable[str]) -> None:
    """For each root in ``dids`` whose ML-DSA key the policy does not pin: say
    that calls stay refused until it is added, and the line that adds it."""
    if not policy.credential.require_post_quantum:
        return
    missing = set(_names_without_a_key(policy))
    for did in dict.fromkeys(dids):
        if did not in missing:
            continue
        print(
            f"   Calls stay refused until this policy also has the second key of {did}: it signs "
            "with two keys, and its DID names only one"
        )
        print(
            f"   To add it: vouch trust --mldsa-key {shlex.quote(did)}=KEY"
            f"{_policy_option(policy.source)}"
        )
        print("   KEY is what vouch whoami --mldsa-key prints where that identity is")


def _trust_command(args: argparse.Namespace, *, name: str = "", yes: bool = False) -> str:
    """The trust (or untrust) command this run was, for a message to repeat."""
    words = ["vouch", name or args.command, args.root]
    if getattr(args, "policy", None):
        words += ["--policy", args.policy]
    for pin in getattr(args, "mldsa_key", None) or ():
        words += ["--mldsa-key", pin]
    return " ".join(shlex.quote(w) for w in words) + (" --yes" if yes else "")


def _reach(path: str) -> None:
    """Raise the PermissionError of a folder this user may not open, in which
    every file would look missing."""
    with contextlib.suppress(FileNotFoundError, NotADirectoryError):
        os.lstat(path)


def cmd_trust(args: argparse.Namespace) -> int:
    """Save, list or remove trusted starting points for delegation chains, in
    the policy in use here: --policy, VOUCH_POLICY,
    ./vouch-policy.json, else the personal one ($VOUCH_DIR/policy.json).
    A did:key root is trusted with its post-quantum key: its line (or a file
    with it) tells the key, or the identity is saved on this computer.
    --mldsa-key pins the key of anyone else."""
    from vouch.cli._agent_line import read_named, reads_as_domain
    from vouch.policy import load_policy
    from vouch.policy._edit import change_root, policy_in_use, root_argument

    add = args.command != "untrust"
    try:
        pins = _key_pins(getattr(args, "mldsa_key", None))
        a_name = args.root is not None and not reads_as_domain(args.root)
        named = read_named(args.root) if a_name else None
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    root = args.root if named is None else named.did
    if add and named is not None and named.keys:
        if pins.setdefault(named.did, named.keys) != named.keys:
            print(f"Error: two different keys are given for {named.did}", file=sys.stderr)
            return 1
    try:
        path, personal = policy_in_use(args.policy)
        _reach(path)
        if not personal and not os.path.lexists(path):
            says = "--policy" if args.policy else "VOUCH_POLICY"
            wanted = _short_root(args.root) if args.root and add else "yourcompany.com"
            print(f"Error: there is no file {path} ({says} names it)", file=sys.stderr)
            print(
                f"   To make it: vouch policy init {shlex.quote(path)} --root {wanted}",
                file=sys.stderr,
            )
            return 1
        if args.root is None and pins:
            return _pin_in_policy(path, pins)
        if args.root is None:
            saved = load_policy(path, env={}).trust.roots if os.path.lexists(path) else ()
            if not saved:
                print("No trusted roots saved. Add one with: vouch trust yourcompany.com")
                return 0
            print(f"Trusted roots ({path}):")
            for did in saved:
                print(f"   {did}")
            return 0
        change = change_root(root, add=add, path=args.policy, confirmed=args.yes)
    except PolicyError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: cannot change {path}: {e.strerror or e}", file=sys.stderr)
        return 1
    if change.affected and not change.changed:
        print(f"Nothing was changed yet, because this also changes who else may call ({path}):")
        for name in change.affected:
            print(f"   {name}")
        if add:
            print("   They may call on their own today. They would then need a grant from a root.")
        else:
            print("   They need a grant from a root today. They could then call on their own.")
        print(f"To go ahead: {_trust_command(args, yes=True)}")
        return 1
    if not change.changed:
        print(
            f"Already trusted: {change.root} ({path})"
            if add
            else f"{change.root} was not trusted ({path})."
        )
        if add and pins and _pin_in_policy(path, pins):
            return 1
        if add:
            _say_roots_without_a_key(load_policy(path, env={}), [change.root])
        return 0 if add else 1
    print(f"Trusted: {change.root}" if add else f"No longer trusted: {change.root}")
    print(f"   Saved in {path}")
    if pins and _pin_in_policy(path, pins):
        return 1
    if change.anyone:
        print("   It may still call, as anyone may: trust.allowAnyIssuer is on in that file.")
    if add and not root_argument(root).startswith("did:"):
        print(
            "   A bare domain means its did:web. A did:webvh identity on that domain "
            "is trusted by its exact DID: vouch trust did:webvh:..."
        )
    if not personal:
        print("   A server that is running reads it when it starts again.")
    elif add:
        given = args.root if named is not None and named.keys else root_argument(root)
        print(f"   For a server: vouch policy init --root {_short_root(given)}")
    if add:
        _say_no_such_file(args.root)
        _say_roots_without_a_key(load_policy(path, env={}), [change.root])
    return 0


def _pin_in_policy(path: str, pins: Dict[str, Dict[str, str]]) -> int:
    """Pin the post-quantum keys in ``pins`` in the policy at ``path``, and say
    so."""
    from vouch.policy._edit import in_turns, is_personal, one_at_a_time, pin_keys

    try:
        if is_personal(path):
            os.makedirs(os.path.dirname(os.path.realpath(path)), mode=0o700, exist_ok=True)

        def pin() -> List[str]:
            with one_at_a_time(path):
                return pin_keys(path, pins)

        changed = in_turns(pin)
    except PolicyError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: cannot change {path}: {e.strerror or e}", file=sys.stderr)
        return 1
    for did in pins:
        state = "Pinned" if did in changed else "Already pinned"
        print(f"{state}: the ML-DSA key of {did} ({path})")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    """Refuse an agent or one grant from the next call on, list what is
    refused, or take it back (--undo).

    At a server the list is a file next to its policy: --policy, VOUCH_POLICY,
    else ./vouch-policy.json. On the computer that gave a grant with a slot
    (`vouch delegate --status-list`) the slot is turned on in the list its
    owner publishes. Where both are at hand, both are done."""
    from vouch.policy import load_policy
    from vouch.policy._edit import policy_in_use
    from vouch.policy._file import find_policy_file
    from vouch.policy._revoked import RevokedList, RevokedListGone, change
    from vouch.policy.revoking import (
        RevokeError,
        ended_note,
        entry_for,
        name_of,
        revoked_lines,
    )
    from vouch.status._issued import IssuedListError, all_lists

    path = None
    broken: List[str] = []  # records of published lists that cannot be read
    # A job's id (st_..., as vouch job prints it) always names that job here,
    # even beside a file of that name: such a file is given as ./st_...
    # The card is read and checked once, and that card, never the file again,
    # is what the rest of this uses.
    checked_card = None
    stopped_job = None
    by_id = None
    if args.what is not None and args.list is None:
        from vouch.cli._job import JOB_ID

        if JOB_ID.fullmatch(args.what.strip()):
            by_id = args.what.strip()
    if by_id is not None:
        from vouch.cli._job import job_card, stop_job_by_id

        card_file, checked_card = job_card(by_id)
        if checked_card is None:
            if args.undo:
                print(
                    f"Error: the card of {by_id} cannot be checked, so nothing can be "
                    "taken back by its id",
                    file=sys.stderr,
                )
                return 1
            stop_job_by_id(by_id)
            print(
                f"Stopped the job {by_id}: every call under its card is refused. Its "
                "card could not be checked, so no server's revoked list was changed."
            )
            return 0
        args.what = card_file
    # A job card's file stops its job on this computer first: every call under
    # the card is refused at its counter from the next one on. The card's grant
    # then goes on this server's revoked list, when there is one.
    if args.what is not None and not args.undo and args.list is None and not args.refresh:
        from vouch.cli._job import is_stop_file, stop_job_card, stop_job_of

        if checked_card is not None:
            stopped_job = stop_job_card(checked_card, args.what)
        else:
            stopped_job, checked_card = stop_job_of(args.what)
        if stopped_job:
            print(
                f"Stopped the job {stopped_job}: every call under its card, by the agent and "
                "every helper it made, is refused from now on."
            )
        if getattr(args, "vitals", None):
            from vouch.cli._job import stop_at_vitals

            at = stop_at_vitals(
                args.what,
                args.vitals,
                args.vitals_did,
                args.require_post_quantum,
                card=checked_card,
            )
            print(
                f"Stopped the job {at} at {args.vitals}: every server that counts there refuses "
                "its calls, by the agent and every helper it made, from the next one on."
            )
            stopped_job = stopped_job or at
        if checked_card is None and is_stop_file(args.what):
            if stopped_job is None:
                print(
                    "Error: no counter of this stop file's job card is on this computer",
                    file=sys.stderr,
                )
                return 1
            return 0  # a stop file is for the job's counters only
    elif getattr(args, "vitals", None):
        print(
            "Error: --vitals goes with a job card file: vouch revoke CARD --vitals URL",
            file=sys.stderr,
        )
        return 1
    try:
        if args.list is not None and (args.what or args.undo or args.refresh):
            print("Error: --list stands alone: vouch revoke --list FILE", file=sys.stderr)
            return 1
        if re.match(r"did:|https?://", args.list or "", re.IGNORECASE):
            print(
                f"Error: {_plain(args.list)} is not a file. To stop that agent: "
                f"{_revoke_command(args, args.list)}",
                file=sys.stderr,
            )
            return 1
        if args.undo and args.new_list:
            print("Error: --undo and --new-list do not go together", file=sys.stderr)
            return 1
        if args.refresh:
            return _sign_lists_again(args)
        path, personal = policy_in_use(args.policy)
        _reach(path)
        if not personal and not os.path.lexists(path):
            if stopped_job is not None:
                return 0  # no server here: the job's own counter is what refuses
            print(f"Error: there is no file {path}", file=sys.stderr)
            return _no_server_policy()
        # The policy of this computer's own signer counts when it is named.
        by_name = args.policy or os.environ.get("VOUCH_POLICY")
        path = None if personal and not by_name else path_as_found(path)
        policy = None if path is None else load_policy(path, env={})
        beside = None if args.policy else find_policy_file(None, {})
        if beside is not None and path is not None and not os.path.samefile(beside, path):
            print(
                f"Note: this is for the server of {path}, which VOUCH_POLICY names. For the one "
                f"in this folder, add --policy {beside}",
                file=sys.stderr,
            )
        if args.list or (args.what is None and args.new_list):
            if path is None:
                print("Error: there is no server policy here", file=sys.stderr)
                return _no_server_policy()
            return _set_up_list(args, path)
        if args.what is None:
            if args.undo:
                print(
                    f"Error: say what to take off the list: {_revoke_command(args, '--undo', 'DID')}",
                    file=sys.stderr,
                )
                return 1
            lists = list(all_lists(broken))
            if policy is None and not lists and not broken:
                print("Error: there is no server policy here", file=sys.stderr)
                return _no_server_policy()
            _print_lists(lists)
            if policy is not None:
                _print_revoked(args, RevokedList.of(policy))
            return _say_broken(broken)
        calls = _revoke_calls(args)
        try:
            entry, slots, stranger = entry_for(
                checked_card if checked_card is not None else _typed_what(args.what, args.undo),
                undo=args.undo,
                policy=policy,
                broken=broken,
                calls=calls,
                saved_keys=_saved_keys_for,
                terminal=True,
            )
        except RevokeError as e:
            for line in e.lines:
                print(line, file=sys.stderr)
            _say_broken(broken)
            return 1
        if path is None and not slots:
            if broken:
                return _say_broken(broken)
            if stopped_job is not None:
                return 0  # no server here: the job's own counter is what refuses
            print("Error: there is no server policy here", file=sys.stderr)
            return _no_server_policy(args.what)
        ended = ended_note(entry, args.undo)
        if ended is not None:
            print(ended)
            return 0
        grant = "grant" in entry
        name = name_of(entry)
        if args.undo:
            failed = _take_back(path, entry, name, slots)
            return _say_broken(broken) or failed
        try:
            done = None if path is None else change(path, entry, new=args.new_list)
        except (PolicyError, OSError):
            # The lists for the other servers do not wait for this one.
            _turn_on(slots, name, grant, False)
            _say_broken(broken)
            raise
    except RevokedListGone as e:
        if os.path.lexists(e.path):
            print(f"Error: {e.path} is a link that leads nowhere", file=sys.stderr)
            print("   Put back the file it leads to: it says who is stopped", file=sys.stderr)
            return 1
        used = RevokedList.of(load_policy(str(path), env={}))
        other = used is None or used.path != e.path  # one that --list names, to be used from now on
        whose = "" if other else f", the revoked list of {path}"
        print(f"Error: there is no file {e.path}{whose}", file=sys.stderr)
        print(
            f"   If it went missing{' and other servers use it' if other else ''}, put it back: "
            "an empty one would let in everyone it stopped",
            file=sys.stderr,
        )
        again = [args.what] if args.what is not None and not args.undo else []
        again = ["--list", args.list] if other else again
        print(
            f"   If there never was one, start it: {_revoke_command(args, *again, '--new-list')}",
            file=sys.stderr,
        )
        return 1
    except (IssuedListError, PolicyError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        where = e.filename or path
        print(f"Error: cannot change {where}: {e.strerror or e}", file=sys.stderr)
        if e.errno in (errno.EACCES, errno.EPERM) and where is not None:
            _say_who_may_write(args, path, where)
        return 1
    if done is not None:
        for line in revoked_lines(name, entry, done, _undo_command(args, entry), calls):
            print(line)
        if done.first:
            # Say what was made and where, and the one command that keeps a
            # list made before (lost, moved or shared) in use instead.
            keep = _revoke_command(args, "--list", "OLD-LIST.json")
            print(f"   This made a new revoked list, {done.path}, with only this entry in it.")
            print(
                "   If you had a revoked list before, keep using it instead (this entry moves "
                f"into it): {keep}"
            )
            print("   (OLD-LIST.json is where that list is.)")
        _say_what_came_over(args, done)
        _say_the_rest(args, done)
        if stranger is not None:
            print(
                f"Note: this server takes no grant from {_plain(stranger)}. So if the agent gets "
                "in here, it is not with this grant. To stop the agent: "
                f"{_revoke_command(args, entry['delegatee'])}",
                file=sys.stderr,
            )
    failed = _turn_on(slots, name, grant, done is not None)
    return _say_broken(broken) or failed


def _revoke_calls(args: argparse.Namespace) -> Any:
    """The commands that redo and undo a change, for the policy this command
    was for."""
    from vouch.policy.revoking import Calls

    return Calls(
        redo=lambda value: _revoke_command(args, value),
        undo=lambda value: _revoke_command(args, "--undo", value),
    )


def _revoke_command(args: argparse.Namespace, *words: str) -> str:
    """`vouch revoke` with ``words``, for the policy this command was for."""
    policy = ["--policy", args.policy] if args.policy else []
    return " ".join(shlex.quote(w) for w in ("vouch", "revoke", *words, *policy))


def _say_who_may_write(args: argparse.Namespace, policy: Optional[str], where: str) -> None:
    """What to do when this user may not write (or look) at ``where``."""
    from vouch.policy import PolicyError, load_policy
    from vouch.policy._revoked import RevokedList, _is_there, list_file

    if os.name != "posix":
        return
    own, wanted = None, None
    if args.new_list and policy is not None:
        with contextlib.suppress(PolicyError):  # one this user may not read
            used = RevokedList.of(load_policy(policy, env={}))
            wanted = list_file(args.list) if args.list else used and used.path
    if wanted is not None and policy is not None:
        folder = os.path.dirname(os.path.realpath(wanted))
        own = os.path.join(folder, "vouch") if os.path.isdir(folder) else folder
        try:
            taken = _is_there(wanted) or _is_there(own)
        except OSError:
            taken = True  # somewhere this user may not look
        own = None if taken else own  # what is there is somebody's
        if not args.list:
            own = own if own == folder else None  # the policy names no other
        elif not os.access(os.path.dirname(os.path.realpath(policy)), os.W_OK):
            own, where = None, policy  # nor may it change the policy
            with contextlib.suppress(OSError):
                if os.stat(policy).st_uid == os.geteuid():
                    where = os.path.dirname(os.path.realpath(policy))
    if own is None:
        with contextlib.suppress(OSError):
            owner = os.stat(where).st_uid
            if owner == os.geteuid():
                return
            if policy is not None and os.stat(policy).st_uid not in (0, owner):
                print(
                    f"   {policy} belongs to somebody else than {where}. One user has to own both, "
                    "or root",
                    file=sys.stderr,
                )
                return
        print("   Run this command as the user it belongs to", file=sys.stderr)
        return
    print(
        "   This user may not write there. Give the list a folder of its own: "
        f'sudo install -d -o "$(id -u)" {shlex.quote(own)}',
        file=sys.stderr,
    )
    at = ["--list", os.path.join(own, os.path.basename(str(wanted)))] if args.list else []
    again = _revoke_command(args, *([args.what] if args.what else at), "--new-list")
    print(f"   Then: {again}", file=sys.stderr)


def _set_up_list(args: argparse.Namespace, path: str) -> int:
    """`vouch revoke --list FILE`: keep this server's list there, for example
    one that several servers share. With `--new-list` it is made there, and
    `--new-list` alone makes the one the policy names. Whoever is stopped now
    stays stopped."""
    from vouch.policy import load_policy
    from vouch.policy._revoked import change, folders_to_mount, use_list

    to = args.list or None
    done = change(path, None, new=True) if to is None else use_list(path, to, new=args.new_list)
    print(f"{'Made the list' if done.changed else 'The list is there already'}: {done.path}")
    if not done.moved and done.by_hand is None:
        print(f"   {path} reads it already.")
    _say_what_came_over(args, done)
    if done.by_hand is not None and to is not None:
        print(f"Error: {done.by_hand}. Until then this server reads {done.was}", file=sys.stderr)
        return 1
    if done.moved:
        print(f"   Changed {path}: checks.revokedList says where the list is.")
        print(
            "   If that file comes from somewhere else, such as your repository, put the same line"
        )
        print("   in there. A release without it lets in everybody on this list.")
        folder = os.path.dirname(done.path)
        if not _inside(folder, os.path.dirname(os.path.realpath(path))):
            needed = folders_to_mount(path, load_policy(path, env={}).checks.revoked_list or "")
            mounts = " ".join(f"-v {shlex.quote(f'{one}:{one}:ro')}" for one in needed)
            also = "also needs that folder"
            if len(needed) > 1:
                also = "needs both folders at their own paths, and no other line for the policy"
                named = f"VOUCH_POLICY={os.path.realpath(path)}"
                mounts += f" -e {shlex.quote(named)}"
            print(f"   A server in a container {also}: {mounts}")
        if os.path.isfile(done.was) and not os.path.samefile(done.was, done.path):
            there = shlex.join(["vouch", "revoke", "--list", path_as_found(done.path)])
            print(
                f"   If another server uses {done.was} too, run this with the name of its policy: "
                f"{there} --policy ITS-POLICY.json"
            )
    print("   Start the server again, once: it reads its policy when it starts.")
    _say_the_rest(args, done)
    return 0


def _inside(folder: str, outer: str) -> bool:
    return os.path.join(os.path.realpath(folder), "").startswith(os.path.join(outer, ""))


def _say_what_came_over(args: argparse.Namespace, done: Any) -> None:
    count = "one agent or grant" if done.stops == 1 else f"{done.stops} agents or grants"
    if done.stops and done.by_hand is None:
        see = _revoke_command(args)
        print(f"   It stops {count} that this server let in until now. To see them: {see}")
    for count, other in done.taken:
        what = "one agent or grant" if count == 1 else f"{count} agents or grants"
        print(f"   It took over {what} from {other}.")


def _say_broken(problems: List[str]) -> int:
    """Name the records of published lists that could not be read. Returns 1
    when there is one."""
    for problem in problems:
        print(f"Error: {problem}. Nothing was changed in that list", file=sys.stderr)
    return 1 if problems else 0


def _say_the_rest(args: argparse.Namespace, done: Any) -> None:
    """Say so when a list next to the policy does not count, and when the
    policy could not be made to name its revoked list."""
    from vouch.policy._revoked import still_there

    missed, other = done.missed
    if missed:
        more = f" --policy {shlex.quote(args.policy)}" if args.policy else ""
        print(f"Note: {still_there(other, missed, done.path, more)}", file=sys.stderr)
    if done.by_hand is None:
        return
    print(f"Note: {done.by_hand}", file=sys.stderr)
    print(
        "   Until the policy names the list, a server that starts when the list is missing "
        "lets everyone on it in again",
        file=sys.stderr,
    )


def _no_server_policy(what: Optional[str] = None) -> int:
    """Where to run `vouch revoke`. Returns 1."""
    print(
        "   Run this in the folder that holds the server's vouch-policy.json, or name "
        "the file: --policy /path/to/vouch-policy.json",
        file=sys.stderr,
    )
    from vouch.policy._file import cli_policy_path

    own = cli_policy_path(os.environ)
    if os.path.isfile(own):
        words = ["vouch", "revoke", *([] if what is None else [what]), "--policy", own]
        print(
            f"   For the signer on this computer: {' '.join(map(shlex.quote, words))}",
            file=sys.stderr,
        )
    held = _read_parent_file(what) if what is not None and os.path.isfile(what) else None
    grant = held[-1] if isinstance(held, list) and held else held
    status = grant.get("credentialStatus") if isinstance(grant, dict) else None
    url = status.get("statusListCredential") if isinstance(status, dict) else None
    if isinstance(url, str):
        from vouch.status._issued import RECORD, IssuedListError, place

        try:
            kept = place(url)[1]
        except IssuedListError:
            kept = ""
        if os.path.lexists(kept) and not os.path.lexists(kept + RECORD):
            print(
                f"   This computer keeps the list at {_plain(url)}, and the record of its grants "
                f"is gone. Put {kept}{RECORD} back from a backup: an old one will do",
                file=sys.stderr,
            )
            return 1
        print(
            "   Or run it on the computer that gave the grant, which keeps the list that every "
            f"server reads: {_plain(url)}",
            file=sys.stderr,
        )
    return 1


def _take_back(path: Optional[str], entry: Dict[str, str], name: str, slots: List[Any]) -> int:
    """`vouch revoke --undo`. What a published list revokes stays revoked: a
    server may have acted on it, and others may hold a copy."""
    from vouch.policy._revoked import change
    from vouch.policy.revoking import taken_back_lines

    name = _plain(name)
    done = None if path is None else change(path, entry, undo=True)
    for held, numbers in slots:
        if any(held.is_revoked(n) for n in numbers):
            what = name if "grant" in entry else f"the grants you gave {name}"
            print(
                f"Note: the list at {held.url} goes on revoking {what}. For a new start, give "
                "the agent a new grant: vouch delegate",
                file=sys.stderr,
            )
    if done is None:
        print("Error: nothing was taken back", file=sys.stderr)
        return 1
    lines, errors = taken_back_lines(name, done)
    for line in errors:
        print(line, file=sys.stderr)
    for line in lines:
        print(line)
    return 1 if errors and done.also is None else 0


def _turn_on(slots: List[Any], name: str, grant: bool, here_too: bool) -> int:
    """Turn on the slots of grants this computer gave, in the lists it keeps.
    A list that fails does not keep the others from being done. The website is
    asked each time: what it has comes into the file to publish, and it may
    not have what was turned on before."""
    from vouch.policy._edit import in_turns
    from vouch.status._issued import IssuedList, IssuedListError, published

    failed = 0
    for found, numbers in slots:
        try:
            seen = published(found.url)
            held, fresh, sign, done = in_turns(partial(_turn_on_here, found, numbers, seen))
        except (IssuedListError, PolicyError, OSError) as e:
            print(
                f"Error: {e}. The list at {found.url} does not revoke {name} yet. Run this "
                "command again when that is solved",
                file=sys.stderr,
            )
            failed = 1
            continue
        count = "one grant" if len(numbers) == 1 else f"{len(numbers)} grants"
        what = name if grant else f"{count} you gave {name} with --status-list"
        if not here_too:
            print(f"{'Revoked' if fresh else 'Already revoked'}: {what}")
        if sign:
            start = "For the other servers, put" if here_too else "Put"
            for line in _publish_lines(held, start):
                print(f"   {line}")
            print("   It counts once it is there. Servers look again after five minutes at most.")
        elif done:
            print(f"   The list on your website says so too: {held.url}")
        else:  # the file here may be older than the one on the website
            why = "sends that address on to another one" if seen.moved else "did not show it"
            print(f"   It is not known whether the list at {held.url} says so:")
            print(f"   your website {why}. If you never put the file there, run")
            print("   vouch revoke --refresh: it says which file. If you did, run this command")
            print("   again when your website shows the list.")
        if not grant:
            print(f"   There it takes back {count} you gave with --status-list. Any other grant")
            print("   the agent holds still works, until you revoke it at each server.")
    return failed


def _turn_on_here(found: Any, numbers: List[int], seen: Any) -> Tuple[Any, List[int], bool, bool]:
    """Turn on the slots ``numbers`` in one list this computer keeps. Gives the
    list, the slots that were not on yet, whether it was signed again, and
    whether the website shows them already."""
    from vouch.status._issued import IssuedList, IssuedListError

    with found.one_at_a_time():
        held = IssuedList.at(found.url, found.issuer)[0]
        fresh = [n for n in numbers if not held.is_revoked(n)]
        for n in numbers:
            held.revoked.revoke(n)
            held.used.set_status(n)
            held.open[n] = found.open[n]
        if fresh:
            held.signed_at = None  # the file to publish does not say so yet
        held.save()
        known = seen.there is not None
        done = not fresh and known and held.shows(seen.listed, numbers)
        sign = held.signed_at is None or (known and not done)
        if sign and not _sign_list(held, seen):
            raise IssuedListError("the list could not be signed")
    return held, fresh, sign, done


def _sign_list(held: Any, seen: Optional[Any]) -> bool:
    """Sign the list with its issuer's key and record that. ``seen`` is what
    the website has now. False when there is no such key here (the error is
    printed)."""
    identity = _signing_identity(argparse.Namespace(key=None, did=held.issuer))
    if identity is None:
        return False
    private_key, did = identity
    signer = _cli_signer(private_key, did)
    _add_what_is_published(held, seen, signer)
    held.sign(signer)
    held.save()
    return True


def _sign_lists_again(args: argparse.Namespace) -> int:
    """`vouch revoke --refresh`: a fresh signature for every published list."""
    from vouch.policy._edit import in_turns
    from vouch.status._issued import (
        VALID_SECONDS,
        IssuedList,
        IssuedListError,
        all_lists,
        published,
    )

    if args.what is not None or args.undo:
        print("Error: --refresh stands alone: vouch revoke --refresh", file=sys.stderr)
        return 1
    broken: List[str] = []
    lists = list(all_lists(broken))
    if not lists and not broken:
        print("Nothing to do: this computer keeps no published list.")
        return 0
    failed = _say_broken(broken)
    for held in lists:
        try:
            seen = published(held.url)
            held = in_turns(partial(_sign_again, held, seen))
        except (IssuedListError, PolicyError, OSError) as e:
            print(f"Error: {e}. Not signed again: {held.url}", file=sys.stderr)
            failed = 1
            continue
        print(f"Signed again, good for {VALID_SECONDS // 86400} days: {held.url}")
        for line in _publish_lines(held, "Put"):
            print(f"   {line}")
    return failed


def _sign_again(kept: Any, seen: Any) -> Any:
    from vouch.status._issued import IssuedList, IssuedListError

    with kept.one_at_a_time():
        held = IssuedList.at(kept.url, kept.issuer)[0]
        if not _sign_list(held, seen):
            raise IssuedListError("there is no key for it here")
    return held


def _print_lists(lists: List[Any]) -> None:
    for held in lists:
        print(f"The list you publish at {held.url}:")
        stopped = [given for slot, given in held.open.items() if held.is_revoked(slot)]
        for given in stopped:
            print(f"   Revoked: a grant to {given['to']}, ends {_day(given['until'])}")
        left = len(held.open) - len(stopped)
        print(f"   {left} {'grant' if left == 1 else 'grants'} with a slot in it still in use.")
        if held.good_until is None:
            print("   Not signed yet, so it does not count: vouch revoke --refresh")
        else:
            print(
                f"   Good until {held.good_until:%Y-%m-%d}. To sign it again: vouch revoke --refresh"
            )


def _undo_command(args: argparse.Namespace, entry: Dict[str, str]) -> str:
    return _revoke_command(args, "--undo", entry.get("did") or args.what)


def _day(moment: str) -> str:
    from vouch.policy.revoking import day

    return day(moment)


def _print_revoked(args: argparse.Namespace, revoked: Optional[Any]) -> None:
    entries = revoked.entries() if revoked is not None else []
    if not entries:
        one = _revoke_command(args, "did:key:...")
        print(f"Nothing is revoked at this server. To revoke an agent: {one}")
        return
    print(f"Revoked at this server ({revoked.path}):")
    for entry in entries:
        since = f", since {entry['at'][:10]}" if entry.get("at") else ""
        if "did" in entry:
            print(f"   {entry['did']}{since}")
            continue
        given = f" from {entry['issuer']}" if entry.get("issuer") else ""
        given += f" to {entry['delegatee']}" if entry.get("delegatee") else ""
        ends = f", ends {entry['until'][:10]}" if entry.get("until") else ""
        print(f"   {entry['grant']} (a grant{given}{ends}){since}")
    print(f"To take one off: {_revoke_command(args, '--undo')}, then its first word here")


def _typed_what(what: str, undo: bool) -> Any:
    """What a person typed after ``vouch revoke``: the path of a grant's file
    when a file is there (or the name ends in ``.json``), else a DID, a web
    address or a grant's digest."""
    from vouch.policy.revoking import is_digest

    text = what.strip()
    if undo and is_digest(text):
        return text
    if os.path.isfile(text) or text.endswith(".json"):
        return Path(text)
    return what


def _saved_keys_for(grant: Dict[str, Any]) -> Dict[str, Any]:
    """The keys saved on this computer, by suite, that may check ``grant``:
    its issuer may be an identity made here."""
    try:
        km: Optional[KeyManager] = KeyManager()
    except OSError:
        return {}
    carried = _proof_suites_of(grant)
    return {
        "ed25519": km.get_public_key,
        "mldsa": _saved_key(km, "post_quantum_public_key", carried),
        "slhdsa128": _saved_key(km, "slhdsa128_public_key", carried),
    }


def _policy_option(path: str) -> str:
    """`` --policy FILE`` for a command about ``path``, or nothing when the
    command finds that file by itself."""
    from vouch.policy._edit import policy_in_use

    used, _ = policy_in_use()
    if os.path.exists(used) and os.path.exists(path) and os.path.samefile(used, path):
        return ""
    return f" --policy {shlex.quote(path)}"


def _rule_resource(value: str) -> str:
    """A resource as a rule writes it. Plain text covers itself and anything
    under it at a /, as it does in a grant. A pattern stays as it is, and so
    does a web address with a query or fragment (from a ? or #), which a rule
    reads as one piece with nothing under it. A web address is written in
    its one form, the form the rule is read in."""
    from vouch.policy.rules import _url_tail

    written = value if "*" in value or _url_tail(value) else value.rstrip("/") + "/**"
    return _shown_resource(written)


def _plain_example(resource: str, excepts: List[str]) -> Optional[str]:
    """A call in a strict form that the rule for a ``--resource`` allows and no
    ``--except`` leaves out, to show what a call under an except looks like:
    ``reports`` gives ``reports/q3.txt``, ``reports/q3.txt`` gives itself and
    ``https://api.example/**`` gives ``https://api.example/x``. None when no
    such call is found, as for ``data/*.csv``."""
    from vouch.policy.rules import (
        RuleError,
        _url_start,
        load_rules,
        normalize_except,
        normalize_pattern,
        strict_problem,
    )

    shown = _rule_resource(resource.strip())
    base = re.sub(r"(?:/?\*\*?)+$", "", shown)
    if "*" in base:
        return None
    url = bool(_url_start(shown))
    if base == shown or (not url and "." in base.rpartition("/")[2]):
        tried = [base]
    elif url:
        tried = [base.rstrip("/") + "/x", base]
    else:
        tried = (
            [f"{base}/q3.txt", f"{base}/notes.txt", base]
            if base
            else ["reports/q3.txt", "notes.txt"]
        )
    try:
        outer = normalize_pattern(shown)
    except RuleError:
        return None  # the policy check names what is wrong with it
    held = []
    for given in excepts:
        try:
            held.append(normalize_except(_shown_resource(given), outer))
        except RuleError:
            continue  # not inside this rule, so it holds nowhere here
    entry: Dict[str, Any] = {"action": "x", "target": "x", "resource": shown}
    if held:
        entry["except"] = held
    rules = load_rules({"version": 2, "rules": [{"did": "*", "allow": [entry]}]})
    for example in tried:
        if example and strict_problem(example) is None:
            if rules.check("did:web:x.example", "x", "x", example).allow:
                return example
    return None


def _except_note(args: argparse.Namespace) -> Optional[str]:
    """The line ``vouch policy init --except`` prints about how a call must be
    written where an except holds, or None without an except."""
    excepts = [e.strip() for e in getattr(args, "excepts", None) or []]
    if not excepts:
        return None
    example = _plain_example((args.resource or ["**"])[0], excepts)
    such_as = "" if example is None else f", such as {example}"
    note = (
        "   Where an except holds, each call must name its resource as a plain path or an https"
        f" address with a host name{such_as}. A tool that passes only its arguments is refused"
        " there."
    )
    if not args.action:
        # With no --action the entry's action is *, so its except holds for
        # every call of every tool, also outside --resource.
        note += (
            "\n   With no --action, that holds for every tool here. Add one, as in "
            "--action read_file, to keep it to one tool."
        )
    return note


def _shown_resource(value: str) -> str:
    """A web address in a rule in its one form, the form the rule is read
    in; anything else, or a rule that does not load, as it is."""
    from vouch.policy.rules import RuleError, _url_start, normalize_pattern

    if not _url_start(value):
        return value
    try:
        return normalize_pattern(value)
    except RuleError:
        return value


def _under_pattern(resource: str) -> str:
    """What a grant names for a rule's resource: the part before its first
    pattern, or "" when there is none."""
    segments = resource.strip().split("/")
    before = next((i for i, s in enumerate(segments) if "*" in s), len(segments))
    return "/".join(segments[:before]).rstrip("/")


def _starter_policy(
    args: argparse.Namespace, roots: List[str], own: Optional[str] = None
) -> Dict[str, Any]:
    """The file ``vouch policy init`` writes. Once it names a root it works as
    it is: a caller needs a grant from that root, and may do what the grant
    allows. With ``own`` (--signer) it says what that DID may sign.

    Raises:
      PolicyError: --action, --resource or --target is empty.
    """
    actions = [a.strip() for given in args.action or [] for a in given.split(",")]
    resources = [r.strip() for r in args.resource or []]
    excepts = [e.strip() for e in getattr(args, "excepts", None) or []]
    target = args.target.strip() if args.target is not None else None
    for option, empty, without in (
        ("--action", "" in actions, "to allow whatever a grant allows"),
        ("--resource", "" in resources, "to allow whatever a grant allows"),
        ("--except", "" in excepts, "to leave nothing out"),
        ("--target", target == "", "for an MCP server, which uses its own name"),
    ):
        if empty:
            if own is not None:
                without = "to allow any"
            what = f"Leave it out {without}"
            if own is not None and option == "--action":
                what = "Name what it may sign, such as --action send_email"
            raise PolicyError(f"{option} is empty. {what}")
    policy: Dict[str, Any] = {
        "$schema": "https://vouch-protocol.com/schemas/vouch-policy-1.json",
        "version": 1,
        "description": (
            "Callers need a grant from one of trust.roots, and may do what the grant allows, "
            "within these rules. Check it with: vouch policy check"
        ),
    }
    if target:
        policy["target"] = target
    allow = [
        {"action": action, "resource": resource}
        for action in actions or ["*"]
        for resource in map(_rule_resource, resources or ["**"])
    ]
    _add_excepts(allow, excepts)
    if not target:
        # An MCP server fills in its own name as the target.
        allow = [{**entry, "target": "*"} for entry in allow]
    if own is not None:
        # A signer signs for many services, so each entry names its own.
        policy.pop("target", None)
        allow = [
            {
                "action": e["action"],
                "target": target or "*",
                "resource": e["resource"],
                **({"except": e["except"]} if "except" in e else {}),
            }
            for e in allow
        ]
        policy["description"] = (
            "What this identity may sign, for vouch sidecar and vouch mcp-signer. Check it "
            "with: vouch policy check"
        )
        policy["rules"] = [{"did": own, "allow": allow}]
        return policy
    policy["trust"] = {"roots": roots}
    policy["credential"] = {"maxLifetime": "1h"}
    policy["rules"] = [{"did": "*", "allow": allow}]
    return policy


def _add_excepts(allow: List[Dict[str, Any]], excepts: List[str]) -> None:
    """Put each ``--except`` on every entry whose resource holds it, as it is
    given (a web address in its one form): an except covers what it names
    and everything under it.

    Raises:
      PolicyError: an ``--except`` is not one a policy takes, is inside no
        entry's resource, or is all of each one it is inside.
    """
    from vouch.policy.rules import RuleError, normalize_except, normalize_pattern

    def fit(given: str, pattern: str, resource: str) -> Optional[bool]:
        """None when the except is not inside the entry's resource, True when
        it is all of it, else False. The policy loader's own check says so.

        Raises:
          PolicyError: the except is not one the loader takes, whatever the
            entry.
        """
        try:
            outer = normalize_pattern(resource)
        except RuleError:
            return None  # the policy check names what is wrong with it
        try:
            normalize_except(pattern, outer)
        except RuleError as exc:
            if str(exc).startswith("covers all of"):
                return True
            if str(exc).startswith("must lie inside"):
                return None
            raise PolicyError(f"--except {given} {exc}") from exc
        return False

    for given in excepts:
        pattern = _shown_resource(given)
        fits = [(entry, fit(given, pattern, entry["resource"])) for entry in allow]
        holders = [entry for entry, whole in fits if whole is False]
        if not holders:
            all_of = next((entry["resource"] for entry, whole in fits if whole), None)
            if all_of is not None:
                raise PolicyError(
                    f"--except {given} is all of what --resource allows ({all_of}), so nothing "
                    "would be allowed. Name a part of it"
                )
            raise PolicyError(
                f"--except {given} is not inside any --resource, so it would leave nothing "
                "out. Name a part of what --resource allows"
            )
        for entry in holders:
            entry.setdefault("except", []).append(pattern)


def _fences_kept(path: str, own: str, starter: Dict[str, Any], target: Optional[str]) -> List[str]:
    """For ``vouch policy init --signer`` adding to a file: the ``except``
    lists already in it that still hold for what was added, one line each."""
    from vouch.policy import load_policy

    rules = load_policy(path, env={}).rules
    added = starter["rules"][0]["allow"]
    lines = []
    for did in dict.fromkeys((own, "*")):
        for rule in rules.fence_map().get(did, ()):
            if any(
                rule.action in ("*", entry["action"])
                and (rule.target == "*" or target is None or rule.target == target)
                for entry in added
            ):
                lines.append(f"rule {rule.id}: {', '.join(rule.excepts)}")
    return lines


class _SignerHere(NamedTuple):
    """How a signer started somewhere else is told to be an identity of this
    computer: the settings it needs, the names of those that hold a secret
    (never printed, nor put in a client's settings file), and whether the
    sidecar can take the key as it is."""

    settings: Dict[str, str]
    secret: List[str]
    sidecar: bool = True


def _settings_of_this_shell(did: str) -> Optional[_SignerHere]:
    """What a signer has to be told to sign as ``did``: which folder, which key
    and which identity. None when this computer has no key for it."""
    from vouch.keys import keystore_problem, with_key_advice
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_private_key

    settings: Dict[str, str] = {}
    folder = os.environ.get("VOUCH_DIR")
    if folder:
        settings["VOUCH_DIR"] = path_as_found(os.path.expanduser(folder))
    try:
        km = KeyManager()
        held = {entry.get("did"): entry for entry in km.list_identities()}
    except OSError:
        km, held = None, {}
    spec, shell_did = key_spec(), os.environ.get("VOUCH_DID") or None

    # Whether VOUCH_KEY is the key of this DID. A did:key says so itself, and
    # so does a key file that names it. A key that names none is the key of the
    # one that was given, as in every command that signs.
    is_did_key = did.startswith("did:key:")
    ours, sidecar = False, True
    if spec is not None and spec.kind == "kms":
        ours = shell_did in (None, did) and not (is_did_key and did in held)
    elif spec is not None and spec.kind != "ephemeral":
        key, file_did = load_private_key(spec, passphrase_from_env())
        if is_did_key:
            ours = did_key_for(key, spec) == did
        elif file_did != did:
            unreadable = keystore_problem(did, links=False)
            renamed = shell_did == did and did not in held and unreadable is None
            ours = renamed or (file_did is None and shell_did in (None, did))
        else:
            ours = True
        # The sidecar takes no other name for a key file than the file's own.
        bare = spec.kind == "inline" and os.environ["VOUCH_KEY"].strip().startswith("z")
        sidecar = file_did == did or (file_did is None and bare)
        if ours and did in held and km is not None:
            # The saved one may hold the key this domain had before.
            try:
                public = json.loads(km.get_public_key(did) or "{}")
            except ValueError:
                public = {}
            if json.loads(key).get("x") == public.get("x"):
                spec, ours = None if file_did == did else spec, False
    if ours and spec is not None:
        settings["VOUCH_DID"] = did
        if spec.kind == "inline":
            return _SignerHere(settings, ["VOUCH_KEY"], sidecar)
        is_file = spec.kind == "file"
        settings["VOUCH_KEY"] = (
            path_as_found(spec.value) if is_file else f"{spec.kind}:{spec.value}"
        )
        return _SignerHere(settings, [], sidecar)

    problem = km.damaged() if km and did in held else keystore_problem(did)
    if problem is not None:
        raise KeySourceError(with_key_advice(problem))
    if did not in held:
        return None
    if list(held) != [did] or shell_did not in (None, did):
        settings["VOUCH_DID"] = did
    if spec is not None:
        settings["VOUCH_KEY"] = ""  # the one set here does not say it is this one's
    locked = held[did].get("encrypted")
    return _SignerHere(settings, ["VOUCH_KEY_PASSPHRASE"] if locked else [])


def _vouch_program() -> str:
    """This vouch, by its full path: a client starts it by itself, outside this
    virtual environment."""
    beside = shutil.which("vouch", path=os.path.dirname(sys.executable))
    found = beside or shutil.which("vouch")
    return "vouch" if found is None else path_as_found(found)


def _add_to_client(client: str, name: str, words: str, settings: Dict[str, str]) -> str:
    """The one command that adds ``vouch <words>`` to ``client`` as the MCP
    server ``name``."""
    given = "".join(f" --env {shlex.quote(f'{n}={value}')}" for n, value in settings.items())
    # Codex adds it for every folder. Claude Code adds it for this one alone,
    # unless it is told otherwise.
    adds = f"codex mcp add {name}" if client == "Codex" else f"claude mcp add {name} --scope user"
    return f"{adds}{given} -- {shlex.quote(_vouch_program())} {words}"


def _revoked_list_named_in(file: str) -> Optional[str]:
    """What the policy in ``file`` says of its list of who is stopped.

    Raises:
      PolicyError: it cannot be read, but there may be such a line.
    """
    from vouch.policy._file import MAX_POLICY_BYTES, parse_policy_text

    if not os.path.isfile(file):
        return None
    raw = b"revokedList"  # what cannot be read may have the line
    try:
        with open(file, "rb") as f:
            raw = f.read(MAX_POLICY_BYTES)
        yaml = file.lower().endswith((".yaml", ".yml"))
        checks = (parse_policy_text(raw, file, yaml=yaml)[0].get("checks")) or {}
        named = checks.get("revokedList")
        return named if isinstance(named, str) else None
    except (PolicyError, AttributeError, OSError) as e:
        if b"revokedList" not in raw:
            return None
        raise PolicyError(
            f"{file} may name a list of who is stopped (checks.revokedList), and it cannot be "
            f"read: {e}. A new policy without that line lets them in again. Put the file right, "
            "or delete it"
        ) from None


def _policy_init_usage(args: argparse.Namespace) -> int:
    """A usage mistake in ``vouch policy init``: print its usage line under
    the error, as argparse does, and exit 2, so the help says to check the
    options rather than calling it unexpected."""
    usage = getattr(args, "policy_init_usage", None)
    if callable(usage):
        print(usage().rstrip("\n"), file=sys.stderr)
    return 2


def _policy_init(args: argparse.Namespace) -> int:
    from vouch.cli._agent_line import Named, read_named, reads_as_domain
    from vouch.policy import Policy
    from vouch.policy._edit import (
        allow_signing,
        is_personal,
        one_at_a_time,
        pin_entry,
        replace_text,
    )
    from vouch.policy._file import DEFAULT_POLICY_FILES, parse_policy_text
    from vouch.policy._textedit import document_text

    path = args.file or DEFAULT_POLICY_FILES[0]
    own = None
    cloud = False
    if args.signer:
        if args.root:
            print(
                "Error: --signer says what this machine signs, and --root whose grants a server "
                "accepts. Write a file for each",
                file=sys.stderr,
            )
            return _policy_init_usage(args)
        if not args.action:
            print(
                "Error: say what it may sign: vouch policy init --signer --action ACTION "
                "(such as send_email; --resource and --target narrow it)",
                file=sys.stderr,
            )
            return _policy_init_usage(args)
        from vouch.keys.source import KeySourceError

        own = args.did or _own_did(None)
        if own is None:
            return 1
        try:
            here = _settings_of_this_shell(own)
        except KeySourceError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        cloud = here is not None and here.settings.get("VOUCH_KEY", "").startswith("kms:")
    elif args.did:
        print(
            "Error: --did goes with --signer: it names whose signing the rule is for",
            file=sys.stderr,
        )
        return 1
    try:
        named = [
            (None if reads_as_domain(r) else read_named(r)) or Named(_root_did(r), None)
            for r in args.root or []
        ]
        roots = list(dict.fromkeys(_root_did(root.did) for root in named))
        starter = _starter_policy(args, roots, own)
        pins = {root.did: pin_entry(root.did, root.keys) for root in named if root.keys}
        if pins:
            starter["trust"]["keys"] = pins
        is_yaml = path.lower().endswith((".yaml", ".yml"))
        text = document_text(starter, yaml=is_yaml)
        policy = Policy.from_dict(
            parse_policy_text(text.encode(), path, yaml=is_yaml)[0], source=path, env={}
        )
        os.makedirs(os.path.dirname(os.path.realpath(path)), exist_ok=True)
        # Any policy this folder already uses counts: only one is read.
        folder, name = os.path.split(path)
        names = [path]
        if name in DEFAULT_POLICY_FILES:
            names += [os.path.join(folder, n) for n in DEFAULT_POLICY_FILES if n != name]
        with one_at_a_time(*names):
            there = next((name for name in names if os.path.lexists(name)), None)
            added = kept = None
            goes_to = there if there and own is not None and not args.force else path
            if cloud and (is_personal(goes_to) or goes_to.lower().endswith((".yaml", ".yml"))):
                print(
                    "Error: VOUCH_KEY names a cloud key, which only vouch sidecar signs with. It "
                    f"reads a JSON policy of its own, so {goes_to} is of no use to it: name another "
                    "file, such as sidecar-policy.json",
                    file=sys.stderr,
                )
                return 1
            if there and not args.force:
                if own is None:
                    return _policy_exists(there, args)
                path, is_yaml = there, there.lower().endswith((".yaml", ".yml"))
                added = allow_signing(there, own, starter["rules"][0]["allow"])
            else:
                kept = None if there is None else _revoked_list_named_in(there)
                if kept is not None:
                    # Without the line, everybody on that list gets in again.
                    starter.setdefault("checks", {})["revokedList"] = kept
                    text = document_text(starter, yaml=is_yaml)
                replace_text(path, text, private=True)
    except (PolicyError, TrustedRootError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: cannot write {path}: {e.strerror or e}", file=sys.stderr)
        return 1
    if added is None:
        print(f"Wrote {path}")
        if kept is not None:
            print(f"   Kept from before: checks.revokedList, the list of who is stopped ({kept})")
    else:
        print(f"Added to {path}" if added else f"{path} says so already")
    note = _except_note(args)
    if there and there != path:
        order = [DEFAULT_POLICY_FILES.index(os.path.basename(n)) for n in (path, there)]
        if order[0] < order[1]:
            print(f"   {there} is still here, but is not read any more")
        else:
            print(f"   {there} is still here, and is read in place of it. Delete that one")
    if own is not None:
        acts = ", ".join(dict.fromkeys(rule["action"] for rule in starter["rules"][0]["allow"]))
        print(f"   {own} may sign: {acts}")
        targets = f"target {_plain(args.target.strip())}" if args.target else "any target"
        kept = [_plain(_shown_resource(r.strip())) for r in args.resource or []]
        under = "" if all("*" in r for r in kept) else " and anything under it"
        resources = f"resource {' or '.join(kept)}{under}" if kept else "any resource"
        print(f"   On: {targets}, {resources}")
        if note:
            print(note)
        if added is not None:
            for fence in _fences_kept(path, own, starter, args.target and args.target.strip()):
                print(f"   An except still leaves out part of it ({fence})")
            print("   A server that is running reads it when it starts again.")
        found = is_personal(path) and not os.environ.get("VOUCH_POLICY")
        mcp = "" if found else f" --policy {shlex.quote(path_as_found(path))}"
        by_sidecar = not is_personal(path) and not is_yaml  # which reads JSON only
        if here is None:
            print(
                "   This computer has no key for it. Take the policy to where that key is, and "
                f"start the signer there: vouch mcp-signer --policy {shlex.quote(path)}"
                + (f" (or vouch sidecar --policy {shlex.quote(path)})" if by_sidecar else "")
            )
            return 0
        settings, secret, by_sidecar = here.settings, here.secret, by_sidecar and here.sidecar
        if importlib.util.find_spec("mcp") is None and not cloud:
            print('   First: pip install "vouch-protocol[mcp-signer]"')
        # A line without the grant would start a signer that no grant holds, so
        # with one that cannot be used there is no line.
        grant = os.environ.get("VOUCH_GRANT")
        try:
            grant = None if grant is None else grant_at_start(grant, own)
        except OperatorGrantError as e:
            print(
                f"Error: {e}{'' if e.path is None else f' ({_plain(e.path)})'}. Put that right, or "
                "unset VOUCH_GRANT to sign without a grant. Then run this again to get the "
                "line that adds the signer to Codex or Claude Code",
                file=sys.stderr,
            )
            return 1
        if grant is not None:
            settings["VOUCH_GRANT"] = grant
        inline = "".join(f"{n}={shlex.quote(value)} " for n, value in settings.items())
        sidecar = f"{inline}vouch sidecar{_policy_option(path)}"
        if cloud:
            print(f"   Start the sidecar, which alone signs with a cloud key: {sidecar}")
            return 0
        for client in ("Codex", "Claude Code"):
            print(
                f"   Add it to {client}: {_add_to_client(client, 'vouch', f'mcp-signer{mcp}', settings)}"
            )
        if there:
            print(
                "   (If Claude Code has it already, first run: claude mcp remove vouch --scope user)"
            )
        print(f"   Or start the MCP signer yourself: {inline}vouch mcp-signer{mcp}")
        if by_sidecar:
            print(f"   Or the sidecar: {sidecar}")
        if secret:
            print(
                f"   The signer also needs {' and '.join(secret)}. These lines leave out a secret: "
                "give it to the signer yourself"
            )
        return 0
    if roots:
        print(f"   Who may call: anyone with a grant from {' or '.join(roots)}")
    if args.action or args.resource:
        print(f"   What they may do: what their grant allows, within the rules in {path}")
    else:
        print("   What they may do: what their grant allows")
    if not args.target:
        print(
            "   Callers sign for: your MCP server's own name (for an HTTP API, add --target NAME)"
        )
    if note:
        print(note)
    option = _policy_option(path)
    if not roots:
        print(f"   Next, say whose grants count: vouch trust yourcompany.com{option}")
    if is_personal(path):
        print("   This is your own policy: the vouch command reads it, and a server does not.")
        print("   For a server, run the same command in its folder, without the file name.")
    elif not option:
        print("   Start your server in this folder. It reads the file by itself.")
    else:
        print(f"   Start your server with VOUCH_POLICY={shlex.quote(path_as_found(path))}")
    for given in args.root or []:
        _say_no_such_file(given)
    _say_roots_without_a_key(policy, roots)
    if roots:
        # A root is a company's domain (did:web) or any other DID, so the
        # line names it instead of calling it a company.
        signer = roots[0] if len(roots) == 1 else "one of the identities above"
        print("   Each agent sends its keys: vouch whoami --keys > agent.txt")
        print(f"   Then give each agent a grant, signed as {signer}:")
        resource = next(filter(None, map(_under_pattern, args.resource or [])), "TOOL")
        action = ",".join(args.action) if args.action else "TOOL"
        target = f" --target {shlex.quote(args.target)}" if args.target else ""
        print(
            f"   vouch delegate --to agent.txt --action {shlex.quote(action)}{target} "
            f"--resource {shlex.quote(resource)} --out grant.json"
        )
        if getattr(args, "excepts", None):
            print(
                "   The grant may cover what --except leaves out: the guard still refuses "
                "each call into it."
            )
    return 0


def _policy_exists(path: str, args: argparse.Namespace) -> int:
    """`vouch policy init` where a policy already is: nothing is written, and
    the command that does what was asked is named."""
    print(f"Error: {path} already exists (use --force to replace it)", file=sys.stderr)
    if args.root:
        print("   To add to it instead:", file=sys.stderr)
        for given in args.root:
            print(f"   vouch trust {_short_root(given)}{_policy_option(path)}", file=sys.stderr)
    return 1


def _names_without_a_key(policy: Any) -> List[str]:
    """Each did:key that signs under the policy with nobody above it to name
    its ML-DSA key, and that the policy pins none for: the roots, and with no
    roots the callers it names."""
    trust = policy.trust
    alone = trust.roots or tuple(sorted({*trust.issuers, *trust.keys}))
    return [
        did
        for did in alone
        if did.startswith("did:key:") and not getattr(trust.keys.get(did), "mldsa", None)
    ]


def _key_command(policy: Any, did: str) -> str:
    """How the key of ``did`` gets into the policy, in one line."""
    if did in policy.trust.roots:
        command = f"vouch trust --mldsa-key {did}=KEY{_policy_option(policy.source)}"
        return f"Run {command}, with the KEY that vouch whoami --mldsa-key prints there"
    return 'Add it there as "mldsa": vouch whoami --mldsa-key prints it where that identity is'


def cmd_policy(args: argparse.Namespace) -> int:
    """`vouch policy check [file]` and `vouch policy init [file]`."""
    from vouch.policy import load_policy
    from vouch.policy._edit import callers_without_a_grant
    from vouch.policy._revoked import RevokedList

    if args.policy_command == "check":
        try:
            policy = load_policy(args.file, cli=True)
        except PolicyError as e:
            print(str(e), file=sys.stderr)
            return 1
        show = getattr(args, "show", False)
        # With --show, what is printed after the first line is JSON.
        notes = sys.stderr if show else sys.stdout
        print(f"the policy loads: {policy.source}")
        try:
            listed = RevokedList.of(policy)
            if listed is not None:
                listed.entries()
        except PolicyError as e:
            print(f"a server does not start with it on this computer: {e}", file=notes)
        trust = policy.trust
        if not (trust.roots or trust.issuers or trust.keys or trust.allow_any_issuer):
            signers = [did for did in policy.rules.by_did if did != "*"]
            if signers:
                print(f"it is for a signer: it says what {', '.join(signers)} may sign", file=notes)
            else:
                print(
                    "it trusts nobody yet, so a server does not start with it: "
                    f"vouch trust yourcompany.com{_policy_option(policy.source)}",
                    file=notes,
                )
        elif policy.target is None:
            print(
                "no target: an MCP server uses its own name, any other server needs one",
                file=notes,
            )
        if policy.credential.require_post_quantum:
            for did in _names_without_a_key(policy):
                print(
                    f"{did} is a did:key with no ML-DSA key in trust.keys, so what it signs is "
                    f"refused. {_key_command(policy, did)}",
                    file=notes,
                )
        also = callers_without_a_grant(policy.trust) if policy.trust.roots else ()
        if also and not policy.chain_required():
            print(
                "trust.roots is set, so these need a grant from a root too, to call at all:",
                file=notes,
            )
            for name in also:
                print(f"   {name}", file=notes)
        if show:
            from vouch.guard._engine import audit_place

            try:
                trail = audit_place(policy)
            except ValueError as e:
                trail = None
                print(f"where a guard records cannot be worked out: {e}", file=notes)
            else:
                if trail is None:
                    print('a guard records no decisions ("audit": false)', file=notes)
                else:
                    print(f"a guard records every decision in {trail}", file=notes)
            print(json.dumps(policy.to_dict(), indent=2))
        return 0
    if args.policy_command == "init":
        return _policy_init(args)
    return 2


def _default_audit_trail() -> Optional[str]:
    """The audit trail a guard in this folder writes by default, or None
    when its policy turns recording off or cannot be read."""
    from vouch.guard._engine import audit_place
    from vouch.policy import load_policy

    try:
        policy = load_policy(None)
    except PolicyError:
        policy = None
    try:
        return audit_place(policy)
    except ValueError:
        return None


def cmd_audit(args: argparse.Namespace) -> int:
    """Audit trail commands. ``export``: check the chain, then write the rows."""
    if getattr(args, "audit_command", None) != "export":
        print(
            "Error: say what to do, for example: vouch audit export TRAIL --format bigquery",
            file=sys.stderr,
        )
        return 2
    from vouch.accountability.bigquery import export_for_bigquery

    try:
        rows_path, schema_path, count = export_for_bigquery(args.trail, args.out)
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print(f"Wrote {count} rows to {rows_path} and the schema to {schema_path}.")
    print("Load them into BigQuery with:")
    print(
        "  bq load --source_format=NEWLINE_DELIMITED_JSON DATASET.TABLE "
        f"{shlex.quote(rows_path)} {shlex.quote(schema_path)}"
    )
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    """Show one agent's history from the local sources named, each record
    checked. Exit 1 when any record failed its check, 2 on bad input."""
    from vouch.accountability.history import (
        FAILED,
        build_history,
        history_json,
        render_table,
    )

    keys: Dict[str, str] = {}
    mldsa_keys: Dict[str, str] = {}
    for item in args.key or []:
        did, sep, key = item.partition("=")
        if not sep or not did.startswith("did:") or not key:
            print(
                "Error: --key takes DID=PUBLIC_KEY (a Multikey or JWK) or DID=mldsa:MULTIKEY",
                file=sys.stderr,
            )
            return 2
        if key.startswith("mldsa:"):
            mldsa_keys[did] = key[len("mldsa:") :]
        else:
            keys[did] = key
    audit = list(args.audit_trail or [])
    flights = list(args.flight_recorder or [])
    vitals_services = list(args.vitals_dir or [])
    if not (
        audit or flights or args.transparency or args.grants or vitals_services or args.live_passes
    ):
        # Nothing named: the places this machine keeps them by default.
        default_flight = os.path.join(
            os.path.expanduser("~"), ".vouch", "logs", "flight_recorder.log"
        )
        if os.path.isfile(default_flight):
            flights.append(default_flight)
        try:
            from vouch.keys import KEYS_DIR

            # Where `vouch vitals` keeps its data by default: next to the keystore.
            default_vitals = os.path.join(os.path.dirname(path_as_found(KEYS_DIR)), "vitals")
        except Exception:  # noqa: BLE001 - no key directory configured
            default_vitals = None
        if default_vitals and os.path.isdir(default_vitals):
            vitals_services.append(default_vitals)
        # The trail a guard here writes by default: next to the policy a
        # server would load (VOUCH_POLICY or ./vouch-policy.json), else in
        # this folder.
        trail = _default_audit_trail()
        if trail is not None and os.path.isfile(trail):
            audit.append(trail)
        if not flights and not vitals_services and not audit:
            print(
                "Error: name at least one source: --audit-trail, --flight-recorder, "
                "--transparency, --grants, --vitals-dir or --live-passes",
                file=sys.stderr,
            )
            return 2
    try:
        records = build_history(
            args.did,
            audit_trails=audit,
            audit_heads=args.audit_head or [],
            audit_head_key=args.audit_head_key,
            audit_head_signers=args.audit_head_signer or [],
            flight_recorders=flights,
            transparency=args.transparency or [],
            grants=args.grants or [],
            vitals_dirs=vitals_services,
            live_passes=args.live_passes or [],
            keys=keys,
            log_public_key=args.log_key,
            mldsa_keys=mldsa_keys,
            require_post_quantum=args.require_post_quantum,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(history_json(args.did, records), indent=2))
    else:
        sys.stdout.write(render_table(args.did, records))
    return 1 if any(r.status == FAILED for r in records) else 0


def cmd_whoami(args: argparse.Namespace) -> int:
    """Print the DID the CLI signs as, on one line.

    That is the identity `vouch sign` and `vouch delegate` use: --did or
    VOUCH_DID, else the DID of the key VOUCH_KEY names, else the saved
    identity in the keystore folder: the only one there. A did:key names its
    Ed25519 key alone, so --keys prints one line with the DID and every
    post-quantum public key it signs with, for whoever gives it permission or
    trusts it. --mldsa-key prints the ML-DSA key alone (a Multikey that starts
    with "u").
    """
    did = _own_did(getattr(args, "did", None))
    if did is None:
        return 1
    from vouch.delegation.grants import agent_line

    keys_line = getattr(args, "keys", False)
    if not (keys_line or getattr(args, "mldsa_key", False)):
        print(did)
        return 0
    if keys_line and not did.startswith("did:key:"):
        print(did)
        print(
            "   Its DID document lists its keys, so its DID is all anyone needs.", file=sys.stderr
        )
        return 0
    try:
        keys = _own_keys(did)
        if keys is None:
            return 1
        print(agent_line(did, **keys) if keys_line else keys["mldsa"])
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


def _own_keys(did: str) -> Optional[Dict[str, str]]:
    """The post-quantum public keys (``{"mldsa", "slhdsa128"}``, Multikey text)
    of the identity ``did`` the CLI signs as: from the key VOUCH_KEY names,
    else from the saved identity. None when it holds no ML-DSA key (the reason
    is already printed)."""
    from vouch.cli._agent_line import keys_here

    try:
        keys = keys_here(did, own=True)
    except IdentityLockedError:
        print(
            f"Error: {did} is locked: set VOUCH_KEY_PASSPHRASE to read its ML-DSA key",
            file=sys.stderr,
        )
        return None
    if not keys or "mldsa" not in keys:
        print(
            f"Error: {did} holds no post-quantum key here. Add one with "
            "vouch init --add-post-quantum-key",
            file=sys.stderr,
        )
        return None
    return keys


def _saved_mldsa_key(did: str) -> Optional[str]:
    """The ML-DSA public Multikey of ``did`` when it is an identity saved here,
    else None. For one's own records, which need no key given."""
    try:
        km = KeyManager()
        if km.get_public_key(did) is None:
            return None
        return km.post_quantum_public_key(did, passphrase_from_env() if km.is_locked(did) else None)
    except (OSError, ValueError):
        return None


def _key_pins(
    given: Optional[Sequence[str]], flag: str = "--mldsa-key"
) -> Dict[str, Dict[str, str]]:
    """The post-quantum keys to pin, by DID: ``{"mldsa": ..., "slhdsa128":
    ...}``, the second when it is given. Each value is ``DID=KEY``, the line
    ``vouch whoami --keys`` prints, or a ``.txt`` file with it.

    Raises:
      ValueError: a value is none of them, holds no ML-DSA public key, or a
        DID is named twice with different keys.
      OSError: a file cannot be read.
    """
    from vouch.cli._agent_line import text_of_file, is_file_name
    from vouch.crypto import multikey as vouch_multikey

    pins: Dict[str, Dict[str, str]] = {}
    for value in given or ():
        text = text_of_file(value.strip()) if is_file_name(value.strip()) else value
        did, sep, rest = text.partition("=")
        did = did.strip()
        if not sep or not did.startswith("did:") or not rest.strip():
            raise ValueError(
                f"{flag} takes the line that `vouch whoami --keys` prints for the signer "
                "(DID=KEY), or a .txt file with it"
            )
        keys: Dict[str, str] = {}
        for key in (k.strip() for k in rest.split(",")):
            try:
                algorithm, raw = vouch_multikey.decode(key)
            except ValueError as e:
                raise ValueError(f"{flag} for {did}: {e}") from None
            name = "slhdsa128" if algorithm == vouch_multikey.SLHDSA128 else "mldsa"
            if name == "mldsa" and vouch_multikey.mldsa_algorithm_of_length(len(raw)) != algorithm:
                raise ValueError(f"{flag} for {did}: the key is not an ML-DSA public key")
            if keys.get(name, key) != key:
                raise ValueError(
                    f"{flag} for {did}: it holds two different keys of one kind. {_MAKE_KEYS_FILE}"
                )
            keys[name] = key
        if "mldsa" not in keys:
            raise ValueError(f"{flag} for {did}: there is no ML-DSA public key in it")
        if pins.get(did, keys) != keys:
            raise ValueError(
                f"{flag} names {did} twice, with two different keys, so neither is used. Give it "
                f"once. {_MAKE_KEYS_FILE}"
            )
        pins[did] = keys
    return pins


def _mldsa_pins(given: Optional[Sequence[str]]) -> Dict[str, str]:
    """The ML-DSA keys of :func:`_key_pins`, by DID."""
    return {did: keys["mldsa"] for did, keys in _key_pins(given).items()}


_UNSIGNED_SAYS = {
    "refuse": "a signed call that cannot be signed is refused and does not run (the default).",
    "run": (
        "a signed call that cannot be signed runs unsigned, with a warning. A call under a grant, "
        "or one refused for its own arguments, is still refused."
    ),
}
#: What to do when this program cannot use the admin account's file where it runs.
_UNSIGNED_ELSEWHERE = (
    "Nothing about the file needs fixing: run the program as your own user, outside a "
    "container, or ask the admin account."
)


def cmd_unsigned(args: argparse.Namespace) -> int:
    """Show what a signed call does when it cannot be signed, or print the
    one line that changes it.

    Refusing is the default. Only your computer's admin account can let such
    calls run unsigned: a file only it can write,
    ``/etc/vouch/unsigned-calls/<your user name>``, that holds the word
    ``run``. No code argument and no environment variable turns it on, and
    this command changes nothing itself: ``vouch unsigned run`` prints the
    line to run with ``sudo``, and ``vouch unsigned refuse`` the line that
    takes it back.
    """
    import shlex

    from vouch import _person

    choice = getattr(args, "choice", None)
    now = _person.unsigned_calls()
    path = _person.unsigned_calls_path()
    if path is None:
        if choice is None:
            print(now)
        if _person.USER_PROBLEM is not None:
            print(
                f"This program cannot use the admin account's file here ({_person.USER_PROBLEM})"
                f", so a signed call that cannot be signed is refused. {_UNSIGNED_ELSEWHERE}",
                file=sys.stderr,
            )
        else:
            print(
                "On this computer, a signed call that cannot be signed is always refused: it "
                "has no place that only the admin account can change.",
                file=sys.stderr,
            )
        return 1 if choice == "run" else 0
    program = _person.program_problem()
    if program is not None:  # nothing about the file is wrong: the program cannot use it
        if choice is None:
            print(now)
        print(
            f"{program[0].upper()}{program[1:]}, so calls that cannot be signed are refused. "
            f"{_UNSIGNED_ELSEWHERE}",
            file=sys.stderr,
        )
        return 1 if choice == "run" else 0
    if choice is None:
        print(now)
        print(
            f"On this computer, {_UNSIGNED_SAYS[now]} The choice is the file {path}, which only "
            "the admin account can change.",
            file=sys.stderr,
        )
        return 0
    if choice == "run" and now == _person.RUN:
        print(f"It is on already: {_UNSIGNED_SAYS[now]}", file=sys.stderr)
        return 0
    if choice == "refuse" and not os.path.lexists(path):
        print(f"It is off already: {_UNSIGNED_SAYS[now]}", file=sys.stderr)
        return 0
    problem = _person.places_problem(check_user=False)  # the program was checked above
    if problem is not None:  # a line run as the admin account could go through a link
        print(
            f"{problem}, so calls that cannot be signed are refused. The admin account needs "
            "to fix or remove it first: until then, this prints no line to run with sudo.",
            file=sys.stderr,
        )
        return 1 if choice == "run" else 0
    if choice == "run":
        folder = shlex.quote(os.path.dirname(path))
        line = "sudo sh -c " + shlex.quote(
            f"umask 022 && mkdir -p {folder} && echo run > {shlex.quote(path)}"
        )
        print(
            "Only your computer's admin account can let signed calls that cannot be signed run "
            "unsigned, with a warning. Nothing will prove what they did. Calls under a grant, and "
            "calls refused for their own arguments, are still refused. To turn it on, run this "
            "line (it asks for the admin password):",
            file=sys.stderr,
        )
    else:
        line = f"sudo rm -f {shlex.quote(path)}"
        print(
            "To refuse such calls again, run this line (it asks for the admin password):",
            file=sys.stderr,
        )
    print(line)
    return 0


_NEVER_SAVED = (
    "VOUCH_KEY=ephemeral signs each run with a new identity that is never saved, so there is no "
    "DID to name. Run `vouch init` for an identity that lasts"
)


def _own_did(given: Optional[str]) -> Optional[str]:
    """The DID `vouch whoami` prints, or None (the error is already printed)."""
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_private_key

    try:
        spec = key_spec()
        if spec is not None and spec.kind in ("inline", "file"):
            key, file_did = load_private_key(spec, passphrase_from_env())
            return given or os.environ.get("VOUCH_DID") or file_did or did_key_for(key, spec)
        named = given or os.environ.get("VOUCH_DID")
        if spec is not None and spec.kind == "ephemeral":
            raise KeySourceError(_NEVER_SAVED)
        if spec is not None and spec.kind == "kms":
            if named:
                return named
            raise KeySourceError("VOUCH_KEY names a key in a KMS: set VOUCH_DID to its DID")
        return _saved_identity_did(KeyManager(), given, reads_key=True)
    except (KeySourceError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return None


def cmd_did_document(args: argparse.Namespace) -> int:
    """Print (or write) the DID document to host for a saved did:web identity.

    The document lists the Ed25519 key as #key-1 and, by default, the
    identity's ML-DSA key as #key-2; verifiers then require the ML-DSA proof
    on everything the DID signs. --no-post-quantum leaves the ML-DSA key out
    (verifiers then need requirePostQuantum false for its credentials). A
    did:key needs no document.
    """
    from vouch.tools.onboard import _saved_post_quantum_public_key, build_did_document

    try:
        km = KeyManager()
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    did = _saved_identity_did(km, args.did)
    if did is None:
        return 1
    if did.startswith("did:key:"):
        print(
            f"{did} needs no DID document: the DID itself carries its public key, so there "
            "is nothing to host.",
            file=sys.stderr,
        )
        return 0
    if not did.startswith("did:web:"):
        print(
            f"Error: {did} is not a did:web DID, so it has no DID document to host", file=sys.stderr
        )
        return 1
    public_key = km.get_public_key(did)
    if public_key is None:  # pragma: no cover - checked in _saved_identity_did
        print(f"Error: no identity is saved for {_given_did(did)}", file=sys.stderr)
        return 1
    post_quantum_key = None
    if args.post_quantum:
        try:
            post_quantum_key = _saved_post_quantum_public_key(km, did)
        except IdentityError as e:
            print(f"Error reading the identity for {did}: {e}", file=sys.stderr)
            return 1
        if post_quantum_key is None:
            if km.is_locked(did):
                reason = "it is locked. Set VOUCH_KEY_PASSPHRASE to open it"
            else:
                reason = (
                    f"it has none. Add one with: vouch init --did {did} --add-post-quantum-key, "
                    "or leave it out with --no-post-quantum"
                )
            print(
                f"Error: the post-quantum key of {did} cannot be listed: {reason}",
                file=sys.stderr,
            )
            return 1
    slhdsa128_key = None
    if post_quantum_key:
        try:
            passphrase = passphrase_from_env() if km.is_locked(did) else None
            slhdsa128_key = km.slhdsa128_public_key(did, passphrase or None)
        except (IdentityError, FileNotFoundError):
            slhdsa128_key = None
    document = build_did_document(did, public_key, post_quantum_key, slhdsa128_key)
    notes = [f"Host it at: {_did_web_url(did)}"]
    if post_quantum_key:
        notes.append(
            "It lists the post-quantum key (#key-2), so verifiers require a post-quantum "
            "proof on everything this DID signs."
        )
    if slhdsa128_key:
        notes.append(
            "It lists the SLH-DSA key (#key-3) too, so verifiers also require the SLH-DSA "
            "proof on everything this DID signs."
        )

    if args.out:
        if not _write_json_file(document, args.out):
            return 1
        print(f"DID document for {did} written to: {args.out}")
        for note in notes:
            print(note)
    else:
        print(json.dumps(document, indent=2))
        for note in notes:
            print(note, file=sys.stderr)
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


def _load_stored_signer(target_did, flag: str = "--did"):
    """Load a stored identity as a Signer, asking for a passphrase if needed.

    The same keystore selection as ``vouch sign``: ``target_did`` (or
    VOUCH_DID) if given, else the only stored identity. With several stored
    and none named it lists them and stops. Returns a :class:`Signer`, or None
    on error (message already printed).
    """
    try:
        km = KeyManager()
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return None
    did = _saved_identity_did(
        km,
        target_did,
        none_message="Error: No identity found. Run 'vouch root init' to create a root first.",
        flag=flag,
    )
    if did is None:
        return None
    keys = _open_saved_identity(km, did)
    if keys is None:
        return None
    return Signer.from_keypair(keys)


_OWN_FILE = re.compile(r"/dev/(?:std(in|out|err)|fd/([0-9]{1,9}))|/proc/self/fd/([0-9]{1,9})")


def _own_file(path: str) -> Optional[int]:
    """The number of this program's open file that ``path`` names, such as 1
    for ``/dev/stdout``, or None."""
    named = _OWN_FILE.fullmatch(os.path.abspath(path)) if os.name == "posix" else None
    if named is None:
        return None
    if named[1]:
        return ("in", "out", "err").index(named[1])
    return int(named[2] or named[3])


def _is_a_stream(path: str) -> bool:
    """True for a pipe, a device, and a program's own open file
    (``/dev/stdout``)."""
    if _own_file(path) is not None or os.path.abspath(path).startswith("/proc/"):
        return True
    return os.path.exists(path) and not os.path.isfile(path)


def _write_own_file(number: int, text: str, anew: bool) -> None:
    """Write to this program's open file ``number``, after what the shell and
    other commands have put there. ``anew``: in place of what is there, when it
    is a file."""
    if sys.stdout is not None:
        sys.stdout.flush()
    with os.fdopen(os.dup(number), "w") as f:
        if anew and stat.S_ISREG(os.fstat(number).st_mode):
            os.ftruncate(number, 0)
            os.lseek(number, 0, os.SEEK_SET)
        f.write(text)


def _write_over(path: str, text: str) -> None:
    """Put ``text`` in place of what the file at ``path`` holds. The file stays
    the same one, so everybody who could read it still can, and a container that
    was given this file alone sees the change. It is never empty or cut short:
    room is made first, with spaces, which mean nothing in JSON. So a full disk
    changes nothing."""
    data = text.encode("utf-8")
    with open(path, "r+b", buffering=0) as f:
        _hold(f)
        size = os.fstat(f.fileno()).st_size
        try:
            if len(data) > size:
                f.seek(size)
                _write_all(f, b" " * (len(data) - size))
        except OSError:
            f.truncate(size)
            raise
        f.seek(0)
        _write_all(f, data + b" " * (size - len(data)))
        f.truncate(len(data))


def _hold(f: Any) -> None:
    """Keep other commands of this program from writing to ``f`` until it is
    closed. One that is held for longer than two seconds is written anyway."""
    if os.name != "posix":  # pragma: no cover - no such lock there
        return
    import fcntl

    until = time.monotonic() + 2
    while True:
        try:
            return fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= until:
                return
            time.sleep(0.02)
        except OSError:  # a file system without locks
            return


def _write_all(f: Any, data: bytes) -> None:
    while data:
        data = data[f.write(data) :]


def _write_json_file(obj, path, anew: bool = False) -> bool:
    """Write ``obj`` as pretty JSON to ``path``. To this program's own output
    it is added, unless ``anew``. Returns True on success."""
    text = json.dumps(obj, indent=2)
    try:
        own = _own_file(path)
        folder = os.path.dirname(os.path.realpath(path))
        if own is not None:
            _write_own_file(own, text + "\n", anew)
        elif os.path.isfile(path):
            _write_over(path, text)
        elif not os.path.isdir(folder):
            raise FileNotFoundError(errno.ENOENT, "there is no such folder", folder)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        return True
    except FileNotFoundError as e:
        print(f"Error writing {path}: {e.strerror}: {e.filename}", file=sys.stderr)
        return False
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
    from vouch.identity.root_of_trust import build_root_of_trust, generate_did_key_identity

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
    def save(passphrase: Optional[str], plain: bool) -> str:
        with _quiet_plaintext_log():
            return km.save_identity(keys, passphrase, plain=plain)

    try:
        how = _locked_save(args, keys.did, save)
        if how is None:
            return 1
        print(f"Root identity saved to: {km._get_filename(keys.did)}")
        _print_how_locked(how, "Root key")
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
    from vouch.identity.root_of_trust import build_recognized_issuer

    if not args.issuer:
        print("Error: --issuer DID is required", file=sys.stderr)
        return 1

    signer = _load_stored_signer(args.root_did, flag="--root-did")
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
    from vouch.identity.root_of_trust import build_agent_identity_credential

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

    signer = _load_stored_signer(args.issuer_did, flag="--issuer-did")
    if signer is None:
        return 1

    try:
        credential = build_agent_identity_credential(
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
    from vouch.identity.root_of_trust import verify_identity_chain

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

    try:
        pins = _mldsa_pins(getattr(args, "mldsa_key", None))
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    result = verify_identity_chain(
        identity,
        recognition,
        trusted_root=args.root,
        action_credential=action_credential,
        root_credential=root_credential,
        required_action=args.action_required,
        mldsa_keys=pins or None,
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
    from vouch.identity.root_of_trust import (
        build_agent_identity_credential,
        build_identity_bundle,
        generate_did_key_identity,
    )

    # 1. Parse the identity attributes to bind (owner, model, and so on).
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

    # 2. Load the recognized issuer signer. This is a parameter (the operator's
    #    own issuer key from the keystore), never a fixed authority.
    signer = _load_stored_signer(args.issuer_did, flag="--issuer-did")
    if signer is None:
        return 1

    # 3. Load the recognition that proves this issuer is recognized by a root,
    #    so the bundle is verifiable against that root.
    recognition = _read_json_file(args.recognition)
    if recognition is None:
        return 1

    action_credential = None
    if args.action:
        action_credential = _read_json_file(args.action)
        if action_credential is None:
            return 1

    # 4. Determine the agent DID. If none was supplied, mint a fresh did:key
    #    agent identity, save it to the keystore, and print its DID. This comes
    #    last, so a failed enrollment never leaves a new key behind (and the
    #    issuer is chosen before the new key adds a second saved identity).
    agent_did = args.agent_did
    if not agent_did:
        try:
            agent_keys = generate_did_key_identity()
        except Exception as e:
            print(f"Error generating agent identity: {e}", file=sys.stderr)
            return 1

        km = KeyManager()

        def save(passphrase: Optional[str], plain: bool) -> str:
            with _quiet_plaintext_log():
                return km.create_identity(agent_keys, passphrase, plain=plain)

        try:
            how = _locked_save(args, agent_keys.did, save)
        except Exception as e:
            print(f"Error saving agent identity: {e}", file=sys.stderr)
            return 1
        if how is None:
            return 1

        agent_did = agent_keys.did
        print(f"Generated agent identity: {agent_did}")
        _print_how_locked(how, "Agent key")

    # 5. Attest the agent identity and package the bundle.
    try:
        identity = build_agent_identity_credential(
            signer, subject_did=agent_did, attributes=attributes
        )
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
    from vouch.identity.root_of_trust import verify_bundle

    from vouch.policy._revoked import RevokedList, refused_by, words

    roots = [args.root] if args.root else None
    try:
        policy = _cli_policy(getattr(args, "policy", None))
    except PolicyError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    revoked = None if policy is None else RevokedList.of(policy)
    if roots is None and policy is not None:
        roots = list(policy.trust.roots) or None
    if not roots:
        print(
            "Error: a root DID is required. Pass --root, or add it to trust.roots of your "
            "policy (vouch trust <root DID>).",
            file=sys.stderr,
        )
        return 1

    bundle = _read_json_file(args.bundle)
    if bundle is None:
        return 1
    try:
        given = _mldsa_pins(getattr(args, "mldsa_key", None))
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    # The ML-DSA keys the policy pins, then the ones given here.
    pins: Dict[str, str] = {}
    if policy is not None:
        pins = {did: key.mldsa for did, key in policy.trust.keys.items() if key.mldsa}
    pins.update(given)
    # The policy's requirePostQuantum, else the default: both proofs.
    required: Dict[str, Any] = {}
    if policy is not None:
        required["require_post_quantum"] = policy.credential.require_post_quantum

    for root in roots:
        result = verify_bundle(
            bundle,
            trusted_root=root,
            required_action=args.action_required,
            mldsa_keys=pins or None,
            **required,
        )
        if result.ok:
            break

    if result.ok and revoked is not None:
        named = [{"issuer": did} for did in (result.agent_did, result.issuer_did, result.root_did)]
        found = refused_by(revoked.text(), *named)
        if found is not None:
            print(f"Identity bundle rejected: {words(*found)}", file=sys.stderr)
            return 1
    if result.ok:
        print("Identity bundle verified")
        print(f"Agent DID:  {result.agent_did}")
        print(f"Issuer DID: {result.issuer_did}")
        print(f"Root DID:   {result.root_did}")
        print(f"Attributes: {json.dumps(result.attributes)}")
        return 0

    print(f"Identity bundle rejected: {result.reason}", file=sys.stderr)
    return 1


def _env_private_key() -> Optional[str]:
    """The private JWK the key VOUCH_KEY names (inline or a file), or None."""
    from vouch.keys.source import key_spec, load_private_key

    spec = key_spec()
    if spec is None or spec.kind not in ("inline", "file"):
        return None
    return load_private_key(spec, passphrase_from_env())[0]


def _export_vouch_key_to_ssh() -> tuple[str, str]:
    """Export Vouch identity to SSH key format.

    Returns:
        Tuple of (public_key_ssh, did)
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key_json = _env_private_key()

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
    from vouch.tools.git_verify import did_key_of_ed25519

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


def _upload_ssh_key(ssh_public: str) -> bool:
    """Upload SSH key to GitHub via gh CLI or browser fallback.

    Returns:
        True when the key was uploaded, False when it is left for the user to
        add by hand.
    """
    # Check if gh CLI is available
    try:
        said = subprocess.run(["gh", "--version"], capture_output=True, text=True, check=True)
        # Another program of that name would say yes to anything.
        gh_available = said.stdout.startswith("gh version ")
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
                return True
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
    return False


def _git_verified_note(uploaded: bool) -> str:
    """What `vouch git init` says about GitHub's Verified label, which GitHub
    shows only once the signing key is on the GitHub account."""
    if uploaded:
        return (
            "   All future commits will be signed. GitHub shows them as Verified: the signing "
            "key is on your GitHub account."
        )
    return (
        "   All future commits will be signed. GitHub shows them as Verified once the signing "
        "key above is uploaded to your GitHub account as a Signing Key."
    )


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
        uploaded = _upload_ssh_key(ssh_public)

        # Step 4: Install hook (optional)
        if not args.no_trailer:
            print("\n3️⃣  Installing commit trailer hook...")
            _install_commit_hook(skip_trailer=False)

        # Step 5: Badge injection (optional)
        if not args.no_badge:
            _inject_readme_badge()

        print("\n" + "=" * 60)
        print("✅ Vouch Git Workflow configured!")
        print(_git_verified_note(uploaded))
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


def _shown_commit(commit: str) -> str:
    """The short name of a commit as ``vouch git verify`` shows it: the first
    8 letters of a commit name or a ref. Anything longer, such as a key typed
    in by mistake, is not shown."""
    if re.fullmatch(r"[0-9a-fA-F]{7,40}", commit) or len(commit) <= 32:
        return commit[:8]
    return "(the commit given)"


def cmd_git_verify(args: argparse.Namespace) -> int:
    """Verify commit signatures match their Vouch-DID trailers.

    Uses vouch.tools.git_verify: git's exit code decides the signature, and the
    trailer must be the did:key of the key that signed the commit. An older
    short ``did:vouch:`` trailer is reported as legacy, never as verified.
    """
    from vouch.tools.git_verify import verify_commit_vouch_signature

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
        short_hash = _shown_commit(commit_hash)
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


def _media_signing_identity(args: argparse.Namespace) -> Optional[Tuple[str, str]]:
    """The (private key JWK, DID) `vouch media sign` signs with.

    --key signs with the key it names (a key file path or
    ephemeral; its did:key unless --did, VOUCH_DID or the key file names the
    DID). Otherwise it is the identity the other signing commands use:
    VOUCH_KEY, else the saved identity (--did or VOUCH_DID picks one). With
    none of these, and no identity saved, it signs with a throwaway identity
    and says so plainly. None when there is an error (already printed).
    """
    if args.key:
        return _signing_identity(args)
    named = (
        bool((os.environ.get("VOUCH_KEY") or "").strip())
        or bool(args.did)
        or bool(os.environ.get("VOUCH_DID"))
    )
    if not named:
        from vouch.keys import generate_identity, keystore_problem, with_key_advice

        try:
            have_saved = bool(_saved_dids(KeyManager()))
        except OSError:
            have_saved = False
        problem = None if have_saved else keystore_problem()
        if problem is not None:
            print(f"Error: {with_key_advice(problem)}", file=sys.stderr)
            return None
        if not have_saved:
            keys = generate_identity()
            _remember_post_quantum_keys(keys.private_key_jwk, keys.mldsa_keypair(), None)
            print(
                f"Note: no identity is saved and VOUCH_KEY is not set, so this signs with a "
                f"throwaway identity ({keys.did}) made for this run only and never saved. "
                "Run `vouch init` to sign as an identity that lasts.",
                file=sys.stderr,
            )
            return keys.private_key_jwk, keys.did
    return _signing_identity(args)


def _cmd_media_sign_native(args: argparse.Namespace) -> int:
    """Sign an image with native Vouch signature (no certificates)."""
    try:
        from vouch.profiles.media.native import (
            sign_image_native,
            truncate_did,
            generate_verify_shortlink,
        )

        source_path = Path(args.image)
        if not source_path.exists():
            print(f"❌ Error: File not found: {source_path}", file=sys.stderr)
            return 1

        # Get identity from args or environment
        display_name = args.name or "Anonymous"
        email = args.email

        identity = _media_signing_identity(args)
        if identity is None:
            return 1
        private_key_json, did = identity
        signer = _cli_signer(private_key_json, did)

        # Sign the image
        output_path = (
            args.output or source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
        )

        result = sign_image_native(
            source_path=source_path,
            private_key=signer,
            did=did,
            display_name=display_name,
            email=email,
            credential_type="PRO" if args.pro else "FREE",
            output_path=output_path,
            **_post_quantum_choice(args),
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
            if result.signature.mldsa_signature and did.startswith("did:key:"):
                # A did:key names the Ed25519 key alone. A throwaway key is
                # printed whole here, or nobody could check the record later.
                key = "KEY"
                print("\n🔑 To check it, others need your second key too.")
                if _saved_mldsa_key(did) is None:
                    key = signer.public_key_mldsa_multikey()
                else:
                    print("   Send them KEY, which this prints: vouch whoami --mldsa-key")
                print(
                    f"   They run: vouch media verify {shlex.quote(Path(result.output_path).name)} "
                    f"--mldsa-key {did}={key}"
                )
            return 0
        else:
            print(f"❌ Error signing image: {result.error}", file=sys.stderr)
            return 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def _cmd_media_sign_c2pa(args: argparse.Namespace) -> int:
    """Sign an image with C2PA manifest containing Vouch identity.

    The manifest is signed with a throwaway test certificate chain, and the
    identity carries a Vouch Protocol credential from the DID's own key, so
    verifiers can check the identity. No trust list holds the test CA; with
    ``--save-test-ca`` its certificate is written out so a local verifier can
    trust it (``vouch media verify --c2pa --trust-anchors``). The signed file
    is checked before the command reports success, and removed when signing
    or that check fails.
    """
    try:
        from vouch.profiles.media.c2pa import (
            MediaSigner,
            VouchIdentity,
            generate_self_signed_certificate,
            C2PA_AVAILABLE,
        )

        if not C2PA_AVAILABLE:
            print(
                '❌ Error: c2pa-python is required. Install with: pip install "vouch-protocol[media]"',
                file=sys.stderr,
            )
            return 1

        source_path = Path(args.image)
        if not source_path.exists():
            print(f"❌ Error: File not found: {source_path}", file=sys.stderr)
            return 1

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from vouch import Signer

        # Get identity from args or environment
        display_name = args.name or "Anonymous"
        email = args.email

        identity_found = _media_signing_identity(args)
        if identity_found is None:
            return 1
        private_key_json, did = identity_found
        key = jwk.JWK.from_json(private_key_json)
        private_key = Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(key.d + "=="))

        print(
            "⚠️  Using a throwaway C2PA test certificate (FOR DEVELOPMENT ONLY)",
            file=sys.stderr,
        )
        certificate_chain = generate_self_signed_certificate(private_key, did)
        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives import serialization as _serialization

        test_ca_pem = _x509.load_pem_x509_certificates(certificate_chain)[-1].public_bytes(
            _serialization.Encoding.PEM
        )

        # Create identity
        identity = VouchIdentity(
            did=did,
            display_name=display_name,
            email=email,
            credential_type="PRO" if args.pro else "FREE",
        )

        output_path = (
            args.output or source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
        )
        signer = MediaSigner(
            private_key,
            certificate_chain,
            identity,
            vouch_signer=_cli_signer(private_key_json, did),
            tsa_url=None,
            **_post_quantum_choice(args),
        )
        result = signer.sign_image(source_path, output_path, title=args.title)
        if not result.success:
            # sign_image removes a file it started writing; make sure.
            if Path(output_path).resolve() != source_path.resolve():
                Path(output_path).unlink(missing_ok=True)
            print(f"❌ Error signing image: {result.error}", file=sys.stderr)
            return 1

        # The written file must carry a manifest whose signature and hashes
        # check out (trusting this command's own test CA for the check).
        from vouch.profiles.media.c2pa import MediaVerifier

        check = MediaVerifier(
            allow_did_resolution=False, check_status=False, trust_anchors=test_ca_pem
        ).verify_image(result.output_path)
        if not check.is_valid:
            Path(result.output_path).unlink(missing_ok=True)
            print(
                f"❌ Error: the signed image did not validate, so it was removed: {check.error}",
                file=sys.stderr,
            )
            return 1

        save_test_ca = getattr(args, "save_test_ca", None)
        if save_test_ca:
            Path(save_test_ca).write_bytes(test_ca_pem)

        print("✅ Image signed successfully!")
        print(f"   Source: {source_path}")
        print(f"   Output: {result.output_path}")
        print(f"   Signer: {identity.display_name}")
        if identity.email:
            print(f"   Email:  {identity.email}")
        print(f"   DID:    {identity.did}")
        print(f"   Hash:   {result.manifest_hash}")
        if save_test_ca:
            print(f"   Test CA: {save_test_ca} (trust it only for local testing)")
        return 0

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def cmd_media_verify(args: argparse.Namespace) -> int:
    """Verify an image's Vouch signature (native by default, or C2PA with --c2pa)."""

    # Check if C2PA mode requested
    if getattr(args, "c2pa", False):
        if getattr(args, "min_version", None):
            print(
                "❌ Error: --min-version applies to native Vouch Protocol records, not --c2pa",
                file=sys.stderr,
            )
            return 1
        return _cmd_media_verify_c2pa(args)

    # Default: Use native Vouch verification
    return _cmd_media_verify_native(args)


def _cmd_media_verify_native(args: argparse.Namespace) -> int:
    """Verify an image's native Vouch signature."""
    try:
        from vouch.profiles.media.native import _verify_image, truncate_did
        from vouch.crypto.record_proofs import mldsa_raw

        image_path = Path(args.image)
        if not image_path.exists():
            print(f"❌ Error: File not found: {image_path}", file=sys.stderr)
            return 1

        try:
            pins = _mldsa_pins(args.mldsa_key)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

        # --min-version refuses records in an older format (for example 3.2:
        # only records that cover the whole file).
        result = _verify_image(
            image_path,
            None,
            public_key=None,
            allow_did_resolution=True,
            timeout=10.0,
            min_version=getattr(args, "min_version", None),
            mldsa_key_of=lambda did: mldsa_raw(pins.get(did) or _saved_mldsa_key(did)),
            require_post_quantum=args.require_post_quantum,
            option=f"vouch media verify {shlex.quote(str(args.image))} --no-require-post-quantum",
        )

        # Only a valid record is shown: the DID's key signed every field of
        # it. Everything but the DID is the signer's own claim.
        if args.json:
            output = {
                "is_valid": result.is_valid,
                "source": result.source,
                "error": result.error,
                "warning": result.warning,
            }
            if result.is_valid and result.signature:
                output["signer"] = {
                    "did": result.signature.did,
                    "key_checked_with": result.key_source,
                }
                output["signed_claims"] = {
                    "display_name": result.signature.display_name,
                    "email": result.signature.email,
                    "credential_type": result.signature.credential_type,
                    "timestamp": result.signature.timestamp,
                    "type": result.signature.claim_type,
                    "chain_id": result.signature.chain_id,
                    "chain_depth": result.signature.chain_depth,
                    "trust_strength": result.signature.chain_strength,
                    "organization_credentials": result.signature.credentials,
                }
            print(json.dumps(output, indent=2))
        else:
            if result.is_valid and result.signature:
                print("✅ Valid Vouch Protocol signature found!")
                print(f"   Source: {result.source}")
                if result.warning:
                    print(f"   ⚠️  {result.warning}")
                print("\n🔐 Signer:")
                print(f"   DID:   {truncate_did(result.signature.did)}")
                print(f"   Key:   matches the DID ({result.key_source})")
                print("\n📋 Signed by that DID (its own claims, not checked by anyone else):")
                print(f"   Name:  {result.signature.display_name}")
                if result.signature.email:
                    print(f"   Email: {result.signature.email}")
                print(f"   Tier:  {result.signature.credential_type}")
                print(f"   Type:  {str(result.signature.claim_type).upper()}")
                print(f"   Chain: {result.signature.chain_id}")
                print(f"   Depth: {result.signature.chain_depth}")
                print(f"   Trust: {result.signature.chain_strength:.0%}")

                # Show org credentials if present
                if result.signature.credentials:
                    print(
                        "\n🏢 Organization (claimed by the signer, not confirmed by the organization):"
                    )
                    for cred in result.signature.credentials:
                        issuer_name = cred.get("issuer_name") or cred.get("issuer", "Unknown")
                        role = cred.get("role", "Unknown")
                        dept = cred.get("department")
                        expiry = str(cred.get("expiry", "N/A"))

                        if dept:
                            print(f"   {issuer_name} ({dept})")
                        else:
                            print(f"   {issuer_name}")
                        print(f"   Role:   {role}")
                        print(f"   Expiry: {expiry[:10] if len(expiry) > 10 else expiry}")
            else:
                print("❌ No valid Vouch Protocol signature found")
                if result.error:
                    print(f"   Error: {result.error}")

        return 0 if result.is_valid else 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


def _cmd_media_verify_c2pa(args: argparse.Namespace) -> int:
    """Verify an image's C2PA manifest and extract Vouch identity."""
    try:
        from vouch.profiles.media.c2pa import MediaVerifier, C2PA_AVAILABLE

        if not C2PA_AVAILABLE:
            print(
                '❌ Error: c2pa-python is required. Install with: pip install "vouch-protocol[media]"',
                file=sys.stderr,
            )
            return 1

        image_path = Path(args.image)
        if not image_path.exists():
            print(f"❌ Error: File not found: {image_path}", file=sys.stderr)
            return 1

        trust_anchors = None
        anchors_path = getattr(args, "trust_anchors", None)
        if anchors_path:
            try:
                trust_anchors = Path(anchors_path).read_bytes()
            except OSError as e:
                print(f"❌ Error: cannot read the trust anchors: {e}", file=sys.stderr)
                return 1
        try:
            pins = _mldsa_pins(getattr(args, "mldsa_key", None))
        except (OSError, ValueError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        verifier = MediaVerifier(trust_anchors=trust_anchors, mldsa_keys=pins or None)
        result = verifier.verify_image(image_path)

        def _identity_dict(identity):
            return {
                "did": identity.did,
                "display_name": identity.display_name,
                "email": identity.email,
                "credential_type": identity.credential_type,
            }

        if args.json:
            output = {
                "is_valid": result.is_valid,
                "validation_state": result.validation_state,
                "failure_codes": result.failure_codes,
                "title": result.title,
                "claim_generator": result.claim_generator,
                "signed_at": result.signed_at,
                "error": result.error,
                "identity_verified": result.identity_verified,
                "identity_version": result.identity_version,
                "unverified_fields": result.unverified_fields,
                "warnings": result.warnings,
            }
            if result.signer_identity:
                output["signer"] = _identity_dict(result.signer_identity)
            elif result.claimed_identity:
                output["unverified_identity_claim"] = _identity_dict(result.claimed_identity)
                output["identity_error"] = result.identity_error
            print(json.dumps(output, indent=2))
        else:
            if result.is_valid:
                # Fields no verified identity covers are only the manifest
                # signer's word.
                def _mark(name: str) -> str:
                    return (
                        " (not covered by the identity)" if name in result.unverified_fields else ""
                    )

                print(f"✅ Valid C2PA manifest found! (state: {result.validation_state})")
                if result.title:
                    print(f"   Title: {result.title}{_mark('title')}")
                print(f"   Claim Generator: {result.claim_generator}{_mark('claim_generator')}")
                if result.signed_at:
                    print(f"   Signed At: {result.signed_at}{_mark('signed_at')}")

                if result.signer_identity:
                    print("\n🔐 Vouch Protocol Identity (verified with the DID's key):")
                    print(f"   Name:  {result.signer_identity.display_name}")
                    if result.signer_identity.email:
                        print(f"   Email: {result.signer_identity.email}")
                    print(f"   DID:   {result.signer_identity.did}")
                    print(f"   Tier:  {result.signer_identity.credential_type}")
                elif result.claimed_identity:
                    print("\n⚠️  UNVERIFIED identity claim (anyone can write this):")
                    print(f"   Name:  {result.claimed_identity.display_name}")
                    print(f"   DID:   {result.claimed_identity.did}")
                    print(f"   Why:   {result.identity_error}")
                else:
                    print("\n⚠️  No Vouch identity assertion found (standard C2PA manifest)")
                if result.unverified_fields:
                    print(
                        "\n   Not covered by a verified identity: "
                        + ", ".join(result.unverified_fields)
                    )
                for warning in result.warnings:
                    print(f"   ⚠️  {warning}")
            else:
                print("❌ No valid C2PA manifest found")
                if result.error:
                    print(f"   Error: {result.error}")
                if "signingCredential.untrusted" in result.failure_codes:
                    print(
                        "   Hint: the signing certificate chains to no trusted CA. For a "
                        "development certificate, pass its CA with --trust-anchors."
                    )

        # An identity claim that does not verify fails the check.
        identity_ok = result.identity_verified or result.claimed_identity is None
        return 0 if result.is_valid and identity_ok else 1

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


@contextlib.contextmanager
def _keys_hidden_on_stdout(*typed: Optional[str]) -> Iterator[None]:
    """Show every private key written to ``sys.stdout`` as ``[hidden]`` while
    the block runs, and each bare key among the ``typed`` values too. For a
    command whose answer repeats what was typed."""
    from vouch.tools.scan.finders import KeysHidden, bare_keys_in

    stream = sys.stdout
    hidden = sys.stdout = KeysHidden(stream, bare_keys_in([value for value in typed if value]))
    try:
        yield
    finally:
        if sys.stdout is hidden:
            sys.stdout = stream


def cmd_trifecta(args) -> int:
    """Check an agent's capability set for the lethal trifecta.

    Flags a set that combines private-data access, untrusted-input exposure,
    and an exfiltration vector. Exits with 1 when the trifecta is present, and
    with 2 when the credential cannot be read in full or names nothing.
    A key typed in by mistake is shown as ``[hidden]``.
    """
    with _keys_hidden_on_stdout(args.path, args.scopes):
        return _trifecta(args)


def _trifecta(args) -> int:
    import json as _json
    from vouch.keys import _unique_members
    from vouch.tools import trifecta

    if args.scopes:
        caps = [s.strip() for s in args.scopes.split(",") if s.strip()]
        result = trifecta.analyze(caps)
    elif args.path:
        try:
            credential = _json.loads(
                Path(args.path).read_text(encoding="utf-8"), object_pairs_hook=_unique_members
            )
        except Exception as exc:
            print(f"Could not read credential: {exc}", file=sys.stderr)
            return 2
        try:
            result = trifecta.analyze_credential(credential)
        except (TypeError, ValueError) as exc:
            print(f"No answer: {exc}", file=sys.stderr)
            return 2
    else:
        print("Provide a credential file path or --scopes a,b,c", file=sys.stderr)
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
    """Grade one agent's trust posture and optionally emit an embeddable badge.

    A domain that holds a private key, typed in by mistake, is not looked up
    and not shown."""
    from vouch.tools.scan.finders import bare_keys_in, hide_keys

    if hide_keys(args.domain, bare_keys_in([args.domain])) != args.domain:
        print(
            "vouch grade: the domain given looks like a private key, so it was not looked up. "
            "Give the agent's domain, for example: vouch grade agent.example.com",
            file=sys.stderr,
        )
        return 2
    with _keys_hidden_on_stdout(args.domain, args.badge):
        return _grade(args)


def _grade(args) -> int:
    import json as _json
    from vouch.profiles.reputation import grade as grading

    typed = grading.read_typed(args.domain)
    if typed is None:
        print(
            "vouch grade: give the agent's public domain name, for example: "
            "vouch grade agent.example.com (an IP address, localhost or an internal "
            "name can't hold a did:web)",
            file=sys.stderr,
        )
        return 2
    domain, note = typed
    report = grading.grade_domain(domain, timeout=args.timeout)

    if args.badge:
        Path(args.badge).write_text(grading.badge_svg(report), encoding="utf-8")

    if args.json:
        answer = report.to_dict()
        if note:
            answer["note"] = note
        print(_json.dumps(answer, indent=2))
        return 0

    print(f"Agent Trust grade for {report.domain}: {report.grade}  ({report.score}/100)")
    if note:
        print(f"  note       : {note}")
    reasons = report.signals.get("reasons") or {}

    def _why(key: str) -> str:
        return f"  ({reasons[key]})" if reasons.get(key) else ""

    if report.signals.get("did"):
        print(f"  identity   : {report.signals['did']}")
    else:
        print(f"  identity   : no{_why('has_did')}")
    if report.signals.get("method"):
        print(f"  key        : {report.signals['method']}")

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
    from vouch.tools.scan import Severity
    from vouch.tools.scan.detector import (
        _outside_to_text,
        _report,
        _scan_tree,
        has_severity_at_or_above,
    )

    outside: List[str] = []
    try:
        findings, unread = _scan_tree(args.path, outside)
    except OSError as e:  # no such path, or a name no path can have
        print(f"vouch scan: {e}", file=sys.stderr)
        return 2

    report, note = _report(findings, unread, args.json)
    # A key typed as the path is hidden in the report as well.
    with _keys_hidden_on_stdout(args.path):
        sys.stdout.write(report)
    # What the answer does not cover goes to the error stream, so --json
    # stays a list of findings. A link out of the scan is named, and does
    # not change the exit status: the folder it leads to is not part of it.
    sys.stderr.write(_outside_to_text(outside) + note)

    threshold = Severity(args.exit_nonzero_on)
    if has_severity_at_or_above(findings, threshold):
        return 1
    # A scan that could not open every file cannot say the rest is clean.
    if unread:
        return 3
    return 0


def _breaker_start(value: Optional[str]) -> Optional[List[str]]:
    """Turn --breaker-start's comma list (or "none") into labels."""
    if value is None:
        return None
    value = value.strip()
    if value.lower() == "none" or value == "":
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def cmd_run(args) -> int:
    """Run a command inside a file-access fence (``vouch run -- <command>``).

    The command can reach its workspace, the system runtime folders, and the
    paths listed on the command line. The kernel refuses everything else,
    including the Vouch Protocol key store.
    """
    from vouch.tools import fence
    from vouch.tools import kernel_enforce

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
        allow_local_services=args.allow_local_services,
    )
    kernel = None
    try:
        if args.grant and not args.grant_issuer and not args.grant_any_issuer:
            print(
                "vouch run: --grant needs --grant-issuer DID, the DID that must have issued "
                "the root grant; for a grant you signed yourself, pass --grant-any-issuer",
                file=sys.stderr,
            )
            return fence.EXIT_LAUNCHER_ERROR
        if args.grant:
            if not args.grant_issuer:
                print(
                    "vouch run: the grant's issuer is not pinned (--grant-any-issuer): "
                    "a grant from anyone is accepted",
                    file=sys.stderr,
                )
            kernel = kernel_enforce.plan_kernel(
                kernel_enforce.load_grant_file(args.grant),
                trusted_issuer=args.grant_issuer,
                check_status=not args.grant_offline,
                breaker_start=_breaker_start(args.breaker_start),
            )
        elif (
            args.audit
            or args.breaker_start is not None
            or args.kernel_optional
            or args.grant_offline
            or args.allow_privileged_agent
            or args.grant_without_landlock
            or args.grant_issuer
            or args.grant_any_issuer
        ):
            print(
                "vouch run: --audit, --breaker-start, --kernel-optional, --grant-offline, "
                "--grant-issuer, --grant-any-issuer, --allow-privileged-agent and "
                "--grant-without-landlock need --grant",
                file=sys.stderr,
            )
            return fence.EXIT_LAUNCHER_ERROR
        if args.plan:
            plan = fence.plan_fence(command, policy)
            out = plan.to_dict()
            if kernel is not None:
                out["kernel"] = kernel.to_dict()
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0
        helper = kernel_enforce.find_helper(args.ebpf_helper) if kernel is not None else None
        return fence.run_fenced(
            command,
            policy,
            allow_unfenced=args.allow_unfenced,
            report_path=args.report,
            kernel=kernel,
            kernel_helper=helper,
            audit_path=args.audit,
            require_kernel=not args.kernel_optional,
            allow_privileged_agent=args.allow_privileged_agent,
            allow_grant_without_landlock=args.grant_without_landlock,
            grant_file=args.grant,
            allow_any_grant_issuer=args.grant_any_issuer,
            notice=lambda message: print(f"vouch run: {message}", file=sys.stderr),
        )
    except kernel_enforce.KernelRefusedError as e:
        print(f"vouch run: the grant was refused: {e}", file=sys.stderr)
        return fence.EXIT_LAUNCHER_ERROR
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
        if str(e).startswith("kernel") or "--allow-local-services" in str(e):
            print(f"vouch run: {e}", file=sys.stderr)
        else:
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


def _add_vitals_arguments(parser: argparse.ArgumentParser) -> None:
    """The flags of `vouch vitals`, defined without importing FastAPI."""
    from vouch.servers.vitals.flags import add_arguments

    add_arguments(parser)


def cmd_keys_convert(args: argparse.Namespace) -> int:
    """`vouch keys convert`: write a Multikey key file from an older key."""
    import getpass

    from vouch.keys import keyfile
    from vouch.keys import (
        IdentityError,
        IdentityLockedError,
        KeyManager,
        _identity_from_data,
        _load_json_text,
        keystore_problem,
        load_identity_file,
        passphrase_from_env,
    )

    def ask(name: str) -> Optional[str]:
        if not sys.stdin.isatty():
            return None
        return getpass.getpass(f"Passphrase for {name}: ") or None

    def keyring_module() -> Any:
        try:
            import keyring
        except ImportError:
            raise keyfile.KeyFileError(
                "the keyring needs the keyring package: pip install keyring"
            ) from None
        return keyring

    locked = False

    def opened(load: Any, name: str) -> Any:
        """An identity, opened with the passphrase when it has one.

        A passphrase in the environment for an identity that has none is
        refused: the identity may have been replaced.
        """
        nonlocal locked
        given = passphrase_from_env()
        try:
            pair = load(given)
        except IdentityLockedError:
            locked = True
            return load(ask(name))
        locked = given is not None  # it opened with a passphrase, so it had one
        return pair

    try:
        if args.from_bridge_keyring:
            pem = keyring_module().get_password(
                keyfile.BRIDGE_KEYRING_SERVICE, keyfile.BRIDGE_KEYRING_ACCOUNT
            )
            if not pem:
                raise keyfile.KeyFileError("the keyring holds no key from the old signing daemon")
            keys = keyfile.from_pem(pem, args.did)
        elif args.from_keyring:
            blob = keyring_module().get_password("vouch-protocol", args.from_keyring)
            if not blob:
                raise keyfile.KeyFileError(f"the keyring holds no identity for {args.from_keyring}")
            old = _load_json_text(blob)
            if not isinstance(old, dict) or old.get("did") != args.from_keyring:
                raise keyfile.KeyFileError(
                    f"the keyring entry for {args.from_keyring} is not an older identity entry"
                )
            pair = _identity_from_data(
                {
                    "id": old["did"],
                    "public_key": old.get("public_key_jwk"),
                    "private_key": old.get("private_key_jwk"),
                },
                old["did"],
                None,
            )
            keys = keyfile.from_key_pair(pair, args.did)
        elif args.from_keystore:
            problem = keystore_problem(args.from_keystore)
            if problem is not None:
                raise keyfile.KeyFileError(problem)
            manager = KeyManager()
            pair = opened(
                lambda p: manager.load_identity(args.from_keystore, p), args.from_keystore
            )
            keys = keyfile.from_key_pair(pair, args.did)
        else:
            pair = opened(lambda p: load_identity_file(args.file, p), args.file)
            keys = keyfile.from_key_pair(pair, args.did)

        try:
            keyfile.save(args.out, keys)
        except FileExistsError:
            raise keyfile.KeyFileError(f"{args.out} already exists; choose a new name") from None
        print(f"Wrote the key file for {keys.did} to {args.out} (readable only by you).")
        if locked:
            print(
                "The new file has no passphrase: anyone who can read it can sign as "
                f"{keys.did}. To keep the key locked away, keep it in the keystore, where "
                "its lock is kept in the OS vault."
            )
        print(f"Start the sidecar with: vouch sidecar --key {args.out}")
    except FileNotFoundError as e:
        print(f"Error: no such key: {e.filename or e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: {e.filename or 'the key'}: {e.strerror or e}", file=sys.stderr)
        return 1
    except (IdentityError, keyfile.KeyFileError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print("The old key is left as it was: delete it once the new one works.")
    return 0


#: `vouch init --help`: where identities are kept, and how to make a second one.
_INIT_EPILOG = """\
Identities are kept in $VOUCH_DIR/keys (default ~/.vouch/keys). Running init
again keeps the did:key identity already there. For a second identity, either
give it a domain (vouch init --domain your.domain), or keep it in its own
folder with VOUCH_DIR, and set the same VOUCH_DIR on every command that signs
as it:

    VOUCH_DIR=~/.vouch-second vouch init
    VOUCH_DIR=~/.vouch-second vouch sign read
"""


def _package_version() -> str:
    """The installed vouch-protocol version."""
    import vouch

    return str(getattr(vouch, "__version__", "unknown"))


_CONSOLE_ERRORS = "vouch-console"

# Emoji and the symbol blocks they live in, plus the joiners and variation
# selectors that build them. On a console that cannot show these, the CLI
# leaves them out: a missing decoration is better than a stray "?".
_EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),  # emoji, pictographs, flags, playing cards
    (0x2600, 0x27BF),  # miscellaneous symbols and dingbats
    (0x2300, 0x23FF),  # technical symbols (hourglass, stopwatch)
    (0x2B00, 0x2BFF),  # stars, arrows and squares used as emoji
    (0xFE00, 0xFE0F),  # variation selectors
    (0xE0020, 0xE007F),  # tag characters (subdivision flags)
)
_EMOJI_SINGLES = frozenset((0x200D, 0x20E3, 0x2122, 0x2139, 0x3030, 0x303D))
_ARROWS = {0x2192: "->", 0x2190: "<-", 0x2194: "<->", 0x21D2: "=>", 0x2191: "^", 0x2193: "v"}


def _is_emoji(char: str) -> bool:
    code = ord(char)
    if code in _EMOJI_SINGLES:
        return True
    return any(low <= code <= high for low, high in _EMOJI_RANGES)


def _console_errors(error: UnicodeError) -> Tuple[str, int]:
    """Encoding error handler for a console that cannot show every character.

    Emoji are left out, along with one space after them so "<emoji> Done"
    prints as "Done". A few arrows become their ASCII spelling. Any other
    character the console cannot show (a name in another script, say) is
    printed as "?", so the reader can see something was there.
    """
    if not isinstance(error, UnicodeEncodeError):
        raise error
    text = error.object
    out = []
    dropped_last = False
    for char in text[error.start : error.end]:
        if _is_emoji(char):
            dropped_last = True
            continue
        dropped_last = False
        out.append(_ARROWS.get(ord(char), "?"))
    end = error.end
    if dropped_last and end < len(text) and text[end] == " ":
        before = error.start - 1
        if not out and (before < 0 or text[before].isspace()):
            end += 1
    return "".join(out), end


codecs.register_error(_CONSOLE_ERRORS, _console_errors)


def _console_safe_output() -> None:
    """Let the CLI print on a console that cannot show every character.

    A Windows console often uses a legacy code page (cp1252 and the like)
    that has no emoji or many other symbols; printing one would stop the
    command with UnicodeEncodeError. On such a stream the CLI leaves emoji
    out instead (see ``_console_errors``). A UTF-8 stream is left as it is,
    so a console that can show emoji, like Windows Terminal, still does.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (
            (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        )
        reconfigure = getattr(stream, "reconfigure", None)
        if encoding == "utf8" or reconfigure is None:
            continue
        try:
            reconfigure(errors=_CONSOLE_ERRORS)
        except (ValueError, OSError):
            continue


def main(argv: "list[str] | None" = None) -> int:
    """Main entry point for the CLI.

    ``argv`` defaults to ``sys.argv[1:]`` when None, and may be passed
    explicitly (e.g. from tests) to drive the CLI without touching the process
    arguments. Every private key written to the error stream is shown as
    ``[hidden]``.

    When a command fails, one more line follows its error on stderr: "What to
    do: " and one or two plain sentences on what to do next (see
    :mod:`vouch.cli._help_line`). The exit code stays as it was.
    """
    from vouch.cli import _help_line

    return _help_line.run(_main, argv)


def _main(argv: "list[str] | None" = None) -> int:
    """The commands themselves; :func:`main` adds the help line."""
    from vouch.tools.scan.finders import keys_hidden_on_stderr

    _console_safe_output()
    # A bare key typed as an argument, or put in a setting, is hidden too.
    typed = list(sys.argv[1:] if argv is None else argv)
    typed += [os.environ.get(name, "") for name in _TYPED_SETTINGS]
    with keys_hidden_on_stderr(typed):
        return _run_command(argv)


#: The settings whose values a message may repeat, such as a DID or a path.
_TYPED_SETTINGS = ("VOUCH_DID", "VOUCH_KEY", "VOUCH_GRANT", "VOUCH_POLICY", "VOUCH_DIR")

# The shape of a DID, and the first letters of a private Multikey, after
# which a DID holds a key. The Go sidecar has the same two rules.
_DID_SHAPE = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%/#-]{1,512}")
_PRIVATE_KEY_START = re.compile(r"(?:^|[^A-Za-z0-9])(?:z3u2|zHF[TU]|unS[YZab])")


def _given_did(value: str) -> str:
    """A DID someone gave, as a message shows it. A value not shaped like a
    DID, such as a key pasted in the wrong place, is not repeated."""
    if _DID_SHAPE.fullmatch(value) and not _PRIVATE_KEY_START.search(value):
        return value
    return "the value given (not a DID)"


def _run_command(argv: "list[str] | None") -> int:
    """Read the command line and run the command it names."""
    parser = argparse.ArgumentParser(
        prog="vouch", description="Vouch Protocol CLI - Identity & Reputation for AI Agents"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    parser.add_argument(
        "--version",
        action="version",
        version=f"vouch-protocol {_package_version()}",
        help="Print the installed vouch-protocol version and exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init command
    p_init = subparsers.add_parser(
        "init",
        help="Generate a new agent identity (a did:key, or a did:web with --domain)",
        epilog=_INIT_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_init.add_argument(
        "--domain",
        help=(
            "Make a did:web identity for this domain (its DID document is then hosted at "
            "https://<domain>/.well-known/did.json). Without it the identity is a did:key, "
            "which needs nothing hosted"
        ),
    )
    p_init.add_argument(
        "--webvh",
        metavar="DOMAIN",
        help=(
            "Make a did:webvh identity hosted on DOMAIN (yourdomain.com, yourdomain.com:8443 or "
            "yourdomain.com/a/path); `vouch did-log` writes the log to host"
        ),
    )
    p_init.add_argument(
        "--env",
        action="store_true",
        help=(
            "Print your saved identity's DID and key as environment variables (creating and "
            "saving the identity first if there is none)"
        ),
    )
    p_init.add_argument(
        "--add-post-quantum-key",
        dest="add_post_quantum_key",
        action="store_true",
        help=(
            "Add the post-quantum key to the identity already saved for --domain (or --did, "
            "or the only saved identity), and nothing else"
        ),
    )
    p_init.add_argument(
        "--slh-dsa",
        dest="slh_dsa",
        action="store_true",
        help=(
            "With --add-post-quantum-key: also add an SLH-DSA key (SLH-DSA-SHA2-128s, the "
            "hash-based signature of FIPS 205) in the #key-3 slot, next to the ML-DSA key. "
            "Post-quantum credentials then carry a third proof, about 10 KB larger"
        ),
    )
    p_init.add_argument(
        "--post-quantum-suite",
        dest="post_quantum_suite",
        default="mldsa44-jcs-2024",
        metavar="SUITE",
        help=(
            "The level of the new identity's ML-DSA key: mldsa44-jcs-2024 (ML-DSA-44, the "
            "default) or mldsa65-jcs-2024 (ML-DSA-65). Also for --add-post-quantum-key"
        ),
    )
    p_init.add_argument(
        "--did",
        help=(
            "With --add-post-quantum-key: the saved identity to add the key to. With --env: "
            "the saved identity to print. With --replace-old-identity: the identity to make "
            "again. Any DID method"
        ),
    )
    p_init.add_argument(
        "--replace-old-identity",
        dest="replace_old_identity",
        action="store_true",
        help=(
            "Make again an identity saved by a Vouch Protocol version before 5.0, which this "
            "version cannot use. Its file is kept, renamed with .before-5.0 added. A did:key "
            "gets a new DID; a did:web (--domain or --did) keeps its DID with new keys"
        ),
    )
    p_init.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help=(
            "Non-interactive: ask no questions. The key's lock is kept in the OS vault, else "
            "the key is encrypted with VOUCH_KEY_PASSPHRASE. With neither, a person at a "
            "terminal is asked for a passphrase; a script saves nothing"
        ),
    )
    p_init.add_argument(
        "--no-passphrase",
        action="store_true",
        help=(
            "Save the key with no lock at all (plain text, readable only by you). Without "
            "this flag, the key's lock is kept in the OS vault (macOS Keychain, Windows DPAPI, "
            "Linux systemd-creds or Secret Service), else a passphrase locks it"
        ),
    )

    # whoami: the DID the CLI signs as
    p_whoami = subparsers.add_parser(
        "whoami", help="Print the DID of your saved identity, on one line"
    )
    p_whoami.add_argument(
        "--did",
        help="The saved identity to print, which must be saved "
        "(default: VOUCH_DID, or the only saved identity)",
    )
    whoami_keys = p_whoami.add_mutually_exclusive_group()
    whoami_keys.add_argument(
        "--keys",
        action="store_true",
        help="Print one line with the DID and its post-quantum public keys, to send to whoever "
        "gives this identity permission or trusts it: vouch whoami --keys > agent.txt",
    )
    whoami_keys.add_argument(
        "--mldsa-key",
        action="store_true",
        help="Print the identity's ML-DSA public key alone",
    )

    # unsigned: what a signed call does when it cannot be signed
    p_unsigned = subparsers.add_parser(
        "unsigned",
        help=(
            "Show what a signed call does when it cannot be signed on this computer: refuse it "
            "(the default) or run it unsigned. Only the admin account can change it"
        ),
    )
    p_unsigned.add_argument(
        "choice",
        nargs="?",
        choices=["run", "refuse"],
        help=(
            "run: print the one line that lets such calls run unsigned, with a warning, to run "
            "with sudo; refuse: print the line that refuses them again. Without it, print the "
            "current choice and where it is kept"
        ),
    )

    # did-document: the DID document a did:web identity hosts
    p_did_doc = subparsers.add_parser(
        "did-document",
        help="Print the DID document to host for your did:web identity",
    )
    p_did_doc.add_argument(
        "--did", help="The saved identity (default: VOUCH_DID, or the only saved identity)"
    )
    p_did_doc.add_argument(
        "--post-quantum",
        dest="post_quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "List the post-quantum key as #key-2 (the default). Verifiers then require a "
            "post-quantum proof on everything the DID signs. --no-post-quantum leaves it out, "
            "and then verifiers need requirePostQuantum false for its credentials"
        ),
    )
    p_did_doc.add_argument("--out", metavar="FILE", help="Write to FILE instead of printing")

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
    p_sign.add_argument("--key", help=_KEY_OPTION_HELP)
    p_sign.add_argument("--did", help="Agent DID")
    p_sign.add_argument(
        "--valid-for",
        dest="valid_for",
        metavar="DURATION",
        help="How long the credential stays valid, for example 30s, 10m or 2h (default: 5m)",
    )
    p_sign.add_argument(
        "--header", action="store_true", help="Output with Vouch-Credential header prefix"
    )
    _add_post_quantum_option(p_sign, "credential")
    _add_parent_options(
        p_sign,
        "Sign under a grant: a grant file, or a grant chain file (a JSON list, root first). "
        "When the intent names a delegatee, the output is the grant chain to hand them",
    )

    # delegate command
    p_delegate = subparsers.add_parser(
        "delegate", help="Grant another agent's DID part of what you may do"
    )
    p_delegate.add_argument(
        "--to",
        required=True,
        metavar="AGENT",
        help="Who gets the grant: the .txt file the agent made with vouch whoami --keys, the line "
        "in it, or a DID. The line names the agent's post-quantum key, so a server needs to know "
        "yours alone",
    )
    p_delegate.add_argument(
        "--action", required=True, help="The action, or a comma-separated list of actions"
    )
    p_delegate.add_argument(
        "--resource",
        required=True,
        help="The resource the grant covers, and anything under it at a / (reports covers"
        " reports/q3). It is a plain prefix, not a pattern",
    )
    p_delegate.add_argument("--target", help="The target (optional for a grant)")
    _add_parent_options(
        p_delegate,
        "Pass on part of a grant you hold: your grant file, or your grant chain file. "
        "The output is then the grant chain to hand the delegatee",
    )
    p_delegate.add_argument(
        "--valid-for",
        dest="valid_for",
        metavar="DURATION",
        help="How long the grant stays valid, for example 30m, 8h or 30d (default: 1h)",
    )
    p_delegate.add_argument(
        "--max-spend",
        type=_spend_cap,
        metavar="AMOUNT",
        help="The most one action under the grant may spend. The agent then states what each "
        "action spends",
    )
    p_delegate.add_argument(
        "--status-list",
        dest="status_list",
        metavar="URL",
        help="Where you will publish your list of revoked grants (https). Every server reads it, "
        "so `vouch revoke` can stop this grant everywhere",
    )
    p_delegate.add_argument(
        "--new-list",
        action="store_true",
        help="There is no list at that address yet (for when your website does not answer)",
    )
    p_delegate.add_argument("--out", metavar="FILE", help="Write to FILE instead of printing")
    _add_post_quantum_option(p_delegate, "grant")
    p_delegate.add_argument("--key", help=_KEY_OPTION_HELP)
    p_delegate.add_argument("--did", help="Your DID")

    # bind command
    p_bind = subparsers.add_parser(
        "bind", help="Say which workspace your agent runs in, for a server that checks it"
    )
    p_bind.add_argument(
        "certificate",
        metavar="CERTIFICATE",
        help="The workspace's certificate (a PEM file), or its name (spiffe://example.org/alice)",
    )
    p_bind.add_argument(
        "--out",
        metavar="FILE",
        default="bindings.json",
        help="The file to add it to (default: bindings.json). An older one for the same agent "
        "and workspace is replaced",
    )
    p_bind.add_argument(
        "--valid-for",
        dest="valid_for",
        metavar="DURATION",
        help="How long it holds, for example 8h or 30d, the most (default: 1d)",
    )
    p_bind.add_argument("--key", help=_KEY_OPTION_HELP)
    p_bind.add_argument("--did", help="Your DID")
    _add_post_quantum_option(p_bind, "binding")

    # verify command
    p_verify = subparsers.add_parser("verify", help="Verify a Vouch Protocol credential")
    p_verify.add_argument(
        "token",
        help="The credential, grant or grant chain: a file such as credential.json, or JSON",
    )
    p_verify.add_argument(
        "--key", help="Public key (Multikey or JWK JSON) for signature verification"
    )
    p_verify.add_argument(
        "--trust",
        action="append",
        metavar="DID_OR_DOMAIN",
        help=(
            "A trusted starting point for a delegation chain (repeatable): a DID, a domain, or "
            "the keys file that vouch whoami --keys > agent.txt makes, which gives a did:key's "
            "ML-DSA key too. Without it, the ones your policy trusts are used: --policy, "
            "VOUCH_POLICY, ./vouch-policy.json, else $VOUCH_DIR/policy.json (which 'vouch trust' "
            "writes)"
        ),
    )
    p_verify.add_argument(
        "--policy",
        metavar="FILE",
        help=(
            "The policy file to use: whom it trusts, the keys it pins, the proofs it requires, "
            "whom it stopped, its rules for a call, and where it lets a look-up go"
        ),
    )
    p_verify.add_argument(
        "--did-log",
        action="append",
        metavar="FILE",
        help=(
            "A did:webvh log file (did.jsonl) to read instead of fetching it, for example "
            "before it is hosted (repeatable). The log is still checked"
        ),
    )
    p_verify.add_argument(
        "--mldsa-key",
        action="append",
        metavar="DID=KEY",
        help=(
            "A signer's ML-DSA public key, to check its post-quantum proof with (repeatable): "
            "DID=KEY, or the keys file that vouch whoami --keys > agent.txt makes. A did:key "
            "names its Ed25519 key alone, so pin the other one here"
        ),
    )
    p_verify.add_argument("--json", action="store_true", help="Output as JSON")

    # history: one agent's timeline from local sources
    # audit: work with an audit trail
    p_audit = subparsers.add_parser("audit", help="Work with an audit trail")
    audit_subparsers = p_audit.add_subparsers(dest="audit_command")
    p_audit_export = audit_subparsers.add_parser(
        "export",
        help="Export an audit trail for a data warehouse",
        description="Check an audit trail's hash chain, then write its entries for a data "
        "warehouse. With --format bigquery it writes OUT.ndjson (one row per entry) and "
        "OUT.schema.json, ready for: bq load --source_format=NEWLINE_DELIMITED_JSON "
        "DATASET.TABLE OUT.ndjson OUT.schema.json. A trail whose chain is broken is refused "
        "and nothing is written.",
    )
    p_audit_export.add_argument("trail", help="The audit trail file (JSONL)")
    p_audit_export.add_argument(
        "--format", required=True, choices=["bigquery"], help="The warehouse to export for"
    )
    p_audit_export.add_argument(
        "--out",
        default="vouch-actions",
        metavar="NAME",
        help="The files to write: NAME.ndjson and NAME.schema.json (default: vouch-actions)",
    )

    p_history = subparsers.add_parser(
        "history",
        help="Show one agent's history from local records, each one checked",
        description="Merge everything kept locally about one agent DID into one timeline: "
        "the audit trail, the flight recorder, transparency log receipts, delegation grants "
        "it issued or received, and a heartbeat vitals service's revocations, sessions and "
        "equivocation proofs, plus live passes. Each record is checked (signature, hash "
        "chain under a signed head, or inclusion proof) and anything that fails is marked FAILED. "
        "A record is verified only against a key you give (--key, --audit-head-key) or the "
        "agent's own did:key. History cannot tell that a post-quantum proof was expected "
        "unless you give the signer's ML-DSA key (--key DID=mldsa:MULTIKEY): without it, "
        "a post-quantum proof set is shown unverifiable, and one cut down to its Ed25519 "
        "proof reads as a plain signed record. With it, the proof set is checked whole and a "
        "grant, log entry or session opening from that signer with no post-quantum proof is "
        "FAILED. With no source "
        "named it reads the audit trail a guard writes here by default (vouch-audit.jsonl "
        "next to the policy file, or in this folder), ~/.vouch/logs/flight_recorder.log and "
        "the default vitals service data directory when they exist. Exit status 1 when any "
        "record failed its check.",
    )
    p_history.add_argument("did", help="The agent's DID")
    p_history.add_argument(
        "--audit-trail", action="append", metavar="FILE", help="An audit trail (JSONL); repeatable"
    )
    p_history.add_argument(
        "--audit-head",
        action="append",
        metavar="FILE",
        help="A signed head of an audit trail (JSON); the n-th goes with the n-th --audit-trail. "
        "Without one, audit entries are shown unverifiable: a hash chain alone does not say "
        "who wrote it",
    )
    p_history.add_argument(
        "--audit-head-key",
        metavar="KEY",
        help="The public key (Multikey or JWK) the audit heads are checked with. A "
        "head has two signatures, so give the signer's ML-DSA key too: "
        "--key DID=mldsa:MULTIKEY",
    )
    p_history.add_argument(
        "--require-post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Count an audit head or a log head only when it carries both signatures (on by "
        "default); use --no-require-post-quantum for heads made with an older version, which have one",
    )
    p_history.add_argument(
        "--audit-head-signer",
        action="append",
        metavar="DID",
        help="A DID you trust to sign audit heads, its key given with --key; repeatable. "
        "A head the agent signed itself never counts",
    )
    p_history.add_argument(
        "--flight-recorder",
        action="append",
        metavar="FILE",
        help="A flight recorder log; repeatable",
    )
    p_history.add_argument(
        "--transparency",
        action="append",
        metavar="FILE",
        help="Transparency log receipts ({entry, index, proof, sth} per line or in a list); repeatable",
    )
    p_history.add_argument(
        "--grants",
        action="append",
        metavar="PATH",
        help="A grant file or a folder of them; repeatable",
    )
    p_history.add_argument(
        "--vitals-dir",
        action="append",
        metavar="DIR",
        help="A heartbeat vitals service data directory; repeatable",
    )
    p_history.add_argument(
        "--live-passes",
        action="append",
        metavar="PATH",
        help="A live pass file or folder; repeatable",
    )
    p_history.add_argument(
        "--key",
        action="append",
        metavar="DID=KEY",
        help="The public key (Multikey or JWK) of a signer that is not a did:key; repeatable. "
        "DID=mldsa:MULTIKEY gives a signer's ML-DSA key (from its DID document), so its "
        "post-quantum proofs are checked and its records without one fail",
    )
    p_history.add_argument("--log-key", metavar="KEY", help="The transparency log's public key")
    p_history.add_argument("--json", action="store_true", help="Output as JSON")

    # trust / untrust: the saved trusted roots
    p_trust = subparsers.add_parser(
        "trust", help="Trust a starting point for delegation chains, or list the trusted ones"
    )
    p_trust.add_argument(
        "root",
        nargs="?",
        help="A domain (yourcompany.com means did:web:yourcompany.com), a DID, or for a did:key "
        "the .txt file its owner made with vouch whoami --keys",
    )
    p_trust.add_argument(
        "--mldsa-key",
        action="append",
        metavar="DID=KEY",
        help=(
            "Pin the post-quantum key of a did:key that is not a root (repeatable): the line "
            "that vouch whoami --keys prints for it, or a .txt file with it. A grant that names "
            "the key needs no pin"
        ),
    )
    p_untrust = subparsers.add_parser("untrust", help="Stop trusting a delegation starting point")
    p_untrust.add_argument("root", help="The DID, domain or .txt file to remove")
    for p_roots in (p_trust, p_untrust):
        p_roots.add_argument(
            "--policy",
            metavar="FILE",
            help="Change this policy file (default: the one used in this folder, that is "
            "VOUCH_POLICY, else ./vouch-policy.json, else your own $VOUCH_DIR/policy.json)",
        )
        p_roots.add_argument(
            "--yes",
            action="store_true",
            help="Go ahead when the change also concerns others the policy names",
        )

    # revoke: refuse an agent or a grant at this server
    p_revoke = subparsers.add_parser(
        "revoke", help="Stop an agent, or one grant, at this server, or list what is stopped"
    )
    p_revoke.add_argument(
        "what",
        nargs="?",
        help="The agent's DID, the file its grant is in, a job card file or a job's id (st_..., "
        "as vouch job prints it), or a job's stop file (a card file writes one for devices that "
        "count on their own). With nothing, show the list",
    )
    p_revoke.add_argument(
        "--vitals",
        metavar="URL",
        help="With a job card file: also stop the job at the vitals service that counts it for "
        "its servers (vouch vitals --counter)",
    )
    p_revoke.add_argument(
        "--vitals-did",
        metavar="DID=KEY",
        help="With --vitals: the vitals service's did:key and its ML-DSA key, as `vouch vitals` "
        'prints them ("keys") when it starts. Its answers must be signed with both',
    )
    p_revoke.add_argument(
        "--no-require-post-quantum",
        dest="require_post_quantum",
        action="store_false",
        help="With --vitals: take the vitals service's answers on one signature, for a service on "
        "an older version. Every answer needs two by default",
    )
    p_revoke.add_argument("--undo", action="store_true", help="Take it off the list again")
    p_revoke.add_argument(
        "--list",
        metavar="FILE",
        nargs="?",
        const="",
        help="Keep this server's list in FILE, for example one that several servers share",
    )
    p_revoke.add_argument(
        "--new-list",
        action="store_true",
        help="Make the list when there never was one: the list --list names, else the policy's",
    )
    p_revoke.add_argument(
        "--refresh",
        action="store_true",
        help="Sign the lists you publish again (`vouch delegate --status-list`). Servers take a "
        "list for 30 days",
    )
    p_revoke.add_argument(
        "--policy",
        metavar="FILE",
        help="The server's policy file (default: VOUCH_POLICY, else ./vouch-policy.json)",
    )

    # policy: check or start a vouch-policy.json
    p_policy = subparsers.add_parser("policy", help="Check a policy file, or write a starter one")
    policy_subparsers = p_policy.add_subparsers(dest="policy_command")
    p_policy_check = policy_subparsers.add_parser(
        "check", help="Load a policy and print every problem, or one line when it loads"
    )
    p_policy_check.add_argument(
        "file",
        nargs="?",
        help="The policy file (default: VOUCH_POLICY, ./vouch-policy.json, $VOUCH_DIR/policy.json)",
    )
    p_policy_check.add_argument(
        "--show", action="store_true", help="Also print the policy as it was read, as JSON"
    )
    p_policy_init = policy_subparsers.add_parser(
        "init", help="Write a vouch-policy.json, ready to use when you name a --root"
    )
    # Its usage line, for the mistakes argparse cannot see (--signer without --action).
    p_policy_init.set_defaults(policy_init_usage=p_policy_init.format_usage)
    p_policy_init.add_argument(
        "file", nargs="?", help="Where to write it (default: vouch-policy.json)"
    )
    p_policy_init.add_argument(
        "--root",
        action="append",
        metavar="ROOT",
        help="Whose grants count: a domain (yourcompany.com means did:web:yourcompany.com), a "
        "DID, or for a did:key the .txt file its owner made with vouch whoami --keys; "
        "repeatable. Enough on its own: callers may then do what their grant allows",
    )
    p_policy_init.add_argument(
        "--action",
        action="append",
        help="Allow only this action, or a comma-separated list of actions; repeatable",
    )
    p_policy_init.add_argument(
        "--resource",
        action="append",
        help="Allow only this resource and anything under it at a / (reports covers "
        "reports/q3), or a pattern with * and **; repeatable",
    )
    p_policy_init.add_argument(
        "--except",
        dest="excepts",
        action="append",
        metavar="PATTERN",
        help="Leave this part out of the --resource that holds it, for the actions --action "
        "names (every action without --action), whatever any other rule allows for them. "
        "It covers what it names and everything under it (reports/private covers "
        "reports/private/q3); repeatable",
    )
    p_policy_init.add_argument(
        "--signer",
        action="store_true",
        help="Say what this machine's own identity (vouch whoami) may sign, for vouch sidecar "
        "and vouch mcp-signer. Needs --action. Run it again to allow more",
    )
    p_policy_init.add_argument(
        "--did",
        help="With --signer: the DID the rule is for (default: the one vouch whoami prints)",
    )
    p_policy_init.add_argument(
        "--target", help="The service name callers sign for (an MCP server has its own name)"
    )
    p_policy_init.add_argument("--force", action="store_true", help="Replace an existing file")

    # git subcommand group
    p_git = subparsers.add_parser("git", help="Git workflow commands")
    git_subparsers = p_git.add_subparsers(dest="git_command", help="Git commands")

    # git init
    p_git_init = git_subparsers.add_parser(
        "init", help="Configure SSH signing and Vouch Protocol branding for git"
    )
    p_git_init.add_argument(
        "--no-trailer", action="store_true", help="Skip commit trailer hook installation"
    )
    p_git_init.add_argument(
        "--no-badge", action="store_true", help="Skip README badge injection prompt"
    )

    # git status
    git_subparsers.add_parser("status", help="Show the current Vouch Protocol git configuration")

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
        "sign", help="Sign an image with Vouch Protocol (simple, no certificates needed)"
    )
    p_media_sign.add_argument("image", help="Path to image file to sign")
    p_media_sign.add_argument("-o", "--output", help="Output path for signed image")
    p_media_sign.add_argument("-n", "--name", help="Display name for signer")
    p_media_sign.add_argument("-e", "--email", help="Email address for signer")
    p_media_sign.add_argument("--did", help="DID for signer identity")
    p_media_sign.add_argument("--key", help=_KEY_OPTION_HELP)
    p_media_sign.add_argument("--title", help="Title for the image")
    p_media_sign.add_argument(
        "--pro",
        action="store_true",
        help="Set the credential's type label to PRO (FREE otherwise); a plain marker",
    )
    _add_post_quantum_option(p_media_sign, "record")
    p_media_sign.add_argument(
        "--c2pa", action="store_true", help="Use C2PA industry standard (requires certificates)"
    )
    p_media_sign.add_argument(
        "--save-test-ca",
        metavar="FILE",
        help="With --c2pa: write the throwaway test CA certificate to FILE, for local "
        "verification with --trust-anchors",
    )

    # media serve (handed to vouch.servers.media.server before parsing)
    media_subparsers.add_parser(
        "serve",
        help="Run the media server (C2PA image and audio signing over HTTP). "
        "`vouch media serve --help` lists its flags",
        add_help=False,
    )

    # media verify
    p_media_verify = media_subparsers.add_parser(
        "verify", help="Verify an image's Vouch Protocol signature"
    )
    p_media_verify.add_argument("image", help="Path to image file to verify")
    p_media_verify.add_argument("--json", action="store_true", help="Output as JSON")
    p_media_verify.add_argument(
        "--c2pa",
        action="store_true",
        help="Verify the C2PA manifest instead of the Vouch Protocol signature",
    )
    p_media_verify.add_argument(
        "--trust-anchors",
        metavar="FILE",
        help="With --c2pa: PEM file of CA certificates to trust, such as the test CA from "
        "'vouch media sign --c2pa --save-test-ca' (local testing only)",
    )
    p_media_verify.add_argument(
        "--mldsa-key",
        action="append",
        metavar="DID=KEY",
        help=(
            "The signer's ML-DSA public key, to check the second signature with (repeatable). A "
            "did:key names its Ed25519 key alone: the signer prints the other one with vouch "
            "whoami --mldsa-key. An identity saved here needs no key given"
        ),
    )
    p_media_verify.add_argument(
        "--require-post-quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Native records only: ask for both signatures (on by default). Use "
        "--no-require-post-quantum for a record made with an older version, which has one",
    )
    p_media_verify.add_argument(
        "--min-version",
        choices=["3.0", "3.1", "3.2"],
        help="Native records only: the oldest record format to accept. 3.2 accepts only "
        "records that cover the whole file (older formats verify with a warning by default)",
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
        help=(
            "Non-interactive: ask no questions. The key's lock is kept in the OS vault, else "
            "the key is encrypted with VOUCH_KEY_PASSPHRASE. With neither, a person at a "
            "terminal is asked for a passphrase; a script saves nothing"
        ),
    )
    p_root_init.add_argument(
        "--no-passphrase",
        action="store_true",
        help=(
            "Save the key with no lock at all (plain text, readable only by you). Without "
            "this flag, the key's lock is kept in the OS vault (macOS Keychain, Windows DPAPI, "
            "Linux systemd-creds or Secret Service), else a passphrase locks it"
        ),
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
        help="DID of the recognized issuer to sign with (default: the only saved identity)",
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
    p_root_verify.add_argument(
        "--mldsa-key",
        action="append",
        metavar="DID=KEY",
        help=(
            "A signer's ML-DSA public key, to check its post-quantum proof with (repeatable): "
            "the root's, the issuer's and the agent's. A did:key names its Ed25519 key alone. "
            "Each signer prints it with vouch whoami --mldsa-key"
        ),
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
        help=(
            "Non-interactive: ask no questions. A generated agent key's lock is kept in the "
            "OS vault, else it is encrypted with VOUCH_KEY_PASSPHRASE. With neither, a person "
            "at a terminal is asked for a passphrase; a script saves nothing"
        ),
    )
    p_agent_enroll.add_argument(
        "--no-passphrase",
        action="store_true",
        help=(
            "Save a generated agent key with no lock at all (plain text, readable only by "
            "you). Without this flag, its lock is kept in the OS vault, else a passphrase "
            "locks it"
        ),
    )

    # agent verify
    p_agent_verify = agent_subparsers.add_parser(
        "verify",
        help="Verify a portable identity bundle against a pinned root DID",
    )
    p_agent_verify.add_argument("--bundle", required=True, help="Path to the identity bundle JSON")
    p_agent_verify.add_argument(
        "--policy", metavar="FILE", help="The policy file to read trust.roots from"
    )
    p_agent_verify.add_argument(
        "--root",
        help="The root DID the verifier pins (default: trust.roots of the policy)",
    )
    p_agent_verify.add_argument(
        "--action-required",
        dest="action_required",
        default="issueAgentIdentity",
        help="Action the issuer must be recognized for (default: issueAgentIdentity)",
    )
    p_agent_verify.add_argument(
        "--mldsa-key",
        action="append",
        metavar="DID=KEY",
        help=(
            "A signer's ML-DSA public key, to check its post-quantum proof with (repeatable): "
            "the root's, the issuer's and the agent's. A did:key names its Ed25519 key alone. "
            "Each signer prints it with vouch whoami --mldsa-key"
        ),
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
        help=(
            "Exit with status 1 when any finding is at or above this severity (default: critical). "
            "Exit with status 3 when no such finding was made but a file or folder could not "
            "be read"
        ),
    )

    from vouch.profiles.media import attribution_cli

    p_attr = attribution_cli.register(subparsers)

    p_trifecta = subparsers.add_parser(
        "trifecta",
        help="Check an agent's capability set for the lethal trifecta (PAD Phase 3)",
    )
    p_trifecta.add_argument(
        "path",
        nargs="?",
        help="Path to a Vouch Protocol credential JSON file to analyze",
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

    from vouch.cli._job import add_parser as _add_job_parser

    _add_job_parser(subparsers)

    p_connect = subparsers.add_parser(
        "connect",
        help="Sign an AI assistant's calls to a protected MCP server (vouch connect URL)",
        description=(
            "Stand between an AI assistant (Codex, Claude Code, any MCP client) and a protected MCP "
            "server (such as one for your files or GitHub), and sign each tool call on the way. In a terminal it connects, shows what "
            "each tool's calls are signed for, saves that, and prints the line that adds it to "
            "your AI assistant. With VOUCH_GRANT set, it signs under that grant. Alone, it lists the "
            "saved connections."
        ),
    )
    p_connect.add_argument(
        "server",
        nargs="*",
        metavar="SERVER",
        help=(
            "The server's address (https://tools.example.org/mcp), the name of a saved "
            "connection, or, after --, the program that is the server (-- python3 server.py)"
        ),
    )
    p_connect.add_argument(
        "--target",
        metavar="NAME",
        help="The server's name, as its owner calls it (default: the one in the grant)",
    )
    p_connect.add_argument(
        "--resource",
        action="append",
        metavar="TOOL=TEMPLATE",
        help=(
            "What to sign a tool's calls for, such as 'read_report=reports/{path}' (default: what "
            "the server says, else the call's arguments)"
        ),
    )
    p_connect.add_argument(
        "--name", metavar="NAME", help="The name to save it under (default: made from the target)"
    )
    p_connect.add_argument(
        "--policy",
        metavar="FILE",
        help="Also sign only what this policy allows (default: the file VOUCH_POLICY names)",
    )
    p_connect.add_argument(
        "--cert", metavar="FILE", help="Your certificate, for a server that asks for one (PEM)"
    )
    p_connect.add_argument("--cert-key", metavar="FILE", help="The key of --cert, when apart")
    p_connect.add_argument(
        "--ca",
        metavar="FILE",
        help="Who may sign the server's certificate (default: whom this computer trusts)",
    )
    p_connect.add_argument(
        "--save",
        action="store_true",
        help="Set it up as in a terminal, from a script too",
    )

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
        "--allow-local-services",
        dest="allow_local_services",
        action="store_true",
        help=(
            "Let the agent reach local services over Unix sockets (session bus, SSH or "
            "GPG agent, Docker) and keep SSH_AUTH_SOCK, DBUS_SESSION_BUS_ADDRESS and "
            "GPG_AGENT_INFO; such services can act outside the fence for it"
        ),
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
        "--grant",
        metavar="FILE",
        help=(
            "Signed grant (or grant chain, root first) whose kernelScope the kernel "
            "enforces on the agent's whole process tree"
        ),
    )
    p_run.add_argument(
        "--grant-issuer",
        dest="grant_issuer",
        metavar="DID",
        help=(
            "The DID that must have issued the root grant; needed with --grant unless "
            "--grant-any-issuer is given"
        ),
    )
    p_run.add_argument(
        "--grant-any-issuer",
        dest="grant_any_issuer",
        action="store_true",
        help=(
            "With --grant, accept a root grant from any issuer and a grant file the agent "
            "could change (for a grant you signed for this run alone); the report says "
            "issuerPinned: false"
        ),
    )
    p_run.add_argument(
        "--audit",
        metavar="FILE",
        help="Write every kernel allow and deny decision as JSON lines (outside the fence)",
    )
    p_run.add_argument(
        "--kernel-optional",
        dest="kernel_optional",
        action="store_true",
        help=(
            "With --grant, run even when the kernel cannot enforce all of the grant "
            "(by default vouch run then refuses to start)"
        ),
    )
    p_run.add_argument(
        "--grant-offline",
        dest="grant_offline",
        action="store_true",
        help="Do not check the grant's revocation status (for a machine with no network)",
    )
    p_run.add_argument(
        "--allow-privileged-agent",
        dest="allow_privileged_agent",
        action="store_true",
        help=(
            "With --grant, run even as administrator or with capabilities; kernel rules "
            "cannot hold back such an agent"
        ),
    )
    p_run.add_argument(
        "--grant-without-landlock",
        dest="grant_without_landlock",
        action="store_true",
        help=(
            "With --grant and --allow-unfenced, run even where Landlock is unavailable; "
            "without the BPF security programs nothing then keeps the agent out of the "
            "user's other processes"
        ),
    )
    p_run.add_argument(
        "--breaker-start",
        dest="breaker_start",
        metavar="LABELS",
        help=(
            "With a grant that labels its entries, what the agent's standard streams "
            "already give it: a comma list of private_data, untrusted_input and "
            "exfiltration, or none (default: worked out from the streams; a socket "
            "counts as untrusted_input and exfiltration, a terminal as nothing)"
        ),
    )
    p_run.add_argument(
        "--ebpf-helper",
        dest="ebpf_helper",
        metavar="CMD",
        help="Command for the vouch-ebpf helper (default: $VOUCH_EBPF_HELPER, then vouch-ebpf on PATH)",
    )
    p_run.add_argument(
        "agent_command",
        nargs=argparse.REMAINDER,
        metavar="-- COMMAND ...",
        help="The command to run, after --",
    )

    # `vouch sidecar ...` is handed to the Go sidecar binary before parsing
    # (see main); this entry only lists it in the help.
    subparsers.add_parser(
        "mcp-signer",
        help="Run the MCP signer server (needs the mcp-signer extra). "
        "`vouch mcp-signer --help` lists its flags",
        add_help=False,
    )
    subparsers.add_parser(
        "sidecar",
        help="Run the signing sidecar (the Go vouch-sidecar binary): it holds the agent's key "
        "and signs what the agent is about to do. `vouch sidecar --help` lists its flags",
        add_help=False,
    )

    p_keys = subparsers.add_parser("keys", help="Key file commands")
    keys_subparsers = p_keys.add_subparsers(dest="keys_command")
    p_keys_convert = keys_subparsers.add_parser(
        "convert",
        help="Convert an older key (a JWK, an identity file, a keystore identity, or the old "
        "signing daemon's keyring key) into a Multikey key file, once",
        description=(
            "Write a Multikey key file (the one key format the sidecar reads) from an older "
            "key. The old key is left as it is: delete it once the new file works."
        ),
    )
    source = p_keys_convert.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "file", nargs="?", help="An older key file: a private Ed25519 JWK or an identity file"
    )
    source.add_argument(
        "--from-keystore", metavar="DID", help="The identity `vouch init` saved for DID"
    )
    source.add_argument(
        "--from-keyring",
        metavar="DID",
        help="The identity an older release saved in the operating system's keyring for DID",
    )
    source.add_argument(
        "--from-bridge-keyring",
        action="store_true",
        help="The key the old signing daemon (vouch-bridge) kept in the keyring",
    )
    p_keys_convert.add_argument(
        "--did", help="The DID the key belongs to (needed for a bare JWK; checked otherwise)"
    )
    p_keys_convert.add_argument(
        "--out", metavar="PATH", required=True, help="Write the key file here (never overwrites)"
    )

    p_vitals = subparsers.add_parser(
        "vitals",
        help="Run a heartbeat vitals service: it checks an agent's signed heartbeats and gives back "
        "short-lived live passes",
        description="Run a heartbeat vitals service: it checks an agent's signed heartbeats and "
        "gives back short-lived live passes. It speaks plain HTTP, so put a TLS proxy in "
        "front of it whenever agents reach it over a network. GET /sessions and GET "
        "/live-passes answer anyone who can reach it. Revocations made with POST /revoke are "
        "kept in --data-dir and survive a restart; each vitals service needs a data directory of "
        "its own, and replicas do not share revocations. A lapsed session or a broken canary "
        "chain stays refused until POST /reset clears it (same credential as /revoke). "
        "To run it as one member of a quorum, list the members in the policy file's "
        "heartbeat.vitalsService.quorumMembers. For a local trial: --dev "
        "--did did:web:localhost (--dev needs --did).",
    )
    _add_vitals_arguments(p_vitals)

    p_onboard = subparsers.add_parser(
        "onboard",
        help="Guided six-step wizard to adopt Vouch Protocol (identity, allow-list, verifier, heartbeat)",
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
    p_onboard.add_argument(
        "--no-passphrase",
        action="store_true",
        help=(
            "Save the new key with no lock at all (plain text, readable only by you). Without "
            "this flag, the key's lock is kept in the OS vault, else a passphrase locks it "
            "(VOUCH_KEY_PASSPHRASE, or typed at the terminal)"
        ),
    )
    p_onboard.add_argument(
        "--post-quantum",
        dest="post_quantum",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Sign with both proofs (the default): did.json lists the post-quantum key "
            "(#key-2) and the sidecar signs with both. --no-post-quantum leaves the key out "
            "and sets signing.hybrid to false"
        ),
    )

    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args and raw_args[0] == "sidecar":
        from vouch.servers.sidecar import launcher

        return launcher.main(raw_args[1:])
    if raw_args and raw_args[0] == "mcp-signer":
        try:
            from vouch.servers import mcp_signer
        except ImportError as e:  # the mcp-signer extra is missing; the message says which
            print(f"vouch mcp-signer: {e}", file=sys.stderr)
            return 2
        mcp_signer.main(raw_args[1:])
        return 0
    if raw_args[:2] == ["media", "serve"]:
        try:
            from vouch.servers.media import server as media_server
        except ImportError as e:  # the media-server extra is missing
            print(f"vouch media serve: {e}", file=sys.stderr)
            return 2
        media_server.main(raw_args[2:])
        return 0

    from vouch.cli import _examples

    _examples.attach(parser)
    job_command = None
    if raw_args and raw_args[0] == "job":
        from vouch.cli._job import split_command

        argv, job_command = split_command(raw_args)
    args, rest = parser.parse_known_args(argv)
    if args.command == "job":
        from vouch.cli._job import take_words

        rest = take_words(args, rest, job_command)
    if rest:
        problem = f"unrecognized arguments: {' '.join(rest)}"
        if args.command == "connect" and "--" not in raw_args:
            problem += (
                ". For a server that is a program, write -- before it: vouch connect -- python3 "
                "server.py"
            )
        parser.error(problem)

    setup_logging(getattr(args, "verbose", False), connect=args.command == "connect")

    # Bare `vouch` at an interactive terminal: offer a short menu instead of a
    # wall of help. Piped/non-TTY runs keep the old behaviour (print help).
    if args.command is None and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            chosen = _guided_start()
        except EOFError:
            # A terminal with nothing to read, such as a container started
            # with -t and no -i: the help, as when nothing is a terminal.
            print()
            parser.print_help()
            return 0
        except KeyboardInterrupt:
            print()
            return 130
        if chosen is None:
            return 0
        args = parser.parse_args(chosen)
        raw_args = list(chosen)
    # What was typed, so a refusal can print the exact command to run again.
    args.argv_given = raw_args

    if args.command == "init":
        return cmd_init(args)
    elif args.command == "did-log":
        return cmd_did_log(args)
    elif args.command == "whoami":
        return cmd_whoami(args)
    elif args.command == "unsigned":
        return cmd_unsigned(args)
    elif args.command == "did-document":
        return cmd_did_document(args)
    elif args.command == "sign":
        return cmd_sign(args)
    elif args.command == "delegate":
        return cmd_delegate(args)
    elif args.command == "bind":
        return cmd_bind(args)
    elif args.command == "verify":
        return cmd_verify(args)
    elif args.command == "history":
        return cmd_history(args)
    elif args.command == "audit":
        return cmd_audit(args)
    elif args.command == "policy":
        if not getattr(args, "policy_command", None):
            p_policy.print_help()
            return 0
        return cmd_policy(args)
    elif args.command == "revoke":
        return cmd_revoke(args)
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
        from vouch.profiles.media import attribution_cli

        return attribution_cli.dispatch(args, p_attr.print_help)
    elif args.command == "grade":
        return cmd_grade(args)
    elif args.command == "job":
        from vouch.cli._job import cmd_job

        return cmd_job(args)
    elif args.command == "connect":
        from vouch.cli._connect import cmd_connect

        return cmd_connect(args)
    elif args.command == "run":
        return cmd_run(args)
    elif args.command == "keys":
        if args.keys_command == "convert":
            return cmd_keys_convert(args)
        p_keys.print_help()
        return 0
    elif args.command == "vitals":
        # Loaded only here: the vitals service needs the [vitals] extra (FastAPI),
        # and every other command must work without it.
        try:
            from vouch.servers.vitals import server as vitals_mod
        except ImportError as e:
            if (e.name or "").split(".")[0] not in ("fastapi", "starlette", "uvicorn"):
                raise
            print(
                'vouch vitals needs the server packages: pip install "vouch-protocol[vitals]"',
                file=sys.stderr,
            )
            return 1

        return vitals_mod.run(args)
    elif args.command == "onboard":
        from vouch.tools import onboard as onboard_mod

        return onboard_mod.cmd_onboard(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
