#!/usr/bin/env python3
"""Re-mint everything the Vouch Protocol root signs, with the offline root key.

The root identity (did:web:vouch-protocol.com) signs three grants, one for each
badge issuer, and the root status list. This script re-signs all four in one
run, from the repository root:

  python scripts/remint_root_grants.py --key-file /path/to/root-key.json

It does five things:

1. Re-mints the contributor, adopter and conformance grants in today's format:
   each one names its badge issuer as the delegatee and gives it "attest" under
   its resource. With --post-quantum each grant carries a proof set (Ed25519
   and ML-DSA-44) instead of the Ed25519 proof alone.
2. Re-signs the root status list (website/public/credentials/status/1.json)
   with a fresh validity window, keeping every revoked bit.
3. Updates the root DID document: #key-2 (the root's ML-DSA-44 key) goes under
   assertionMethod only when --post-quantum signed everything the root signs.
   Otherwise it stays out, because listing it makes every verifier require a
   post-quantum proof on everything the root signs.
4. Checks every new file against the new root DID document, and checks that a
   badge minted under each new grant verifies back to the root, before it
   writes anything. Then it prints the next steps.
5. With --dry-run it does all of this in a temporary folder with a throwaway
   key, so the whole run can be seen end to end without the root key.

The root key comes from the first of these that is given:
  --key-file FILE    an identity file (as `vouch init` saves) or an Ed25519
                     private JWK file
  --identity [DID]   a saved identity in the local keystore (default DID:
                     did:web:vouch-protocol.com)
  VOUCH_KEY  the private JWK, in the environment

A locked identity is opened with VOUCH_KEY_PASSPHRASE, or a prompt. The
ML-DSA-44 secret for --post-quantum comes from --mldsa-secret FILE (base64,
as scripts/mint_delegation.py saves it), VOUCH_MLDSA_SECRET_KEY, or the
identity's own post-quantum key, in that order. --mldsa-secret-out FILE makes
a new one when there is none.

The key must be the one the root DID document lists at #key-1; any other key is
refused before anything is signed. Private keys are never printed or written,
except a new ML-DSA-44 secret to the file you name.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import copy
import getpass
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import verify_root_chain as checks  # noqa: E402
from verify_root_chain import (  # noqa: E402
    GRANTS,
    REPO_ROOT,
    ROOT_DID,
    ROOT_DID_DOCUMENT,
    ROOT_HOST,
    ROOT_KEY_1,
    ROOT_KEY_2,
    STATUS_LIST,
    GrantSpec,
    LocalDocuments,
)

# Grants are an operational authority, so they rotate: ten years, as before.
GRANT_VALID_SECONDS = 10 * 365 * 86400
# The status list lasts 90 days, as the one it replaces did.
STATUS_LIST_DAYS = 90
MLDSA_SECRET_ENV = "VOUCH_MLDSA_SECRET_KEY"
PASSPHRASE_ENV = "VOUCH_KEY_PASSPHRASE"
MULTIKEY_CONTEXT = "https://w3id.org/security/multikey/v1"

DOWNGRADE_WHY = (
    f"{ROOT_KEY_2} stays out of assertionMethod: listing it makes every verifier "
    "require a post-quantum proof on everything the root signs, and this run signed "
    "with Ed25519 only. Run with --post-quantum to sign everything with a proof set "
    "and list it."
)


class RemintError(Exception):
    """A refusal. Nothing has been written when it is raised."""


# ---------------------------------------------------------------------------
# The root key
# ---------------------------------------------------------------------------


@dataclass
class RootKey:
    """The root's Ed25519 private key (as a JWK) and where it came from."""

    private_jwk: str = field(repr=False)
    source: str
    did: Optional[str] = None
    mldsa: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)

    def public_raw(self) -> bytes:
        """The public key, derived from the private half (never read from
        the JWK's own "x", which could name another key)."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        d = json.loads(self.private_jwk)["d"]
        seed = base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))
        return (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )

    def public_x(self) -> str:
        return base64.urlsafe_b64encode(self.public_raw()).rstrip(b"=").decode("ascii")


def _open_identity(opener: Callable[[Optional[str]], Any], label: str) -> Any:
    """Open an identity, asking for its passphrase when it is locked."""
    from vouch.keys import IdentityError, IdentityLockedError

    passphrase = os.environ.get(PASSPHRASE_ENV) or None
    try:
        return opener(passphrase) if passphrase else opener(None)
    except IdentityLockedError:
        try:
            return opener(getpass.getpass(f"Passphrase for {label}: "))
        except IdentityError as e:
            raise RemintError(f"{label} cannot be opened: {e}") from None
    except IdentityError as e:
        raise RemintError(f"{label} cannot be opened: {e}") from None


def _from_keypair(keypair: Any, source: str) -> RootKey:
    from jwcrypto import jwk

    private = jwk.JWK.from_json(keypair.private_key_jwk)
    pair = keypair.mldsa_keypair() if hasattr(keypair, "mldsa_keypair") else None
    return RootKey(
        private_jwk=private.export_private(),
        source=source,
        did=getattr(keypair, "did", None),
        mldsa=pair,
    )


def load_root_key(key_file: Optional[str], identity: Optional[str]) -> RootKey:
    """The root key from --key-file, --identity or VOUCH_KEY.

    Raises:
      RemintError: no key was given, or it cannot be read.
    """
    from jwcrypto import jwk

    if key_file:
        from vouch.keys import load_identity_file

        path = os.path.abspath(os.path.expanduser(key_file))
        if not os.path.exists(path):
            raise RemintError(f"there is no key file at {path}")
        keypair = _open_identity(lambda pw: load_identity_file(path, pw), path)
        return _from_keypair(keypair, f"key file {path}")
    if identity:
        from vouch.keys import KeyManager

        manager = KeyManager()
        try:
            keypair = _open_identity(
                lambda pw: manager.load_identity(identity, pw), f"saved identity {identity}"
            )
        except FileNotFoundError:
            raise RemintError(f"no identity {identity} is saved in the local keystore") from None
        return _from_keypair(keypair, f"saved identity {identity}")
    env_key = os.environ.get("VOUCH_KEY")
    if env_key:
        env_did = os.environ.get("VOUCH_DID")
        if env_did and env_did != ROOT_DID:
            raise RemintError(
                f"VOUCH_DID is {env_did}, but this script signs only as {ROOT_DID}. "
                "Unset VOUCH_DID or point it at the root."
            )
        try:
            private = jwk.JWK.from_json(env_key)
        except Exception:  # noqa: BLE001 - the text is a secret; never echo it
            raise RemintError("VOUCH_KEY is not a JWK") from None
        if private.get("kty") != "OKP" or private.get("crv") != "Ed25519" or not private.get("d"):
            raise RemintError("VOUCH_KEY is not an Ed25519 private key")
        return RootKey(private_jwk=private.export_private(), source="VOUCH_KEY", did=env_did)
    raise RemintError(
        "No root key given. Pass --key-file FILE, or --identity for the saved root "
        "identity, or set VOUCH_KEY."
    )


def check_root_key(key: RootKey, root_document: Dict[str, Any]) -> None:
    """Refuse a key that is not the one the root DID document lists at #key-1.

    Raises:
      RemintError: the key is another key, or the document lists no usable
        #key-1.
    """
    from vouch.did import web as did_web

    try:
        published = did_web.DIDDocument.from_json(root_document).assertion_key(
            ROOT_DID, ROOT_KEY_1, "Ed25519"
        )
    except ValueError as e:
        raise RemintError(f"the root DID document has no usable {ROOT_KEY_1} ({e})") from None
    try:
        given = key.public_raw()
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise RemintError(f"the {key.source} holds no usable Ed25519 private key") from None
    if given != published:
        published_x = base64.urlsafe_b64encode(published).rstrip(b"=").decode("ascii")
        raise RemintError(
            f"this is not the root key. The {key.source} holds public key x={key.public_x()}, "
            f"but the root DID document lists x={published_x} at {ROOT_KEY_1}. Nothing was signed."
        )


def root_signer(key: RootKey, mldsa: Optional[Tuple[bytes, bytes]]) -> Any:
    from vouch import Signer

    return Signer(private_key=key.private_jwk, did=ROOT_DID, mldsa_keypair=mldsa)


# ---------------------------------------------------------------------------
# The root's ML-DSA-44 key (for --post-quantum)
# ---------------------------------------------------------------------------


def _save_secret(path: str, secret: bytes) -> None:
    """Write the secret to a new file only its owner can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(secret).decode("ascii") + "\n")
    os.chmod(path, 0o600)


def _decode_secret(text: str, label: str) -> Tuple[bytes, bytes]:
    from vouch.crypto.mldsa_check import mldsa_public_from_secret

    try:
        secret = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise RemintError(f"{label} is not base64") from None
    public = mldsa_public_from_secret(secret)
    if public is None:
        raise RemintError(f"{label} is not an ML-DSA-44 secret key")
    return public, secret


def load_mldsa(
    key: RootKey, secret_file: Optional[str], secret_out: Optional[str]
) -> Tuple[Tuple[bytes, bytes], str]:
    """((public, secret), where it came from) for a post-quantum run.

    Raises:
      RemintError: there is no ML-DSA-44 secret and no file was named for a
        new one, the one given is not an ML-DSA-44 secret key, or the file
        for a new one already exists.
    """
    if secret_file:
        path = os.path.abspath(os.path.expanduser(secret_file))
        try:
            with open(path, encoding="ascii") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError):
            raise RemintError(f"{path} cannot be read") from None
        return _decode_secret(text, path), f"ML-DSA-44 secret file {path}"
    encoded = os.environ.get(MLDSA_SECRET_ENV)
    if encoded:
        return _decode_secret(encoded, MLDSA_SECRET_ENV), MLDSA_SECRET_ENV
    if key.mldsa is not None:
        return key.mldsa, f"the post-quantum key saved with the {key.source}"
    if secret_out:
        from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

        path = os.path.abspath(os.path.expanduser(secret_out))
        if os.path.exists(path):
            raise RemintError(f"{path} already exists; it is never overwritten")
        public, secret = generate_mldsa_keypair()
        _save_secret(path, secret)
        return (public, secret), f"a new ML-DSA-44 key, its secret saved to {path} (0600)"
    raise RemintError(
        "--post-quantum needs the root's ML-DSA-44 secret: pass --mldsa-secret FILE, set "
        f"{MLDSA_SECRET_ENV}, use an identity that holds a post-quantum key, or name a file "
        "for a new one with --mldsa-secret-out FILE. Nothing was signed."
    )


# An ML-DSA-44 public key written the older way: base58btc ("z") of the
# multicodec 0x1210 (as a varint) and the 1312 key bytes.
_OLD_MLDSA44_PREFIX = b"\x90\x24"
_OLD_MLDSA44_SIZE = len(_OLD_MLDSA44_PREFIX) + 1312


def _old_mldsa_key(value: str) -> Optional[bytes]:
    """The raw key of an ML-DSA-44 key written the older way, in base58btc
    ("z"), or None when ``value`` is not one. Verifiers no longer read that
    form, so a run writes such a key again in base64url ("u")."""
    from vouch.crypto import multikey

    if not value.startswith("z"):
        return None
    try:
        data = multikey.b58decode_exact(value[1:], _OLD_MLDSA44_SIZE)
    except ValueError:
        return None
    if data[: len(_OLD_MLDSA44_PREFIX)] != _OLD_MLDSA44_PREFIX:
        return None
    return data[len(_OLD_MLDSA44_PREFIX) :]


def _mldsa_methods(document: Dict[str, Any]) -> List[Tuple[str, bytes]]:
    """(id, raw key) for every ML-DSA-44 Multikey in the document, in either
    the base64url form or the older base58btc one."""
    from vouch.crypto import multikey

    found: List[Tuple[str, bytes]] = []
    for vm in document.get("verificationMethod") or []:
        if not isinstance(vm, dict) or not isinstance(vm.get("publicKeyMultibase"), str):
            continue
        old = _old_mldsa_key(vm["publicKeyMultibase"])
        try:
            algorithm, raw = (
                ("ML-DSA-44", old) if old else multikey.decode(vm["publicKeyMultibase"])
            )
        except ValueError:
            continue
        if algorithm == "ML-DSA-44":
            vm_id = vm.get("id")
            if isinstance(vm_id, str) and vm_id.startswith("#"):
                vm_id = ROOT_DID + vm_id
            found.append((str(vm_id), raw))
    return found


def updated_did_document(
    document: Dict[str, Any], post_quantum: bool, mldsa_public: Optional[bytes]
) -> Tuple[Dict[str, Any], List[str]]:
    """The root DID document after this run, and what changed and why.

    With ``post_quantum`` the document lists #key-2 (the ML-DSA-44 key the
    run signed with) under verificationMethod and assertionMethod. Without it
    every ML-DSA-44 key comes out of assertionMethod, and stays listed under
    verificationMethod. Everything else is kept as it is.

    Raises:
      RemintError: the document already lists another key at #key-2.
    """
    from vouch.crypto import multikey

    doc = copy.deepcopy(document)
    notes: List[str] = []
    # A key written the older way is written again in base64url, the only
    # form verifiers read now. The key itself stays the same.
    for vm in doc.get("verificationMethod") or []:
        if isinstance(vm, dict) and isinstance(vm.get("publicKeyMultibase"), str):
            old = _old_mldsa_key(vm["publicKeyMultibase"])
            if old is not None:
                vm["publicKeyMultibase"] = multikey.encode_mldsa_public(old)
                notes.append(f"wrote {vm.get('id')} in base64url (u), the form verifiers read")
    assertion = doc.get("assertionMethod")
    assertion = list(assertion) if isinstance(assertion, list) else []
    methods = _mldsa_methods(doc)

    def absolute(ref: Any) -> Any:
        ref_id = ref.get("id") if isinstance(ref, dict) else ref
        return ROOT_DID + ref_id if isinstance(ref_id, str) and ref_id.startswith("#") else ref_id

    if post_quantum:
        if mldsa_public is None:
            raise RemintError("a post-quantum run needs the ML-DSA-44 public key")
        existing = [raw for vm_id, raw in methods if vm_id == ROOT_KEY_2]
        if existing and existing[0] != mldsa_public:
            raise RemintError(
                f"the root DID document already lists another ML-DSA-44 key at {ROOT_KEY_2}. "
                "This secret is not that key. Nothing was signed."
            )
        if not existing:
            vms = doc.get("verificationMethod")
            vms = list(vms) if isinstance(vms, list) else []
            vms.append(
                {
                    "id": ROOT_KEY_2,
                    "type": "Multikey",
                    "controller": ROOT_DID,
                    "publicKeyMultibase": multikey.encode_mldsa_public(mldsa_public),
                }
            )
            doc["verificationMethod"] = vms
            notes.append(f"added {ROOT_KEY_2} (the root's ML-DSA-44 key) to verificationMethod")
        context = doc.get("@context")
        if isinstance(context, list) and MULTIKEY_CONTEXT not in context:
            doc["@context"] = context + [MULTIKEY_CONTEXT]
        if ROOT_KEY_2 not in [absolute(ref) for ref in assertion]:
            assertion.append(ROOT_KEY_2)
            notes.append(
                f"listed {ROOT_KEY_2} under assertionMethod: everything the root signs now "
                "carries a post-quantum proof, so verifiers can require it"
            )
        else:
            notes.append(
                f"{ROOT_KEY_2} is already under assertionMethod, and everything the root "
                "signs carries a post-quantum proof"
            )
        for vm_id, raw in methods:
            if vm_id != ROOT_KEY_2:
                same = "the same key as" if raw == mldsa_public else "a different key from"
                notes.append(
                    f"{vm_id} stays listed under verificationMethod only; it is {same} {ROOT_KEY_2}"
                )
    else:
        pq_ids = {vm_id for vm_id, _ in methods}
        kept = [ref for ref in assertion if absolute(ref) not in pq_ids]
        if len(kept) != len(assertion):
            notes.append(
                "took the ML-DSA-44 key out of assertionMethod, because this run signed with "
                "Ed25519 only"
            )
        assertion = kept
        notes.append(DOWNGRADE_WHY)
    doc["assertionMethod"] = assertion
    return doc, notes


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def mint_grant(signer: Any, spec: GrantSpec, post_quantum: bool, now: datetime) -> Dict[str, Any]:
    """One root grant for ``spec``.

    Raises:
      RemintError: the spec names no delegatee (nobody could sign under it).
    """
    intent = spec.intent()
    if not isinstance(intent.get("delegatee"), str) or not intent["delegatee"]:
        raise RemintError(f"the {spec.name} grant names no delegatee; refusing to sign it")
    sign = signer.sign_post_quantum if post_quantum else signer.sign
    return sign(intent=intent, valid_seconds=GRANT_VALID_SECONDS, valid_from=now)


def verify_existing_status_list(status_list: Any, root_document: Dict[str, Any]) -> List[int]:
    """The revoked indexes of the published status list, once its signature
    checks out against the root DID document it was published with.

    Raises:
      RemintError: it is not the root's list, or its signature does not verify
        (its bits cannot be trusted, so they are not carried over).
    """
    from vouch.status.list import verify_status_list_signature

    if not isinstance(status_list, dict):
        raise RemintError("the published status list is not a JSON object")
    if status_list.get("issuer") != ROOT_DID or status_list.get("id") != checks.STATUS_LIST_URL:
        raise RemintError("the published status list is not the root's list")
    subject = status_list.get("credentialSubject")
    if not isinstance(subject, dict) or subject.get("statusPurpose") != "revocation":
        raise RemintError("the published status list is not a revocation list")
    if not verify_status_list_signature(
        status_list, key_resolver=checks.status_key_resolver(root_document)
    ):
        raise RemintError(
            "the published status list does not verify against the root DID document, "
            "so its revoked bits cannot be trusted. Nothing was signed."
        )
    try:
        return checks.revoked_indexes(status_list)
    except checks.CheckError as e:
        raise RemintError(str(e)) from None


def resign_status_list(
    status_list: Dict[str, Any],
    signer: Any,
    post_quantum: bool,
    now: datetime,
    days: int = STATUS_LIST_DAYS,
    revoke: Sequence[int] = (),
) -> Dict[str, Any]:
    """The status list re-signed with a window from ``now`` for ``days``,
    keeping every bit it had and setting the ``revoke`` indexes.

    The caller checks the old list's signature first
    (:func:`verify_existing_status_list`).

    Raises:
      RemintError: an index is outside the list, or a bit did not survive.
    """
    from vouch.status.list import StatusList, StatusListError

    if days < 1:
        raise RemintError("the status list must last at least one day")
    subject = status_list["credentialSubject"]
    old_bits = set(checks.revoked_indexes(status_list))
    bitstring = StatusList.decode(
        subject["encodedList"],
        status_list_id=status_list["id"],
        status_purpose=subject["statusPurpose"],
    )
    for index in revoke:
        try:
            bitstring.revoke(index)
        except StatusListError as e:
            raise RemintError(f"cannot revoke index {index}: {e}") from None
    signed = signer.sign_status_list(
        bitstring,
        valid_seconds=days * 86400,
        valid_from=now,
        credential_id=status_list["id"],
        post_quantum=post_quantum,
    )
    if set(checks.revoked_indexes(signed)) != old_bits | set(revoke):
        raise RemintError("the re-signed status list lost or gained a bit. Nothing was written.")
    return signed


# ---------------------------------------------------------------------------
# Test badges: one under each new grant, by a throwaway issuer key
# ---------------------------------------------------------------------------


def _load_script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS_DIR, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _issuer_document(did: str, ed_jwk: str, mldsa_public: Optional[bytes]) -> Dict[str, Any]:
    from vouch.crypto import multikey
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _coerce_ed25519_public_key

    raw = raw_public_key(_coerce_ed25519_public_key(ed_jwk))
    methods = [
        {
            "id": did + "#key-1",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey.encode_ed25519_public(raw),
        }
    ]
    if mldsa_public is not None:
        methods.append(
            {
                "id": did + "#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa_public(mldsa_public),
            }
        )
    return {
        "@context": ["https://www.w3.org/ns/did/v1", MULTIKEY_CONTEXT],
        "id": did,
        "verificationMethod": methods,
        "authentication": [did + "#key-1"],
        "assertionMethod": [vm["id"] for vm in methods],
    }


def mint_test_badge(
    spec: GrantSpec, grant: Dict[str, Any], documents: LocalDocuments
) -> Tuple[Dict[str, Any], LocalDocuments]:
    """A badge minted by the real mint script for ``spec`` under ``grant``,
    signed by a throwaway key that stands in for the badge issuer, and the
    documents that answer for that stand-in.

    When the issuer's published DID document lists a post-quantum key for
    assertions, the stand-in does too and the badge carries a proof set, as
    the real one must.
    """
    from vouch import generate_identity
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    issuer = generate_identity()
    published = documents.raw(spec.delegatee)
    from vouch.did import web as did_web

    needs_pq = did_web.DIDDocument.from_json(published).publishes_mldsa_assertion_key(
        spec.delegatee
    )
    pair = generate_mldsa_keypair() if needs_pq else None
    stand_in = documents.with_overrides(
        {spec.delegatee: _issuer_document(spec.delegatee, issuer.public_key_jwk, pair and pair[0])}
    )
    common = {
        "private_key": issuer.private_key_jwk,
        "did": spec.delegatee,
        "parent_credential": grant,
    }
    if spec.name == "contributor":
        badge = _load_script("mint_contributor_credential").mint_credential(
            subject="test-contributor",
            pr_url=spec.resource + "/pull/1",
            pr_number="1",
            repo="vouch-protocol/vouch",
            **common,
        )
    elif spec.name == "adopter":
        badge = _load_script("mint_adopter_credential").mint_credential(
            slug="test-adopter",
            name="Test adopter",
            by="",
            focus="A test integration",
            live_surface="",
            discussion="",
            **common,
        )
    elif spec.name == "conformance":
        badge = _load_script("mint_conformance_credential").mint_credential(
            subject="vouch-protocol/vouch",
            profile="core",
            level="L1",
            commit="0" * 40,
            transcript_hash="",
            mldsa_secret=pair[1] if pair else None,
            mldsa_public=pair[0] if pair else None,
            **common,
        )
    else:  # pragma: no cover - the table above names three issuers
        raise RemintError(f"no mint script for the {spec.name} grant")
    return badge, stand_in


def check_test_badges(
    grants: Dict[str, Dict[str, Any]], documents: LocalDocuments, now: datetime
) -> List[str]:
    """One line per issuer: a badge minted under its new grant verifies back
    to the root.

    Raises:
      RemintError: a badge does not.
    """
    lines = []
    for spec in GRANTS:
        try:
            badge, stand_in = mint_test_badge(spec, grants[spec.path], documents)
        except ValueError as e:
            raise RemintError(f"a {spec.name} badge cannot be minted under the new grant ({e})")
        found = checks.badge_problems(badge, stand_in, now)
        if found:
            raise RemintError(f"a {spec.name} badge under the new grant fails: " + "; ".join(found))
        lines.append(
            f"ok  test {spec.name} badge ({checks.proof_label(badge)}) minted under the new grant "
            f"verifies with trusted root {ROOT_DID}"
        )
    return lines


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


@dataclass
class Plan:
    """What a run will write, checked and ready."""

    files: Dict[str, Any]
    changed: List[str]
    notes: List[str]
    lines: List[str]
    revoked: List[int]
    status_until: str


def _serialize(value: Any) -> str:
    return json.dumps(value, indent=2) + "\n"


def _current_text(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def plan_remint(
    repo: str,
    key: RootKey,
    post_quantum: bool,
    mldsa: Optional[Tuple[bytes, bytes]],
    now: datetime,
    status_days: int = STATUS_LIST_DAYS,
    published_root_document: Optional[Dict[str, Any]] = None,
) -> Plan:
    """Sign and check everything; write nothing.

    ``published_root_document`` is the DID document the published status list
    is checked against (the repository's, unless a dry run says otherwise).

    Raises:
      RemintError: the key is not the root's, a check fails, or a bit would
        not survive.
    """
    documents = LocalDocuments(repo)
    try:
        root_document = documents.raw(ROOT_DID)
        old_list = checks.load_json(os.path.join(repo, STATUS_LIST))
    except checks.CheckError as e:
        raise RemintError(str(e)) from None
    check_root_key(key, root_document)
    if post_quantum and mldsa is None:
        raise RemintError("--post-quantum needs the root's ML-DSA-44 key. Nothing was signed.")

    new_document, notes = updated_did_document(
        root_document, post_quantum, mldsa[0] if mldsa else None
    )
    revoked = verify_existing_status_list(old_list, published_root_document or root_document)

    signer = root_signer(key, mldsa if post_quantum else None)
    grants = {spec.path: mint_grant(signer, spec, post_quantum, now) for spec in GRANTS}
    new_list = resign_status_list(old_list, signer, post_quantum, now, status_days)

    staged = documents.with_overrides({ROOT_DID: new_document})
    report = checks.check_root_files(
        repo,
        now,
        staged,
        grants=[grants[spec.path] for spec in GRANTS],
        status_list=new_list,
    )
    if not report.ok:
        raise RemintError("the new files do not check out: " + "; ".join(report.problems))
    lines = list(report.lines) + check_test_badges(grants, staged, now)

    files: Dict[str, Any] = dict(grants)
    files[STATUS_LIST] = new_list
    files[ROOT_DID_DOCUMENT] = new_document
    changed = [
        path
        for path, value in files.items()
        if _current_text(os.path.join(repo, path)) != _serialize(value)
    ]
    return Plan(files, changed, notes, lines, revoked, new_list["validUntil"])


def write_plan(repo: str, plan: Plan) -> None:
    """Write every changed file, each one atomically."""
    for path in plan.changed:
        target = os.path.join(repo, path)
        folder = os.path.dirname(target)
        os.makedirs(folder, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=folder, prefix=".remint-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(_serialize(plan.files[path]))
            # Public files: readable by everyone, like the rest of the tree.
            os.chmod(temporary, 0o644)
            os.replace(temporary, target)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise


def derivation_lines(repo: str) -> List[str]:
    """What each grant names before and after, read off the published files."""
    lines = []
    for spec in GRANTS:
        try:
            old = checks.intent_of(checks.load_json(os.path.join(repo, spec.path)))
        except checks.CheckError:
            old = {}
        if old.get("delegatee"):
            before = f"the published grant names {old['delegatee']} as delegatee"
        elif old.get("target"):
            before = f"the published grant names it as its target, {old['target']}"
        else:
            before = "the published grant names neither"
        lines.append(
            f"  {spec.path}: delegatee {spec.delegatee} ({before}); action attest, "
            f"resource {spec.resource}, role {spec.role}; used by {', '.join(spec.workflows)}"
        )
    return lines


def next_steps(plan: Plan, key_hint: str) -> str:
    until = plan.status_until[:10]
    add = "git add " + " ".join(plan.changed)
    return "\n".join(
        [
            "Next steps:",
            "1. Check the new files offline against the root DID document:",
            "   python scripts/verify_root_chain.py",
            "2. Commit them (they are public: signatures and DIDs only):",
            f"   {add}",
            "3. Merge them to main. The site deploy publishes the DID document and the status list.",
            "4. Re-issue the badges that carry the old grants, one workflow run at a time:",
            "   python scripts/reissue_badges.py --run",
            "   (python scripts/reissue_badges.py on its own lists the runs first.)",
            f"5. The status list lasts until {until}. Re-sign it before then:",
            f"   python scripts/sign_root_status_list.py {key_hint}".rstrip(),
        ]
    )


def key_hint(args: argparse.Namespace) -> str:
    """The key options to repeat for the status list refresh."""
    parts = []
    if getattr(args, "key_file", None):
        parts.append(f"--key-file {args.key_file}")
    elif getattr(args, "identity", None):
        parts.append("--identity" if args.identity == ROOT_DID else f"--identity {args.identity}")
    if getattr(args, "mldsa_secret", None):
        parts.append(f"--mldsa-secret {args.mldsa_secret}")
    return " ".join(parts)


def report_plan(plan: Plan, repo: str) -> None:
    print("Derived from the published grants and the badge workflows:")
    for line in derivation_lines(repo):
        print(line)
    print("Checked before writing:")
    for line in plan.lines:
        print(f"  {line}")
    print("Root DID document:")
    for note in plan.notes:
        print(f"  {note}")
    print(f"Status list: kept {len(plan.revoked)} revoked index(es) {plan.revoked}.")


def run(args: argparse.Namespace) -> int:
    repo = os.path.abspath(args.repo)
    key = load_root_key(args.key_file, args.identity)
    try:
        check_root_key(key, LocalDocuments(repo).raw(ROOT_DID))
    except checks.CheckError as e:
        raise RemintError(str(e)) from None
    print(f"Root key: {key.source} (it matches {ROOT_KEY_1})")
    if key.did and key.did != ROOT_DID:
        print(f"  (it is saved as {key.did}; it signs as {ROOT_DID})")
    mldsa = None
    if args.post_quantum:
        mldsa, where = load_mldsa(key, args.mldsa_secret, args.mldsa_secret_out)
        print(f"ML-DSA-44 key: {where}")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    plan = plan_remint(repo, key, args.post_quantum, mldsa, now, args.status_days)
    report_plan(plan, repo)
    write_plan(repo, plan)
    print("Wrote:")
    for path in plan.changed:
        print(f"  {path}")
    if ROOT_DID_DOCUMENT not in plan.changed:
        print(f"  ({ROOT_DID_DOCUMENT} is unchanged)")
    final = checks.check_root_files(repo, now)
    if not final.ok:
        print("The written files do not check out:", file=sys.stderr)
        for problem in final.problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(next_steps(plan, key_hint(args)))
    return 0


# ---------------------------------------------------------------------------
# Dry run: the same run, in a temporary folder, with throwaway keys
# ---------------------------------------------------------------------------


def _dry_run_tree(repo: str, folder: str) -> None:
    """Copy the files a run reads and writes into ``folder``."""
    paths = (
        [ROOT_DID_DOCUMENT, STATUS_LIST]
        + [s.path for s in GRANTS]
        + [s.did_document for s in GRANTS]
    )
    for path in paths:
        target = os.path.join(folder, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(os.path.join(repo, path), target)


def _swap_root_key(folder: str, public_jwk: str) -> None:
    """Make the copied root DID document list the throwaway key at #key-1.

    The copy stands for a throwaway root, so the real root's ML-DSA-44 key
    is taken out of it too: the run then adds the throwaway ML-DSA-44 key,
    as a first post-quantum run would.
    """
    path = os.path.join(folder, ROOT_DID_DOCUMENT)
    document = checks.load_json(path)
    x = json.loads(public_jwk)["x"]
    for vm in document["verificationMethod"]:
        if vm.get("id") in (ROOT_KEY_1, "#key-1"):
            vm.pop("publicKeyMultibase", None)
            vm["type"] = "JsonWebKey2020"
            vm["publicKeyJwk"] = {"kty": "OKP", "crv": "Ed25519", "x": x}
    real_pq = {vm_id for vm_id, _ in _mldsa_methods(document)}
    real_pq |= {"#" + vm_id.split("#", 1)[1] for vm_id in real_pq if "#" in vm_id}
    document["verificationMethod"] = [
        vm
        for vm in document["verificationMethod"]
        if not (isinstance(vm, dict) and vm.get("id") in real_pq)
    ]
    for relationship in (
        "assertionMethod",
        "authentication",
        "capabilityInvocation",
        "capabilityDelegation",
    ):
        if isinstance(document.get(relationship), list):
            document[relationship] = [ref for ref in document[relationship] if ref not in real_pq]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(_serialize(document))


def _expect_refusal(label: str, action: Callable[[], Any]) -> str:
    try:
        action()
    except (RemintError, ValueError) as e:
        why = str(e)
        why = why if len(why) <= 150 else why[:147].rsplit(" ", 1)[0] + "..."
        return f"ok  refused as it should be: {label} ({why})"
    raise RemintError(f"the dry run expected a refusal and got none: {label}")


def dry_run(repo: str, post_quantum: bool, keep: bool = False) -> int:
    """Everything a real run does, into a temporary folder, with throwaway
    keys. The repository is never written."""
    from vouch import generate_identity
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
    from vouch.status.list import StatusList

    repo = os.path.abspath(repo)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    folder = tempfile.mkdtemp(prefix="vouch-remint-dry-run-")
    lines: List[str] = []
    try:
        _dry_run_tree(repo, folder)
        published_root = checks.load_json(os.path.join(repo, ROOT_DID_DOCUMENT))
        mode = "post-quantum" if post_quantum else "classical"
        print(
            f"Dry run ({mode}) in {folder}, with a throwaway root key. The repository is not touched."
        )

        # The throwaway root, saved and loaded the way the real key is.
        root = generate_identity(ROOT_HOST)
        key_path = os.path.join(folder, "throwaway-root-key.json")
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(root.private_key_jwk)
        _swap_root_key(folder, root.public_key_jwk)
        key = load_root_key(key_path, None)
        mldsa = None
        if post_quantum:
            secret_path = os.path.join(folder, "throwaway-root-mldsa.key")
            pair = generate_mldsa_keypair()
            _save_secret(secret_path, pair[1])
            mldsa, _ = load_mldsa(key, secret_path, None)

        lines.append(
            _expect_refusal(
                "a key that is not the root's",
                lambda: plan_remint(
                    folder,
                    load_root_key_from_jwk(generate_identity().private_key_jwk),
                    False,
                    None,
                    now,
                ),
            )
        )
        if post_quantum:
            lines.append(
                _expect_refusal(
                    "--post-quantum without the ML-DSA-44 secret",
                    lambda: load_mldsa(key, None, None),
                )
            )
        published_grant = checks.load_json(os.path.join(repo, GRANTS[0].path))
        if not checks.intent_of(published_grant).get("delegatee"):
            lines.append(
                _expect_refusal(
                    "a badge under the grant published today, which names no delegatee",
                    lambda: mint_test_badge(GRANTS[0], published_grant, LocalDocuments(folder)),
                )
            )

        # The run itself, written into the temporary folder.
        plan = plan_remint(
            folder, key, post_quantum, mldsa, now, published_root_document=published_root
        )
        report_plan(plan, repo)
        write_plan(folder, plan)

        # The verification command, over the written files.
        final = checks.check_root_files(folder, now)
        if not final.ok:
            raise RemintError("the written files do not check out: " + "; ".join(final.problems))
        lines += [f"{line} (verification command)" for line in final.lines]

        # A badge must not verify from any other starting point.
        documents = LocalDocuments(folder)
        badge, stand_in = mint_test_badge(
            GRANTS[0], checks.load_json(os.path.join(folder, GRANTS[0].path)), documents
        )
        import vouch

        with checks.offline_resolution(stand_in):
            elsewhere = vouch.verify(badge, trusted_root=["other.example"], replay_store=False)
        if elsewhere[0]:
            raise RemintError("a badge verified with another trusted root")
        lines.append("ok  refused as it should be: the same badge with trusted root other.example")

        # A grant changed after signing must fail.
        tampered = checks.load_json(os.path.join(folder, GRANTS[1].path))
        tampered["credentialSubject"]["intent"]["resource"] = "https://vouch-protocol.com"
        if not checks.grant_problems(tampered, GRANTS[1], documents, now):
            raise RemintError("a tampered grant checked out")
        lines.append(
            "ok  refused as it should be: a grant whose resource was widened after signing"
        )

        if post_quantum:
            classical = root_signer(key, None).sign(
                intent=GRANTS[2].intent(), valid_seconds=GRANT_VALID_SECONDS, valid_from=now
            )
            if not checks.grant_problems(classical, GRANTS[2], documents, now):
                raise RemintError(
                    "a classical grant checked out under the post-quantum DID document"
                )
            lines.append(
                "ok  refused as it should be: an Ed25519-only grant, now that the DID document "
                "lists #key-2 (the downgrade rule)"
            )

        # Revoked bits survive a re-sign: a sample list with bits set near
        # both ends of the bitstring shows it, whatever the published list holds.
        sample_indexes = [0, 7, 8, 4242, 131071]
        sample = StatusList(status_list_id=checks.STATUS_LIST_URL)
        for index in sample_indexes:
            sample.revoke(index)
        signer = root_signer(key, mldsa if post_quantum else None)
        sample_signed = signer.sign_status_list(
            sample,
            valid_seconds=86400,
            valid_from=now - timedelta(days=80),
            credential_id=checks.STATUS_LIST_URL,
            post_quantum=post_quantum,
        )
        new_root = documents.raw(ROOT_DID)
        kept = verify_existing_status_list(sample_signed, new_root)
        resigned = resign_status_list(sample_signed, signer, post_quantum, now)
        if (
            kept != sample_indexes
            or checks.status_list_problems(resigned, new_root, now)
            or checks.revoked_indexes(resigned) != kept
        ):
            raise RemintError("a sample list's revoked bits did not survive the re-sign")
        lines.append(
            f"ok  a sample list with revoked indexes {kept} keeps exactly them after a re-sign"
        )

        print("Dry-run checks:")
        for line in lines:
            print(f"  {line}")
        print("The real run then prints:")
        hint = "--key-file <root key>" + (" --mldsa-secret <file>" if post_quantum else "")
        print(next_steps(plan, hint))
        print("Dry run passed.")
        return 0
    finally:
        if keep:
            print(f"Kept {folder}")
        else:
            shutil.rmtree(folder, ignore_errors=True)


def load_root_key_from_jwk(private_jwk: str) -> RootKey:
    """A RootKey for a private JWK held in memory (dry runs and tests)."""
    return RootKey(private_jwk=private_jwk, source="throwaway key")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Re-mint the root grants and re-sign the root status list with the root key."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--key-file", metavar="FILE", help="the root key: identity file or private JWK"
    )
    source.add_argument(
        "--identity",
        nargs="?",
        const=ROOT_DID,
        metavar="DID",
        help=f"the root key from the local keystore (default {ROOT_DID})",
    )
    parser.add_argument(
        "--post-quantum",
        action="store_true",
        help="sign everything with a proof set (Ed25519 and ML-DSA-44) and list #key-2",
    )
    parser.add_argument(
        "--mldsa-secret", metavar="FILE", help="the root's ML-DSA-44 secret (base64)"
    )
    parser.add_argument(
        "--mldsa-secret-out",
        metavar="FILE",
        help="make a new ML-DSA-44 key when none is given, and save its secret here (0600)",
    )
    parser.add_argument(
        "--status-days",
        type=int,
        default=STATUS_LIST_DAYS,
        help=f"how long the status list stays valid (default {STATUS_LIST_DAYS})",
    )
    parser.add_argument("--repo", default=REPO_ROOT, help="repository root (default: this one)")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="do the whole run in a temporary folder with a throwaway key; reads no key",
    )
    parser.add_argument("--keep", action="store_true", help="keep the dry run's folder")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.dry_run:
            if args.key_file or args.identity or args.mldsa_secret or args.mldsa_secret_out:
                raise RemintError("--dry-run uses a throwaway key; leave out the key options")
            return dry_run(args.repo, args.post_quantum, args.keep)
        return run(args)
    except RemintError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
