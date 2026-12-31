"""
Per-region authorship attribution for mixed human and AI code.

When an AI coding assistant and a human both edit a file, git blame credits
every line to the human who committed it. The AI's work is laundered through
the human's identity, so when a line later causes an incident nobody can prove
whether a human or a machine wrote it.

This module records authorship at the moment of editing, from the actual edit
channel, and signs each party's regions with that party's own key:

  * Lines produced by the AI assistant are captured as the AI assistant makes
    them (its Edit / Write operations) and attested with an AI-session key that
    the human's editor does not wield.
  * Lines the human typed are the residual: anything that changed on disk that
    did not arrive through the AI assistant's edit channel.
  * Lines untouched since the session began are marked preexisting.

The result is a signed Attribution Manifest that binds, per file, exact line
ranges to an author DID, over the exact bytes, with a JCS Data Integrity proof
(and a second, ML-DSA one, unless you say ``post_quantum=False``).
A region cannot be moved, the bytes cannot be altered, and an AI region cannot
be invented without the AI-session signature.

Legitimacy, not labelling. The naive version (one party stamps both keys) is
worthless because the stamper controls both. The value here comes from two
properties this module enforces: capture from the real edit channel, and an
AI-session key held apart from the human signer.

How the AI-session key is held apart:

  * It is kept outside the repository, in ``$VOUCH_DIR/attribution``
    (``~/.vouch/attribution`` by default), written 0600. Only the public key sits in
    the session folder.
  * Only the edit hook signs with it. ``finalize`` (run by the human) never
    opens it: the manifest carries the attestations the hook signed at edit
    time, and each AI region carries the SHA-256 of every line it claims, so
    the AI attestations bound exactly which lines the AI wrote.
  * The per-file state the hook keeps (``state.json``) is signed with it, so
    a state file edited by hand is refused.
  * A verifier pins the AI keys from outside the manifest.

What code cannot do: the hook runs as the same operating-system user as the
human, so that user can read the key file. Keeping the key out of the human's
reach entirely needs an OS boundary (another user, a keychain entry bound to
the AI assistant's process, or a signer outside the machine).
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import os
import stat
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from vouch.crypto import data_integrity
from vouch.crypto.record_proofs import (
    MLDSA_KEY_MISSING,
    POST_QUANTUM_REQUIRED,
    check_rule,
    mldsa_multikey,
    READ_ONE_SIGNATURE,
    one_proof_is_enough,
    record_problem,
    sign_record,
    signer_keys,
)
from vouch.keys import generate_identity, new_post_quantum_key

CONTEXT = "https://vouch-protocol.com/attribution/v1"
MANIFEST_TYPE = "VouchAttributionManifest"
ATTESTATION_TYPE = "VouchAuthorshipAttestation"
STATE_TYPE = "VouchAttributionState"

SOURCE_AI = "ai-assistant"
SOURCE_HUMAN = "human"
SOURCE_PREEXISTING = "preexisting"


# ----------------------------------------------------------------------------
# Key helpers (Ed25519 <-> JWK), matching the convention used by Signer.
# ----------------------------------------------------------------------------


def _priv_from_jwk(jwk_json: str) -> Ed25519PrivateKey:
    from jwcrypto.common import base64url_decode

    data = json.loads(jwk_json)
    if data.get("kty") != "OKP" or data.get("crv") != "Ed25519":
        raise ValueError("Attribution keys must be Ed25519 (OKP, crv=Ed25519)")
    seed = base64url_decode(data["d"])
    return Ed25519PrivateKey.from_private_bytes(seed)


def _pub_from_jwk(jwk_json: str) -> Ed25519PublicKey:
    from jwcrypto.common import base64url_decode

    data = json.loads(jwk_json)
    if data.get("kty") != "OKP" or data.get("crv") != "Ed25519":
        raise ValueError("Attribution keys must be Ed25519 (OKP, crv=Ed25519)")
    x = base64url_decode(data["x"])
    return Ed25519PublicKey.from_public_bytes(x)


def _did_key_from_pub_jwk(jwk_json: str) -> str:
    """Derive a did:key from an Ed25519 public-key JWK."""
    from jwcrypto.common import base64url_decode
    from vouch.crypto import multikey

    data = json.loads(jwk_json)
    raw = base64url_decode(data["x"])
    return "did:key:" + multikey.encode_ed25519_public(raw)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _split_lines(text: str) -> List[str]:
    # Keep it simple and deterministic: split on newlines, drop a single
    # trailing empty element so a file ending in "\n" is not counted as an
    # extra blank line. Line numbers are 1-based for humans.
    if text == "":
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _line_digests(lines: List[str]) -> List[str]:
    return [_sha256_text(line) for line in lines]


def _ai_line_digests(text: str, authorship: List[Dict[str, Optional[str]]]) -> List[str]:
    """SHA-256 of each AI-authored line of ``text``, in order."""
    lines = _split_lines(text)
    return [
        _sha256_text(line) for line, tag in zip(lines, authorship) if tag["source"] == SOURCE_AI
    ]


class AttributionStateError(ValueError):
    """The session's recorded state cannot be trusted (it was changed outside
    the AI assistant's edit channel, or is from an older, unsigned format)."""


def key_store_dir() -> Path:
    """Where AI-session private keys are kept: ``$VOUCH_DIR/attribution``,
    outside any repository.

    Raises:
      AttributionStateError: the removed VOUCH_ATTRIBUTION_KEY_DIR is still
        set (it is refused by name, never silently ignored).
    """
    if os.environ.get("VOUCH_ATTRIBUTION_KEY_DIR"):
        raise AttributionStateError(
            "VOUCH_ATTRIBUTION_KEY_DIR was removed in release 4.0: the keys are kept in "
            "$VOUCH_DIR/attribution (set VOUCH_DIR to move Vouch Protocol's folder)"
        )
    from vouch.policy import vouch_dir

    return Path(vouch_dir()) / "attribution"


def ai_key_path(session_dir: "str | os.PathLike[str]") -> Path:
    """The key file for the session kept in ``session_dir``."""
    digest = hashlib.sha256(str(Path(session_dir).resolve()).encode("utf-8")).hexdigest()
    return key_store_dir() / f"{digest[:32]}.json"


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(stat.S_IRWXU)  # 0700
    except OSError:  # pragma: no cover - non-POSIX
        pass
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
    except OSError:  # pragma: no cover - non-POSIX
        pass


def public_jwk_from(value: str) -> str:
    """An Ed25519 public-key JWK (JSON) from a JWK or a ``did:key``."""
    value = value.strip()
    if value.startswith("did:key:"):
        from vouch.crypto import multikey

        alg, raw = multikey.decode(value[len("did:key:") :].split("#", 1)[0])
        if alg != "Ed25519":
            raise ValueError("the AI key must be an Ed25519 did:key")
        from jwcrypto.common import base64url_encode

        return json.dumps({"kty": "OKP", "crv": "Ed25519", "x": base64url_encode(raw)})
    data = json.loads(value)
    _pub_from_jwk(value)  # checks it is an Ed25519 public key
    return json.dumps({"kty": "OKP", "crv": "Ed25519", "x": data["x"]})


# ----------------------------------------------------------------------------
# Per-file authorship tracking.
# ----------------------------------------------------------------------------


@dataclass
class _FileState:
    """Authorship aligned to the current snapshot of one file."""

    snapshot: str
    # One entry per line of `snapshot`: {"source": ..., "model": ...|None}
    authorship: List[Dict[str, Optional[str]]] = field(default_factory=list)
    # The attestation the hook signed at the last AI edit of this file.
    attestation: Optional[Dict[str, Any]] = None


def _retag(
    before: str,
    after: str,
    prior: List[Dict[str, Optional[str]]],
    new_tag: Optional[Dict[str, Optional[str]]],
) -> List[Dict[str, Optional[str]]]:
    """
    Diff `before` -> `after` line by line. Equal lines carry their prior tag.
    Inserted or replaced lines take `new_tag`. Returns authorship aligned to
    `after`. If `new_tag` is None, changed lines are left untagged (used by the
    caller to mark residual human edits separately).
    """
    before_lines = _split_lines(before)
    after_lines = _split_lines(after)
    if len(prior) != len(before_lines):
        # Prior is stale or absent; treat all before-lines as preexisting.
        prior = [{"source": SOURCE_PREEXISTING, "model": None} for _ in before_lines]

    result: List[Dict[str, Optional[str]]] = []
    sm = difflib.SequenceMatcher(a=before_lines, b=after_lines, autojunk=False)
    for op, i1, _i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            for k in range(j2 - j1):
                result.append(dict(prior[i1 + k]))
        elif op in ("insert", "replace"):
            tag = new_tag if new_tag is not None else {"source": SOURCE_HUMAN, "model": None}
            for _ in range(j1, j2):
                result.append(dict(tag))
        # 'delete' contributes no lines to `after`
    return result


class AttributionSession:
    """
    A signing session for one stretch of mixed human/AI editing. Holds an
    AI-session identity (its own DID and key) that attests AI-authored regions.
    The human signs the final manifest with a separate key, so neither party
    can mint the other's attribution.

    The session keeps its per-file state and public key under `session_dir`
    (default: <repo>/.vouch/attribution/<session_id>). The AI private key is
    kept outside the repository (see :func:`ai_key_path`), written 0600. The
    session also has an ML-DSA key, made the first time it is opened for
    signing, and signs each attestation with both. ``post_quantum=False``
    signs with the Ed25519 key alone. When you give the session its own
    ``ai_private_key_jwk``, give ``ai_mldsa_keypair`` (an identity's
    ``mldsa_keypair()``) with it.

    With ``signing=False`` (what ``finalize`` uses), the private key is never
    opened: the session can build a manifest but cannot record edits.
    """

    def __init__(
        self,
        session_dir: "str | os.PathLike[str]",
        ai_did: Optional[str] = None,
        ai_private_key_jwk: Optional[str] = None,
        ai_public_key_jwk: Optional[str] = None,
        model: Optional[str] = None,
        *,
        signing: bool = True,
        post_quantum: bool = True,
        ai_mldsa_keypair: Optional[Tuple[bytes, bytes]] = None,
    ):
        self.dir = Path(session_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.model = model
        self._files: Dict[str, _FileState] = {}
        self.ai_private_key_jwk: Optional[str] = None
        #: The session's ML-DSA public key ("u" Multikey), which a verifier pins.
        self.ai_mldsa_public_key: Optional[str] = None
        self._post_quantum = post_quantum
        self._mldsa: Optional[Tuple[bytes, bytes]] = None

        if ai_did and ai_public_key_jwk and (ai_private_key_jwk or not signing):
            self.ai_did = ai_did
            self.ai_private_key_jwk = ai_private_key_jwk if signing else None
            self.ai_public_key_jwk = ai_public_key_jwk
            if ai_mldsa_keypair is not None:
                self._mldsa = ai_mldsa_keypair if signing else None
                self.ai_mldsa_public_key = mldsa_multikey(ai_mldsa_keypair[0], "ai_mldsa_keypair")
        elif signing:
            self._load_or_create_ai_identity()
        else:
            self._load_public_identity()

        self._priv = _priv_from_jwk(self.ai_private_key_jwk) if self.ai_private_key_jwk else None
        self._load_state()

    # -- AI session identity ------------------------------------------------

    def _identity_path(self) -> Path:
        """The older layout: the private key inside the session folder."""
        return self.dir / "ai-session.json"

    def _public_path(self) -> Path:
        return self.dir / "ai-session.pub.json"

    def _write_public(self) -> None:
        public = {"did": self.ai_did, "publicKeyJwk": self.ai_public_key_jwk, "model": self.model}
        if self.ai_mldsa_public_key is not None:
            public["mldsaPublicKey"] = self.ai_mldsa_public_key
        self._public_path().write_text(json.dumps(public))

    def _load_or_create_ai_identity(self) -> None:
        key_path = ai_key_path(self.dir)
        legacy = self._identity_path()
        if key_path.exists():
            data = json.loads(key_path.read_text())
        elif legacy.exists():
            # Move a key written by an older version out of the repository.
            data = json.loads(legacy.read_text())
            _write_private(key_path, json.dumps(data))
            legacy.unlink()
        else:
            # A fresh ephemeral did:key for this session. In a stronger
            # deployment this key is held by the Identity Sidecar or delegated
            # from the AI vendor's root; here it is generated locally and kept
            # outside the repository, 0600.
            ident = generate_identity(post_quantum=False)
            data = {
                "did": ident.did or _did_key_from_pub_jwk(ident.public_key_jwk),
                "privateKeyJwk": ident.private_key_jwk,
                "publicKeyJwk": ident.public_key_jwk,
                "model": self.model,
            }
            _write_private(key_path, json.dumps(data))
        self.ai_did = data["did"]
        self.ai_private_key_jwk = data["privateKeyJwk"]
        self.ai_public_key_jwk = data["publicKeyJwk"]
        added = self._post_quantum and "mldsaPrivateKey" not in data
        if added:
            self._keep_mldsa(key_path, data)
        if "mldsaPrivateKey" in data:
            from vouch.crypto import multikey

            self._mldsa = (
                multikey.decode(data["mldsaPublicKey"])[1],
                base64.b64decode(data["mldsaPrivateKey"]),
            )
            self.ai_mldsa_public_key = data["mldsaPublicKey"]
        if added or not self._public_path().exists():
            self._write_public()

    def _keep_mldsa(self, key_path: Path, data: Dict[str, Any]) -> None:
        """Give the session its ML-DSA key, saved before anything signs with it."""
        key = new_post_quantum_key()
        data["mldsaPublicKey"] = key.public_key
        data["mldsaPrivateKey"] = base64.b64encode(key.private_key).decode("ascii")
        _write_private(key_path, json.dumps(data))

    def _load_public_identity(self) -> None:
        """The session's AI DID and public key, without the private key."""
        for path in (self._public_path(), self._identity_path(), ai_key_path(self.dir)):
            if path.exists():
                data = json.loads(path.read_text())
                self.ai_did = data["did"]
                self.ai_public_key_jwk = data["publicKeyJwk"]
                self.ai_mldsa_public_key = data.get("mldsaPublicKey")
                return
        raise AttributionStateError(f"no attribution session in {self.dir}")

    def _require_key(self) -> Ed25519PrivateKey:
        if self._priv is None:
            raise AttributionStateError(
                "this session was opened without the AI-session key; only the edit hook "
                "records AI edits"
            )
        return self._priv

    def _signed(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """``record`` signed with the session's keys."""
        priv = self._require_key()
        if not self._post_quantum:
            record["proof"] = data_integrity.build_proof(record, priv, f"{self.ai_did}#attribution")
            return record
        if self._mldsa is None:
            raise AttributionStateError(
                "this session has no ML-DSA key, so it cannot sign with one. Give it "
                "ai_mldsa_keypair=identity.mldsa_keypair(), or post_quantum=False to sign "
                "with the Ed25519 key alone"
            )
        from vouch.signer import Signer

        assert self.ai_private_key_jwk is not None
        signer = Signer(
            private_key=self.ai_private_key_jwk, did=self.ai_did, mldsa_keypair=self._mldsa
        )
        return sign_record(signer, record, post_quantum=True)

    # -- persisted per-file state ------------------------------------------

    def _state_path(self) -> Path:
        return self.dir / "state.json"

    def _load_state(self) -> None:
        path = self._state_path()
        if not path.exists():
            return
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or data.get("type") != STATE_TYPE:
            raise AttributionStateError(
                f"{path} is not signed (it is from an older version, or was written by hand). "
                "Start a new session: set VOUCH_ATTRIBUTION_SESSION to a new name"
            )
        try:
            ok = data_integrity.verify_proof(data, _pub_from_jwk(self.ai_public_key_jwk))
        except Exception:
            ok = False
        if not ok or data.get("session") != self.ai_did:
            raise AttributionStateError(
                f"{path} was changed outside the AI assistant's edit channel: its AI-session "
                "signature does not verify"
            )
        for rel, st in data.get("files", {}).items():
            self._files[rel] = _FileState(
                snapshot=st["snapshot"],
                authorship=st["authorship"],
                attestation=st.get("attestation"),
            )

    def _save_state(self) -> None:
        data: Dict[str, Any] = {
            "@context": CONTEXT,
            "type": STATE_TYPE,
            "session": self.ai_did,
            "files": {
                rel: {
                    "snapshot": fs.snapshot,
                    "authorship": fs.authorship,
                    "attestation": fs.attestation,
                }
                for rel, fs in self._files.items()
            },
        }
        data["proof"] = data_integrity.build_proof(
            data, self._require_key(), f"{self.ai_did}#attribution"
        )
        self._state_path().write_text(json.dumps(data))

    # -- recording AI edits -------------------------------------------------

    def observe(self, path: str, content: str, *, save: bool = True) -> bool:
        """Bring the snapshot of ``path`` up to ``content`` without crediting
        the AI: lines that changed since the last snapshot are the human's.
        A file seen for the first time is taken as preexisting. Used before
        an AI assistant command runs, so only the command's own changes are
        credited to the AI afterwards. Returns True when anything changed.
        """
        self._require_key()
        st = self._files.get(path)
        if st is None:
            self._files[path] = _FileState(
                snapshot=content,
                authorship=[
                    {"source": SOURCE_PREEXISTING, "model": None} for _ in _split_lines(content)
                ],
            )
        elif st.snapshot == content:
            return False
        else:
            st.authorship = _retag(st.snapshot, content, st.authorship, None)
            st.snapshot = content
        if save:
            self._save_state()
        return True

    def record_edit(
        self,
        path: str,
        after_content: str,
        before_content: Optional[str] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Record that the AI assistant produced `after_content` for `path`,
        having started from `before_content` (the AI assistant's Edit old_string
        context, or the prior session snapshot, or empty for a new file).

        Returns a signed authorship attestation for this edit. It names the
        AI lines of `after_content` and carries the SHA-256 of each of them
        (``aiLineDigests``), so a manifest built later, without the AI key,
        can only claim lines the AI wrote.
        """
        self._require_key()
        model = model or self.model
        prior_state = self._files.get(path)
        snapshot = prior_state.snapshot if prior_state else None
        snapshot_tags = prior_state.authorship if prior_state else []
        if before_content is None:
            before_content = snapshot if snapshot is not None else ""

        # Step 1: reconcile any human drift. If the file changed between the
        # last AI edit and this one without coming through the AI assistant, those
        # lines are the human's. This aligns authorship to `before_content`.
        if snapshot is not None and before_content != snapshot:
            interim = _retag(snapshot, before_content, snapshot_tags, None)
        elif snapshot is not None:
            interim = snapshot_tags
        else:
            interim = [
                {"source": SOURCE_PREEXISTING, "model": None} for _ in _split_lines(before_content)
            ]

        # Step 2: tag the AI assistant's own change as AI.
        authorship = _retag(
            before_content,
            after_content,
            interim,
            {"source": SOURCE_AI, "model": model},
        )

        attestation: Dict[str, Any] = {
            "@context": CONTEXT,
            "type": ATTESTATION_TYPE,
            "session": self.ai_did,
            "path": path,
            "model": model,
            "sha256": _sha256_text(after_content),
            "aiLines": _ranges_for_source(authorship, SOURCE_AI),
            "aiLineDigests": _ai_line_digests(after_content, authorship),
            "recordedAt": _now_iso(),
        }
        attestation = self._signed(attestation)
        self._files[path] = _FileState(
            snapshot=after_content, authorship=authorship, attestation=attestation
        )
        self._save_state()
        self._append_ledger(attestation)
        return attestation

    def _append_ledger(self, attestation: Dict[str, Any]) -> None:
        with (self.dir / "ledger.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(attestation) + "\n")

    # -- finalising into a signed manifest ---------------------------------

    def finalize(
        self,
        files: Dict[str, str],
        human_signer,
        commit: str = "working-tree",
        *,
        post_quantum: bool = True,
    ) -> Dict[str, Any]:
        """
        Build and sign the Attribution Manifest for `files` (a mapping of path
        -> final committed content). Any line that changed on disk since the
        last AI edit is attributed to the human. `human_signer` is a
        vouch.Signer; it signs the whole manifest with both the human's
        keys, or with ``post_quantum=False`` with the Ed25519 key alone.

        The AI-session key is not used: the manifest carries the attestation
        the hook signed at each file's last AI edit, and every AI region
        lists the SHA-256 of each of its lines (``lineDigests``).
        """
        manifest_files: List[Dict[str, Any]] = []
        ai_attestations: List[Dict[str, Any]] = []

        for path, final_content in files.items():
            st = self._files.get(path)
            if st is None:
                # File the AI never touched: entirely the human's.
                authorship = [
                    {"source": SOURCE_HUMAN, "model": None} for _ in _split_lines(final_content)
                ]
            else:
                # Residual diff: snapshot -> final. Changed lines = human.
                authorship = _retag(st.snapshot, final_content, st.authorship, None)

            regions = _collapse_regions(authorship, human_signer.get_did(), self.ai_did)
            final_lines = _split_lines(final_content)
            has_ai = False
            for region in regions:
                if region["source"] == SOURCE_AI:
                    has_ai = True
                    region["lineDigests"] = _line_digests(
                        final_lines[region["startLine"] - 1 : region["endLine"]]
                    )
            if has_ai and st is not None and st.attestation is not None:
                ai_attestations.append(st.attestation)
            manifest_files.append(
                {
                    "path": path,
                    "sha256": _sha256_text(final_content),
                    "lineCount": len(final_lines),
                    "regions": regions,
                }
            )

        manifest: Dict[str, Any] = {
            "@context": CONTEXT,
            "type": MANIFEST_TYPE,
            "commit": commit,
            "createdBy": human_signer.get_did(),
            "aiSession": {
                "did": self.ai_did,
                "model": self.model,
                "publicKeyJwk": json.loads(self.ai_public_key_jwk),
            },
            "files": manifest_files,
            "aiAttestations": ai_attestations,
            "createdAt": _now_iso(),
        }
        if self.ai_mldsa_public_key is not None:
            manifest["aiSession"]["mldsaPublicKey"] = self.ai_mldsa_public_key
        if post_quantum:
            return sign_record(human_signer, manifest, post_quantum=True)
        human_priv = _priv_from_jwk(_signer_private_jwk(human_signer))
        manifest["proof"] = data_integrity.build_proof(
            manifest, human_priv, f"{human_signer.get_did()}#vouch"
        )
        return manifest


def _signer_private_jwk(human_signer) -> str:
    """Pull the private JWK out of a vouch.Signer for proof building."""
    key = getattr(human_signer, "_key", None)
    if key is None:
        raise ValueError("human_signer does not expose a private key")
    return key.export_private() if hasattr(key, "export_private") else key.export()


# ----------------------------------------------------------------------------
# Region helpers.
# ----------------------------------------------------------------------------


def _ranges_for_source(authorship: List[Dict[str, Optional[str]]], source: str) -> List[List[int]]:
    """1-based inclusive [start, end] line ranges matching `source`."""
    ranges: List[List[int]] = []
    start: Optional[int] = None
    for idx, tag in enumerate(authorship, start=1):
        if tag["source"] == source:
            if start is None:
                start = idx
        else:
            if start is not None:
                ranges.append([start, idx - 1])
                start = None
    if start is not None:
        ranges.append([start, len(authorship)])
    return ranges


def _collapse_regions(
    authorship: List[Dict[str, Optional[str]]],
    human_did: str,
    ai_did: str,
) -> List[Dict[str, Any]]:
    """Collapse consecutive same-author lines into manifest regions."""
    regions: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for idx, tag in enumerate(authorship, start=1):
        source = tag["source"]
        if source == SOURCE_AI:
            author = ai_did
        elif source == SOURCE_HUMAN:
            author = human_did
        else:
            author = None
        key = (source, author, tag.get("model"))
        if cur is not None and cur["_key"] == key:
            cur["endLine"] = idx
        else:
            if cur is not None:
                cur.pop("_key")
                regions.append(cur)
            cur = {
                "_key": key,
                "startLine": idx,
                "endLine": idx,
                "source": source,
                "author": author,
                "model": tag.get("model"),
            }
    if cur is not None:
        cur.pop("_key")
        regions.append(cur)
    return regions


# ----------------------------------------------------------------------------
# Verification and blame.
# ----------------------------------------------------------------------------


@dataclass
class VerificationResult:
    ok: bool
    reasons: List[str] = field(default_factory=list)


def verify_manifest(
    manifest: Dict[str, Any],
    human_public_key_jwk: str,
    ai_public_key_jwk: Optional[str] = None,
    files_on_disk: Optional[Dict[str, str]] = None,
    *,
    trust_manifest_ai_key: bool = False,
    human_mldsa_public_key: Any = None,
    ai_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> VerificationResult:
    """
    Verify an Attribution Manifest:

      1. The human Data Integrity proof over the whole manifest.
      2. Every AI attestation against the AI-session key. The key is pinned
         by the caller (``ai_public_key_jwk``: a JWK, or the session's
         ``did:key``), never taken from the manifest the human signed, unless
         ``trust_manifest_ai_key`` is set (which proves only that the
         manifest agrees with itself).
      3. Every AI region in the manifest is backed by the AI attestation for
         its file: the SHA-256 of each line it claims is among the lines the
         AI attested writing (an AI region cannot exist without the AI
         signature).
      4. Regions cover the whole file with no gaps or overlaps (completeness,
         so a buggy region cannot hide as unattributed).
      5. If `files_on_disk` is given, file hashes match the current bytes,
         and each AI region's line digests match the lines on disk.

    ``human_mldsa_public_key`` and ``ai_mldsa_public_key`` are the ML-DSA keys
    you pin for the two parties (raw bytes or a "u" Multikey). What each party
    signed must carry both proofs. ``require_post_quantum=False`` checks the
    Ed25519 proofs alone, for a manifest made with an older version. The person's key may
    also be their own identity, which holds both. With
    ``trust_manifest_ai_key`` and no ``ai_public_key_jwk``, the AI session's
    ML-DSA key is also read from the manifest.

    Raises:
      ValueError: an ML-DSA key is not one, or ``require_post_quantum`` is not
        True or False.
    """
    human, human_mldsa = signer_keys(
        human_public_key_jwk,
        mldsa_multikey(human_mldsa_public_key, "human_mldsa_public_key"),
        manifest.get("createdBy") if isinstance(manifest, dict) else None,
    )
    ai, ai_mldsa = signer_keys(
        ai_public_key_jwk, mldsa_multikey(ai_mldsa_public_key, "ai_mldsa_public_key")
    )
    return _verify_manifest(
        manifest,
        human,
        ai,
        files_on_disk,
        trust_manifest_ai_key=trust_manifest_ai_key,
        human_mldsa=human_mldsa,
        ai_mldsa=ai_mldsa,
        require_post_quantum=check_rule(require_post_quantum),
    )


def _verify_manifest(
    manifest: Dict[str, Any],
    human_public_key_jwk: str,
    ai_public_key_jwk: Optional[str],
    files_on_disk: Optional[Dict[str, str]],
    *,
    trust_manifest_ai_key: bool = False,
    human_mldsa: Optional[str] = None,
    ai_mldsa: Optional[str] = None,
    require_post_quantum: bool,
    option: str = READ_ONE_SIGNATURE,
) -> VerificationResult:
    """:func:`verify_manifest`. ``option`` is how this caller reads a manifest
    with one signature, for the log."""
    reasons: List[str] = []

    # 1. Human proof.
    try:
        problem = _proof_problem(
            manifest,
            manifest.get("createdBy"),
            _pub_from_jwk(human_public_key_jwk),
            human_mldsa,
            require_post_quantum,
            option,
        )
        if problem == POST_QUANTUM_REQUIRED:
            reasons.append(
                "human proof post_quantum_required: the manifest carries the Ed25519 proof alone"
            )
        elif problem == MLDSA_KEY_MISSING:
            reasons.append(
                "human proof mldsa_key_missing: give the signer's ML-DSA key to check the manifest"
            )
        elif problem == "proof_not_by_party":
            reasons.append(
                f"createdBy names {manifest.get('createdBy')}, which is not the DID that signed"
            )
        elif problem is not None:
            reasons.append("human proof signature invalid")
    except Exception as exc:  # malformed proof
        reasons.append(f"human proof error: {exc}")

    sess = manifest.get("aiSession") or {}
    ai_pub_jwk: Optional[str] = None
    if ai_public_key_jwk is not None:
        try:
            ai_pub_jwk = public_jwk_from(ai_public_key_jwk)
        except Exception as exc:
            reasons.append(f"the pinned AI key is not an Ed25519 key: {exc}")
    elif trust_manifest_ai_key and sess.get("publicKeyJwk"):
        ai_pub_jwk = json.dumps(sess["publicKeyJwk"])
        if ai_mldsa is None and sess.get("mldsaPublicKey") is not None:
            try:
                ai_mldsa = mldsa_multikey(sess["mldsaPublicKey"])
            except ValueError as exc:
                reasons.append(f"the AI session's ML-DSA key cannot be used: {exc}")
    ai_did = _did_key_from_pub_jwk(ai_pub_jwk) if ai_pub_jwk else None

    has_ai_regions = any(
        r.get("source") == SOURCE_AI
        for f in manifest.get("files", [])
        for r in f.get("regions", [])
    )
    if (manifest.get("aiAttestations") or has_ai_regions) and ai_pub_jwk is None:
        reasons.append(
            "AI lines are claimed but no AI key is pinned: pass the AI session's key "
            "(ai_public_key_jwk, or --ai-key), not the one the manifest names"
        )
    if ai_did is not None and sess.get("did") not in (None, ai_did):
        reasons.append("the manifest names another AI session than the pinned AI key")

    # 2. AI attestations.
    attested: Dict[str, Dict[str, Any]] = {}
    if manifest.get("aiAttestations") and ai_pub_jwk is not None:
        ai_pub = _pub_from_jwk(ai_pub_jwk)
        for att in manifest["aiAttestations"]:
            path = att.get("path") if isinstance(att, dict) else None
            try:
                problem = _proof_problem(
                    att, ai_did, ai_pub, ai_mldsa, require_post_quantum, option
                )
                if problem == POST_QUANTUM_REQUIRED:
                    reasons.append(
                        f"AI attestation post_quantum_required for {path}: it carries the "
                        "Ed25519 proof alone"
                    )
                    continue
                if problem == MLDSA_KEY_MISSING:
                    reasons.append(
                        f"AI attestation mldsa_key_missing for {path}: give the AI session's "
                        "ML-DSA key"
                    )
                    continue
                if problem is not None:
                    reasons.append(f"AI attestation proof invalid for {path}")
                    continue
            except Exception as exc:
                reasons.append(f"AI attestation error for {path}: {exc}")
                continue
            if att.get("session") != ai_did:
                reasons.append(f"AI attestation for {path} is from another AI session")
                continue
            if path in attested:
                reasons.append(f"more than one AI attestation for {path}")
                continue
            attested[path] = att

    # 3, 4, 5 per file.
    for f in manifest.get("files", []):
        path = f["path"]
        regions = sorted(f.get("regions", []), key=lambda r: r["startLine"])
        # Completeness + no overlap.
        expected = 1
        for r in regions:
            if r["startLine"] != expected:
                reasons.append(f"{path}: gap or overlap at line {expected}")
            expected = r["endLine"] + 1
        if f.get("lineCount", expected - 1) != expected - 1:
            reasons.append(f"{path}: regions do not cover all {f.get('lineCount')} lines")
        disk_lines = (
            _split_lines(files_on_disk[path])
            if files_on_disk is not None and path in files_on_disk
            else None
        )
        reasons.extend(_ai_region_problems(path, f, regions, attested.get(path), disk_lines))
        # Content hash.
        if files_on_disk is not None and path in files_on_disk:
            if _sha256_text(files_on_disk[path]) != f.get("sha256"):
                reasons.append(f"{path}: content hash does not match current file")

    return VerificationResult(ok=not reasons, reasons=reasons)


def _proof_problem(
    document: Any,
    party: Any,
    key: Ed25519PublicKey,
    mldsa: Optional[str],
    require_post_quantum: bool,
    option: str,
) -> Optional[str]:
    """Why ``document`` does not verify, or None. A document with the Ed25519
    proof alone, when that is taken, names its signer apart from its proof."""
    if one_proof_is_enough(document, require_post_quantum):
        return None if data_integrity.verify_proof(document, key) else "proof_invalid"
    return record_problem(
        document,
        party,
        key,
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
        option=option,
    )


def _ai_region_problems(
    path: str,
    entry: Dict[str, Any],
    regions: List[Dict[str, Any]],
    att: Optional[Dict[str, Any]],
    disk_lines: Optional[List[str]],
) -> List[str]:
    """Why the AI regions of one file are not backed by its AI attestation."""
    problems: List[str] = []
    ai_regions = [r for r in regions if r["source"] == SOURCE_AI]
    if not ai_regions:
        return problems
    if att is None:
        for r in ai_regions:
            problems.append(
                f"{path}: AI region {r['startLine']}-{r['endLine']} has no signed AI attestation"
            )
        return problems

    same_bytes = att.get("sha256") == entry.get("sha256")
    backed = [(rng[0], rng[1]) for rng in att.get("aiLines", [])]
    available = Counter(att.get("aiLineDigests") or [])
    claimed: Counter = Counter()
    for r in ai_regions:
        span = f"{r['startLine']}-{r['endLine']}"
        digests = r.get("lineDigests")
        size = r["endLine"] - r["startLine"] + 1
        if digests is None:
            # An older manifest: only positions in unchanged bytes can be checked.
            if not (same_bytes and _within_any(r["startLine"], r["endLine"], backed)):
                problems.append(f"{path}: AI region {span} has no signed AI attestation")
            continue
        if not isinstance(digests, list) or len(digests) != size:
            problems.append(f"{path}: AI region {span} does not list one digest per line")
            continue
        if same_bytes and not _within_any(r["startLine"], r["endLine"], backed):
            problems.append(f"{path}: AI region {span} has no signed AI attestation")
        if disk_lines is not None:
            actual = _line_digests(disk_lines[r["startLine"] - 1 : r["endLine"]])
            if actual != digests:
                problems.append(f"{path}: AI region {span} does not match the file's lines")
        claimed.update(digests)
    if claimed and not att.get("aiLineDigests"):
        problems.append(f"{path}: the AI attestation lists no AI lines to back these regions")
    elif claimed - available:
        problems.append(f"{path}: AI regions claim lines the AI attestation does not cover")
    return problems


def _within_any(start: int, end: int, ranges: List[Tuple[int, int]]) -> bool:
    for a, b in ranges:
        if a <= start and end <= b:
            return True
    # Allow union coverage across multiple attested ranges.
    covered = set()
    for a, b in ranges:
        covered.update(range(a, b + 1))
    return all(line in covered for line in range(start, end + 1))


def blame(manifest: Dict[str, Any], path: str) -> List[Dict[str, Any]]:
    """
    Return per-line authorship for `path`: a list of
    {"line": n, "source": ..., "author": ..., "model": ...}.
    """
    out: List[Dict[str, Any]] = []
    for f in manifest.get("files", []):
        if f["path"] != path:
            continue
        for r in f.get("regions", []):
            for line in range(r["startLine"], r["endLine"] + 1):
                out.append(
                    {
                        "line": line,
                        "source": r["source"],
                        "author": r.get("author"),
                        "model": r.get("model"),
                    }
                )
    return out


def summarize(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Aggregate line counts by source across all files."""
    totals = {SOURCE_AI: 0, SOURCE_HUMAN: 0, SOURCE_PREEXISTING: 0}
    for f in manifest.get("files", []):
        for r in f.get("regions", []):
            n = r["endLine"] - r["startLine"] + 1
            totals[r["source"]] = totals.get(r["source"], 0) + n
    total = sum(totals.values()) or 1
    return {
        "lines": totals,
        "aiPercent": round(100 * totals[SOURCE_AI] / total, 1),
        "humanPercent": round(100 * totals[SOURCE_HUMAN] / total, 1),
    }
