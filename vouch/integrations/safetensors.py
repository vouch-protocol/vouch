"""
Vouch Protocol safetensors Integration.

Embed a Vouch Credential in a .safetensors file's existing ``__metadata__``
header field, with zero changes to the safetensors format or its Rust core.

This is deliberately complementary to OpenSSF Model Signing (OMS). OMS proves an
artifact is intact and signed by a key. Vouch Protocol adds the agent and
delegation dimension: which principal or pipeline produced the weights,
traceable back to an accountable human.

What the credential covers: the whole file except the credential itself. That
is the JSON header (every tensor name, dtype, shape and byte range, and every
other ``__metadata__`` entry), in canonical form with the credential slot taken
out, followed by the tensor data buffer. Changing a weight, renaming a tensor,
swapping two tensors' byte ranges or reading the bytes as another dtype all
break verification. Standard loaders (including Hugging Face) ignore the extra
metadata key, so signed files load normally.

Format versions: the credential's ``intent.resource`` is
``model:safetensors:v2:sha256:<hex>``. Files signed by earlier releases carry
``model:safetensors:sha256:<hex>``, a digest of the tensor bytes alone; they
are refused with a reason that says to sign the file again.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import tempfile
from typing import IO, Any, Dict, Optional, Tuple

from vouch import Signer, Verifier
from vouch.crypto import jcs
from vouch.signer import ParentCredential
from vouch.verifier import MissingMLDSA44KeyError, VerifyOutcome

_META_KEY = "vouch_credential"
# What a credential binds to. v2 covers the canonical header (credential slot
# removed) and the data buffer; v1 covered the data buffer alone.
_RESOURCE_PREFIX = "model:safetensors:v2:sha256:"
_RESOURCE_PREFIX_V1 = "model:safetensors:sha256:"
_DIGEST_DOMAIN = b"vouch-protocol/safetensors/v2\x00"
# The safetensors reference implementation refuses headers above 100 MB.
_MAX_HEADER_BYTES = 100_000_000
_CHUNK = 1 << 20
# Integers the canonical form writes exactly (JCS writes larger ones as doubles).
_INT_MIN = -(2**63)
_INT_MAX = 2**64 - 1

REASON_V1_FORMAT = (
    "the file was signed in the older format, which covered only the tensor bytes "
    "and not the header; sign it again with this release"
)
REASON_NOT_SAFETENSORS = "the file is not a well-formed safetensors file"
REASON_UNSIGNED = "the file carries no Vouch Protocol credential"
REASON_DIGEST = "the file no longer matches the digest the credential was bound to"


class SafetensorsFormatError(ValueError):
    """The file is not a well-formed safetensors file, or changed while it was read."""


def _refuse_duplicates(pairs: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SafetensorsFormatError("the header repeats a key")
        out[key] = value
    return out


def _refuse_constant(name: str) -> Any:
    raise SafetensorsFormatError(f"the header holds {name}, which JSON does not allow")


def _check_values(value: Any) -> None:
    """Every number is an integer the canonical form writes exactly."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, bool) or item is None or isinstance(item, str):
            continue
        if isinstance(item, int):
            if not _INT_MIN <= item <= _INT_MAX:
                raise SafetensorsFormatError("the header holds an integer out of range")
            continue
        if isinstance(item, float):
            raise SafetensorsFormatError("the header holds a non-integer number")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        else:  # pragma: no cover - json.loads makes no other types
            raise SafetensorsFormatError("the header holds an unexpected value")


def _parse_header(raw: bytes) -> Dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SafetensorsFormatError("the header is not UTF-8") from None
    try:
        header = json.loads(
            text, object_pairs_hook=_refuse_duplicates, parse_constant=_refuse_constant
        )
    except RecursionError:
        raise SafetensorsFormatError("the header is nested too deeply") from None
    except json.JSONDecodeError:
        raise SafetensorsFormatError("the header is not JSON") from None
    if not isinstance(header, dict):
        raise SafetensorsFormatError("the header is not a JSON object")
    if "__metadata__" in header:
        meta = header["__metadata__"]
        if not isinstance(meta, dict) or not all(isinstance(v, str) for v in meta.values()):
            raise SafetensorsFormatError("__metadata__ is not a map of strings")
    _check_values(header)
    return header


def _read_header(f: IO[bytes]) -> Tuple[Dict[str, Any], int]:
    """Read and parse the header of an open safetensors file.

    Returns ``(header, data_offset)``. The header length is checked against
    the file size before anything is read, so a huge length is refused
    instead of being allocated.
    """
    size = os.fstat(f.fileno()).st_size
    prefix = f.read(8)
    if len(prefix) != 8:
        raise SafetensorsFormatError("the file is shorter than its 8-byte header length")
    (length,) = struct.unpack("<Q", prefix)
    if length > size - 8 or length > _MAX_HEADER_BYTES:
        raise SafetensorsFormatError("the header length does not fit the file")
    raw = f.read(length)
    if len(raw) != length:
        raise SafetensorsFormatError("the file ended inside the header")
    return _parse_header(raw), 8 + length


def _without_credential(header: Dict[str, Any]) -> Dict[str, Any]:
    """The header with the credential slot removed (and an emptied
    ``__metadata__`` dropped, so signing an unsigned file changes nothing)."""
    out = dict(header)
    meta = dict(out.pop("__metadata__", None) or {})
    meta.pop(_META_KEY, None)
    if meta:
        out["__metadata__"] = meta
    return out


def _digest_start(header: Dict[str, Any]) -> Any:
    canonical = jcs.canonicalize(_without_credential(header))
    h = hashlib.sha256()
    h.update(_DIGEST_DOMAIN)
    h.update(struct.pack(">Q", len(canonical)))
    h.update(canonical)
    return h


def _digest_open(f: IO[bytes], header: Dict[str, Any], data_offset: int) -> str:
    h = _digest_start(header)
    f.seek(data_offset)
    for chunk in iter(lambda: f.read(_CHUNK), b""):
        h.update(chunk)
    return h.hexdigest()


def safetensors_digest(path: str) -> str:
    """Return the digest a credential binds to.

    SHA-256, under a version label, over the canonical header (credential slot
    removed, JCS form, length-prefixed) and then the tensor data buffer.

    Raises:
        SafetensorsFormatError: the file is not a well-formed safetensors file.
    """
    with open(path, "rb") as f:
        header, offset = _read_header(f)
        return _digest_open(f, header, offset)


def tensor_data_digest(path: str) -> str:
    """Return the SHA-256 hex digest of the tensor data buffer alone.

    This is a convenience for comparing weights. It is not what a credential
    binds to (see :func:`safetensors_digest`).
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        _header, offset = _read_header(f)
        f.seek(offset)
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _read(path: str) -> Tuple[Dict[str, Any], bytes]:
    """Return (header_dict, tensor_data_bytes). Reads the data into memory,
    so it is for tests and small files only."""
    with open(path, "rb") as f:
        header, offset = _read_header(f)
        f.seek(offset)
        return header, f.read()


def _header_bytes(header: Dict[str, Any]) -> bytes:
    data = json.dumps(header, separators=(",", ":")).encode("utf-8")
    # Pad with spaces so the data buffer starts 8-byte aligned, as the
    # safetensors reference writer does.
    return data + b" " * (-len(data) % 8)


def _write(path: str, header: Dict[str, Any], data: bytes) -> None:
    """Write a safetensors file from a header dict and the tensor data buffer."""
    header_bytes = _header_bytes(header)
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        f.write(data)


def sign_safetensors(
    signer: Signer,
    path: str,
    *,
    out_path: Optional[str] = None,
    name: Optional[str] = None,
    parent_credential: Optional[ParentCredential] = None,
    hybrid: bool = False,
    valid_seconds: Optional[int] = None,
    post_quantum: Optional[bool] = None,
) -> Dict[str, Any]:
    """Embed a Vouch Credential in a safetensors file's ``__metadata__``.

    The credential binds to :func:`safetensors_digest`: the canonical header
    (without the credential) and the tensor data buffer. The header gains one
    string key; the tensor bytes are untouched. A credential already in the
    file is replaced. The file is read in chunks and written to a temporary
    file that then replaces the target, so a failure leaves the target as it
    was.

    Args:
        signer: The producing principal's Signer.
        path: Path to the input .safetensors file.
        out_path: Where to write the signed file. Defaults to ``path`` (in place).
        name: Human label for the model.
        parent_credential: Optional grant, or grant chain (a list of grants,
            root first), to sign under (delegation). Left out, it is signed
            under no grant: the one ``VOUCH_GRANT`` names is for tool calls.
        post_quantum: With True, sign with post-quantum signatures too
            (:meth:`Signer.sign_post_quantum`): the credential carries a
            proof set, Ed25519 with ML-DSA-44, and SLH-DSA too when the
            signer holds that key. With False or left out, it carries one
            signature (Ed25519). This is the name every Vouch Protocol SDK
            uses.
        hybrid: The earlier name of ``post_quantum``. It means the same and
            keeps working. Give one of the two.
        valid_seconds: Optional validity window override.

    Returns:
        The signed Vouch Credential dict (also embedded in the file).

    Raises:
        SafetensorsFormatError: the input is not a well-formed safetensors
            file, or it changed while it was being signed.
        TypeError: ``hybrid`` is true and ``post_quantum`` is given too.
    """
    from vouch._names import switch_of

    hybrid = switch_of("post_quantum", post_quantum, "hybrid", hybrid)
    destination = out_path or path
    with open(path, "rb") as src:
        header, offset = _read_header(src)
        digest = _digest_open(src, header, offset)
        intent = {
            "action": "register",
            "target": name or "safetensors-model",
            "resource": f"{_RESOURCE_PREFIX}{digest}",
        }
        # An Agent signs with the signer it holds.
        signer = getattr(signer, "signer", signer)
        issue = signer.sign_hybrid if hybrid else signer.sign
        credential = issue(
            intent=intent,
            parent_credential=parent_credential,
            valid_seconds=valid_seconds,
        )
        signed = _without_credential(header)
        metadata = dict(signed.pop("__metadata__", None) or {})
        metadata[_META_KEY] = json.dumps(credential, separators=(",", ":"))
        signed = {"__metadata__": metadata, **signed}
        header_bytes = _header_bytes(signed)
        mode = stat.S_IMODE(os.fstat(src.fileno()).st_mode)

        folder = os.path.dirname(os.path.abspath(destination))
        fd, temporary = tempfile.mkstemp(prefix=".vouch-sign-", dir=folder)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(struct.pack("<Q", len(header_bytes)))
                out.write(header_bytes)
                # Copy the data buffer, hashing it again: the bytes written
                # must be the bytes that were signed.
                check = _digest_start(header)
                src.seek(offset)
                for chunk in iter(lambda: src.read(_CHUNK), b""):
                    check.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if check.hexdigest() != digest:
                raise SafetensorsFormatError("the file changed while it was being signed")
            os.chmod(temporary, mode)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
    os.replace(temporary, destination)
    return credential


def read_embedded_credential(path: str) -> Optional[Dict[str, Any]]:
    """Return the embedded Vouch Credential, or None if the file is unsigned.

    The credential is returned as found, before any check.

    Raises:
        SafetensorsFormatError: the file is not a well-formed safetensors file.
    """
    with open(path, "rb") as f:
        header, _offset = _read_header(f)
    raw = (header.get("__metadata__") or {}).get(_META_KEY)
    return json.loads(raw) if raw else None


def _resource_of(credential: Dict[str, Any]) -> Optional[str]:
    subject = credential.get("credentialSubject")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    resource = intent.get("resource") if isinstance(intent, dict) else None
    return resource if isinstance(resource, str) else None


def verify_safetensors(
    path: str,
    public_key: Optional[Any] = None,
    *,
    expected_issuer: Optional[str] = None,
    trusted_roots: Optional[Any] = None,
    allow_did_resolution: bool = True,
    check_status: bool = True,
    replay_store: Optional[Any] = False,
    trusted_root: Optional[Any] = None,
) -> VerifyOutcome:
    """Verify a signed safetensors file: who signed it, and that the whole
    file (header and tensor data) is what was signed.

    A signature alone proves only that someone signed the file, so you also
    say whom you trust. Pass at least one of:

    - ``public_key``: the producer's key;
    - ``expected_issuer``: the producer's DID (a bare domain means its
      did:web); the key is found from the DID (did:key offline, did:web
      through its DID document);
    - ``trusted_root``: who you trust, as one DID, a list of DIDs, or a
      ``{did: key}`` map; the issuer must be one of them, or its delegation
      chain must start at one. ``trusted_roots`` is its earlier name and
      means the same. Give one of the two.

    When none of the three is given, the file does not verify. The artifact is checked every time it is loaded, so it is not
    remembered as a one-time presentation unless you pass a ``replay_store``.

    Which signatures: the key here is an Ed25519 key, and the Ed25519
    signature is always checked. This call takes no ML-DSA-44 or SLH-DSA key.
    A credential that carries one of those signatures is checked with the key
    its issuer's DID document publishes.

    Returns:
        A :class:`~vouch.verifier.VerifyOutcome`: it unpacks as
        ``(is_valid, passport)`` and carries ``.reason`` when not valid.
        ``is_valid`` is False if the file cannot be read (missing or
        unreadable), is unsigned or malformed, the
        signature fails, the signer is not one you trust, the file changed
        since signing, it was signed in the older format (tensor bytes
        only), or ``expected_issuer`` / ``trusted_root`` is empty or not a
        DID (or domain).

    Raises:
        TypeError: ``trusted_root`` and ``trusted_roots`` are both given.
    """
    from vouch._names import one_of

    trusted_roots = one_of("trusted_root", trusted_root, "trusted_roots", trusted_roots)
    from vouch.integrations.mlflow import (
        REASON_NO_ANCHOR,
        _anchor_config_problem,
        _anchor_problem,
        _has_anchor,
        _os_reason,
    )

    problem = _anchor_config_problem(expected_issuer, trusted_roots)
    if problem is not None:
        return VerifyOutcome(False, None, problem)
    if not _has_anchor(public_key, expected_issuer, trusted_roots):
        return VerifyOutcome(False, None, REASON_NO_ANCHOR)
    try:
        with open(path, "rb") as f:
            header, offset = _read_header(f)
            raw = (header.get("__metadata__") or {}).get(_META_KEY)
            if not raw:
                return VerifyOutcome(False, None, REASON_UNSIGNED)
            credential = json.loads(raw, parse_constant=_refuse_constant)
            digest = _digest_open(f, header, offset)
    except (ValueError, TypeError, RecursionError, struct.error):
        # SafetensorsFormatError and json.JSONDecodeError are ValueErrors.
        return VerifyOutcome(False, None, REASON_NOT_SAFETENSORS)
    except OSError as e:
        return VerifyOutcome(False, None, f"the file cannot be read: {_os_reason(e)}")
    if not isinstance(credential, dict):
        return VerifyOutcome(False, None, REASON_NOT_SAFETENSORS)
    resource = _resource_of(credential)
    if resource is not None and resource.startswith(_RESOURCE_PREFIX_V1):
        return VerifyOutcome(False, None, REASON_V1_FORMAT)
    expected = f"{_RESOURCE_PREFIX}{digest}"
    if resource != expected:
        return VerifyOutcome(False, None, REASON_DIGEST)
    try:
        outcome = Verifier.verify(
            credential,
            public_key=public_key,
            trusted_roots=trusted_roots,
            allow_did_resolution=allow_did_resolution,
            check_status=check_status,
            replay_store=replay_store,
            expected_resource=expected,
            # The signer is checked against the caller's anchor next.
            require_pinned_did_key=False,
        )
    except MissingMLDSA44KeyError:
        return VerifyOutcome(False, None, "the credential needs an ML-DSA-44 key to verify")
    ok, passport = outcome
    if not ok:
        return outcome
    if passport.resource != expected:
        return VerifyOutcome(False, passport, REASON_DIGEST)
    problem = _anchor_problem(passport, public_key, expected_issuer, trusted_roots)
    if problem is not None:
        return VerifyOutcome(False, passport, problem)
    return VerifyOutcome(True, passport)
