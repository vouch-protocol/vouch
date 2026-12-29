"""
BitstringStatusList implementation for Vouch Protocol.

Implements credential-level revocation and suspension status per
[VC-BITSTRING-STATUS-LIST] (https://www.w3.org/TR/vc-bitstring-status-list/),
referenced in Specification §11.2.

This module provides:

- `StatusList`: in-memory bitstring with standards-compliant gzip + base64url encoding.
- `build_status_list_credential`: constructs an unsigned BitstringStatusListCredential VC.
- `build_status_list_entry`: constructs the `credentialStatus` property for a Vouch Credential.
- `verify_status`: looks up a credential's bit in a fetched status list credential.

The in-memory StatusList is intended as a reference implementation suitable for
development, testing, and small deployments. Production deployments SHOULD pair
this with persistent storage and an HTTP endpoint that publishes the signed
status list credential at the URL referenced by issued credentials.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from vouch import timefmt
from vouch._lifetime import check_valid_seconds
from vouch.crypto import data_integrity


# BitstringStatusList §4.2: minimum bitstring length is 131,072 bits (16 KiB).
DEFAULT_BITSTRING_LENGTH = 131_072

# BitstringStatusList §4.1
STATUS_PURPOSE_REVOCATION = "revocation"
STATUS_PURPOSE_SUSPENSION = "suspension"
STATUS_PURPOSE_MESSAGE = "message"

VALID_STATUS_PURPOSES = (
    STATUS_PURPOSE_REVOCATION,
    STATUS_PURPOSE_SUSPENSION,
    STATUS_PURPOSE_MESSAGE,
)

BITSTRING_STATUS_LIST_CREDENTIAL_TYPE = "BitstringStatusListCredential"
BITSTRING_STATUS_LIST_SUBJECT_TYPE = "BitstringStatusList"
BITSTRING_STATUS_LIST_ENTRY_TYPE = "BitstringStatusListEntry"

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VC_TYPE = "VerifiableCredential"

# Multibase prefix for base64url-no-pad per multibase spec.
MULTIBASE_BASE64URL_PREFIX = "u"

# The largest bitstring a verifier will decompress (16 MiB, 134,217,728 bits).
# A gzip member can expand about a thousand times, so the limit is applied
# while decompressing, never after.
MAX_DECODED_BITSTRING_BYTES = 16 * 1024 * 1024

# base64url alphabet, no padding.
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)


class StatusListError(Exception):
    """Raised when a status list operation fails."""


@dataclass
class StatusList:
    """
    An in-memory bitstring for credential status tracking.

    Each bit represents the status of one credential. A bit value of 0 is the
    default state (e.g., not revoked); a bit value of 1 indicates the status
    has been set (e.g., revoked, suspended, or message-bit-on).

    Bit ordering follows BitstringStatusList §4.2: bit at index `i` is
    stored at byte `i // 8`, with bit position `7 - (i % 8)` (most significant
    bit first within each byte).

    Attributes:
      status_list_id: Stable URL where the signed BitstringStatusListCredential
        is published (e.g., "https://issuer.example/status/3").
      status_purpose: One of "revocation", "suspension", "message".
      length: Bitstring length in bits. MUST be a multiple of 8 and at least
        DEFAULT_BITSTRING_LENGTH (131,072) per the specification.

    Example:
      ```python
      from vouch import StatusList

      status = StatusList("https://status.example.com/lists/1")
      index = status.allocate_index()
      status.revoke(index)
      print(status.is_set(index))  # True
      ```
    """

    status_list_id: str
    status_purpose: str = STATUS_PURPOSE_REVOCATION
    length: int = DEFAULT_BITSTRING_LENGTH
    _bits: bytearray = field(init=False, repr=False)
    _next_index: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.status_purpose not in VALID_STATUS_PURPOSES:
            raise StatusListError(
                f"status_purpose must be one of {VALID_STATUS_PURPOSES}, "
                f"got {self.status_purpose!r}"
            )
        if self.length < DEFAULT_BITSTRING_LENGTH:
            raise StatusListError(
                f"bitstring length must be at least {DEFAULT_BITSTRING_LENGTH} "
                f"per BitstringStatusList §4.2, got {self.length}"
            )
        if self.length % 8 != 0:
            raise StatusListError(f"bitstring length must be a multiple of 8, got {self.length}")
        if not self.status_list_id:
            raise StatusListError("status_list_id is required")
        self._bits = bytearray(self.length // 8)

    def allocate_index(self) -> int:
        """
        Return the next unused index and advance the cursor.

        Raises:
          StatusListError: if all indices in the list have been allocated.
        """
        if self._next_index >= self.length:
            raise StatusListError(f"status list exhausted: all {self.length} indices allocated")
        idx = self._next_index
        self._next_index += 1
        return idx

    def set_status(self, index: int, value: bool = True) -> None:
        """
        Set the bit at `index` to 1 (default) or 0 if value is False.
        """
        self._check_index(index)
        byte_idx = index // 8
        bit_pos = 7 - (index % 8)
        if value:
            self._bits[byte_idx] |= 1 << bit_pos
        else:
            self._bits[byte_idx] &= ~(1 << bit_pos) & 0xFF

    def get_status(self, index: int) -> bool:
        """
        Return True if the bit at `index` is set.
        """
        self._check_index(index)
        byte_idx = index // 8
        bit_pos = 7 - (index % 8)
        return bool(self._bits[byte_idx] & (1 << bit_pos))

    def revoke(self, index: int) -> None:
        """Convenience wrapper for set_status(index, True)."""
        self.set_status(index, True)

    def reinstate(self, index: int) -> None:
        """Convenience wrapper for set_status(index, False) (suspension only)."""
        self.set_status(index, False)

    def is_set(self, index: int) -> bool:
        """Convenience wrapper for get_status(index)."""
        return self.get_status(index)

    def encode(self) -> str:
        """
        Return the multibase (base64url, no pad) string of the gzip-compressed
        bitstring, per BitstringStatusList §4.2.

        The Rust core writes it: a fixed gzip header (no file name, mtime 0,
        XFL 2 for maximum compression, OS 255 "unknown") and zlib's level-9
        deflate stream, so the encoded output is the same across runs, Python
        versions and language implementations.
        """
        request = {"op": "encode", "bits": base64.b64encode(bytes(self._bits)).decode("ascii")}
        return str(_rules(request)["encodedList"])

    @classmethod
    def decode(
        cls,
        encoded: str,
        status_list_id: str,
        status_purpose: str = STATUS_PURPOSE_REVOCATION,
    ) -> "StatusList":
        """
        Reconstruct a StatusList from its multibase encoding.

        Caller is responsible for verifying the Data Integrity proof on the
        enclosing BitstringStatusListCredential BEFORE calling this method.
        """
        bits = decode_bitstring(encoded)
        lst = cls(
            status_list_id=status_list_id,
            status_purpose=status_purpose,
            length=DEFAULT_BITSTRING_LENGTH,
        )
        lst.length = len(bits) * 8
        lst._bits = bytearray(bits)
        return lst

    def _check_index(self, index: int) -> None:
        if isinstance(index, bool) or not isinstance(index, int):
            raise StatusListError(f"index must be an integer, got {type(index).__name__}")
        if index < 0 or index >= self.length:
            raise StatusListError(f"index {index} out of range [0, {self.length})")

    # -----------------------------------------------------------------------
    # Persistence
    # -----------------------------------------------------------------------

    def to_state_dict(self) -> Dict[str, Any]:
        """
        Serialize the StatusList to a state dict suitable for persistence.

        The state dict carries everything needed to reconstruct the list,
        including `next_index` (which is NOT recoverable from the encoded
        bitstring alone). Issuers SHOULD persist this state after every
        revocation or allocation and reload it on startup to avoid
        re-allocating already-used indices.

        Returns:
          A JSON-serializable dict.
        """
        return {
            "version": 1,
            "status_list_id": self.status_list_id,
            "status_purpose": self.status_purpose,
            "length": self.length,
            "next_index": self._next_index,
            "encoded_list": self.encode(),
        }

    @classmethod
    def from_state_dict(cls, state: Dict[str, Any]) -> "StatusList":
        """
        Reconstruct a StatusList from a state dict produced by `to_state_dict`.
        """
        if not isinstance(state, dict):
            raise StatusListError("state must be a dict")

        required = ("status_list_id", "status_purpose", "length", "next_index", "encoded_list")
        missing = [k for k in required if k not in state]
        if missing:
            raise StatusListError(f"state dict missing required keys: {missing}")

        lst = cls.decode(
            encoded=state["encoded_list"],
            status_list_id=state["status_list_id"],
            status_purpose=state["status_purpose"],
        )
        declared = state["length"]
        # Only a whole JSON number counts: 131072.0 or true is refused, as in
        # every other language.
        if isinstance(declared, bool) or not isinstance(declared, int) or declared != lst.length:
            raise StatusListError(
                f"length mismatch: state declares {json.dumps(declared, default=repr)}, "
                f"decoded bitstring has {lst.length}"
            )

        next_index = state["next_index"]
        if isinstance(next_index, bool) or not isinstance(next_index, int):
            raise StatusListError("next_index must be an integer")
        if next_index < 0 or next_index > lst.length:
            raise StatusListError(f"next_index {next_index} out of range [0, {lst.length}]")
        lst._next_index = next_index
        return lst


class FilesystemStatusListStore:
    """
    Reference filesystem-backed store for StatusList persistence.

    Reads and writes a state dict as JSON at the given path. Suitable for
    development, single-process issuers, and small deployments. Production
    deployments with multiple issuer instances SHOULD substitute a shared
    store (Redis, Postgres, S3, etc.) and use the same `to_state_dict` /
    `from_state_dict` API.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    def save(self, status_list: "StatusList") -> None:
        """
        Persist the current state of `status_list` to the configured path.

        Writes atomically: the state goes to a temp file in the same
        directory, which is flushed to disk before it is renamed over the
        old file, and the directory is flushed after the rename. A crash at
        any point leaves either the old state or the new one, never a
        truncated file (which would let an issuer hand out used indices).
        """
        import json
        import os
        import tempfile

        state = status_list.to_state_dict()
        dir_path = os.path.dirname(self.path) or "."
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dir_path,
            prefix=".status_list-",
            suffix=".json.tmp",
            delete=False,
        ) as tmp:
            tmp_name = tmp.name
            try:
                json.dump(state, tmp, indent=2, sort_keys=True)
                tmp.write("\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            except BaseException:
                tmp.close()
                os.unlink(tmp_name)
                raise
        os.replace(tmp_name, self.path)
        _fsync_dir(dir_path)

    def load(self) -> "StatusList":
        """
        Load a StatusList from the configured path.

        Raises:
          FileNotFoundError: if no state file exists at the path.
          StatusListError: if the state file is malformed.
        """
        import json

        with open(self.path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
        return StatusList.from_state_dict(state)


def build_status_list_credential(
    *,
    issuer_did: str,
    status_list: StatusList,
    credential_id: Optional[str] = None,
    valid_seconds: int = 30 * 24 * 60 * 60,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Construct an unsigned BitstringStatusListCredential VC per BitstringStatusList §4.

    The caller attaches a Data Integrity proof (via `data_integrity.build_proof`)
    before publishing the credential at the URL referenced by issued credentials.

    Args:
      issuer_did: Issuer DID (typically the same authority that issues
        credentials referencing this list).
      status_list: The StatusList to encode into the credentialSubject.
      credential_id: Optional `id` for the credential. Defaults to
        `status_list.status_list_id`.
      valid_seconds: Validity window for the status list credential itself.
        Defaults to 30 days.
      valid_from: Optional override for `validFrom`. Defaults to current UTC.

    Returns:
      A dict suitable for proof attachment.

    Example:
      ```python
      from vouch import StatusList, build_status_list_credential

      status = StatusList("https://status.example.com/lists/1")
      status.revoke(status.allocate_index())
      credential = build_status_list_credential(issuer_did="did:web:issuer.example.com", status_list=status)
      print(credential["type"])  # ['VerifiableCredential', 'BitstringStatusListCredential']
      ```
    """
    check_valid_seconds(valid_seconds)
    issued_at = timefmt.resolve_now(valid_from, "valid_from")
    expires_at = issued_at + timedelta(seconds=valid_seconds)
    list_id = credential_id or status_list.status_list_id

    return {
        "@context": [VC_CONTEXT_V2],
        "id": list_id,
        "type": [VC_TYPE, BITSTRING_STATUS_LIST_CREDENTIAL_TYPE],
        "issuer": issuer_did,
        "validFrom": _iso(issued_at),
        "validUntil": _iso(expires_at),
        "credentialSubject": {
            "id": f"{list_id}#list",
            "type": BITSTRING_STATUS_LIST_SUBJECT_TYPE,
            "statusPurpose": status_list.status_purpose,
            "encodedList": status_list.encode(),
        },
    }


def build_status_list_entry(
    *,
    status_list_credential: str,
    status_list_index: int,
    status_purpose: str = STATUS_PURPOSE_REVOCATION,
    entry_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construct a `credentialStatus` entry for a Vouch Credential, referencing
    a specific bit index in a published BitstringStatusListCredential.

    Args:
      status_list_credential: URL of the published status list credential.
      status_list_index: Bit index for this credential within the list.
      status_purpose: One of "revocation", "suspension", "message".
      entry_id: Optional id for the entry. Defaults to
        "{status_list_credential}#{status_list_index}".

    Returns:
      A dict suitable for inclusion as `credentialStatus` on a Vouch Credential.
    """
    if status_purpose not in VALID_STATUS_PURPOSES:
        raise StatusListError(
            f"status_purpose must be one of {VALID_STATUS_PURPOSES}, got {status_purpose!r}"
        )
    if isinstance(status_list_index, bool) or not isinstance(status_list_index, int):
        raise StatusListError("status_list_index must be an integer")
    if status_list_index < 0:
        raise StatusListError("status_list_index must be non-negative")
    if not status_list_credential:
        raise StatusListError("status_list_credential URL is required")

    return {
        "id": entry_id or f"{status_list_credential}#{status_list_index}",
        "type": BITSTRING_STATUS_LIST_ENTRY_TYPE,
        "statusPurpose": status_purpose,
        "statusListIndex": str(status_list_index),
        "statusListCredential": status_list_credential,
    }


def verify_status(
    *,
    credential_status: Dict[str, Any],
    status_list_credential: Dict[str, Any],
) -> bool:
    """
    Verify a credential's status by looking up its bit in a fetched status list credential.

    Returns True if the bit is set (e.g., the credential is revoked, suspended,
    or message-bit-on), False if the bit is in its default state.

    The caller MUST verify the Data Integrity proof on `status_list_credential`
    BEFORE calling this function. This function applies the strict profile
    and reads the bit only; it does not check the issuer's signature, the
    list's issuer or its validity window. :func:`check_credential_status`
    does all of that, and is what a verifier should call.

    The strict profile: ``statusListIndex`` is a string matching
    ``^(0|[1-9][0-9]*)$`` inside the bitstring; ``statusPurpose`` is one of
    the defined purposes on both sides and the two match; the list's ``type``
    is an array containing ``BitstringStatusListCredential``; its ``id``
    equals ``statusListCredential``; and ``encodedList`` follows
    :func:`decode_bitstring`.

    Raises:
      StatusListError: on any deviation from the profile.

    Example:
      ```python
      from vouch import StatusList, build_status_list_credential, verify_status

      status = StatusList("https://status.example.com/lists/1")
      index = status.allocate_index()
      status.revoke(index)
      list_credential = build_status_list_credential(issuer_did="did:web:issuer.example.com", status_list=status)
      entry = {"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
               "statusListIndex": str(index), "statusListCredential": "https://status.example.com/lists/1"}
      print(verify_status(credential_status=entry, status_list_credential=list_credential))  # True
      ```
    """
    if not isinstance(credential_status, dict):
        raise StatusListError("credential_status must be a dict")
    if not isinstance(status_list_credential, dict):
        raise StatusListError("status_list_credential must be a dict")
    res = _rules(
        {"op": "bit", "credentialStatus": credential_status, "list": status_list_credential}
    )
    return bool(res["set"])


def _rules(request: Dict[str, Any]) -> Dict[str, Any]:
    """Run the core's status list rules; a refusal is a StatusListError."""
    from vouch import _corecall

    try:
        return _corecall.call("status_list_rules", request)
    except (_corecall.CoreError, TypeError, ValueError, RecursionError) as exc:
        raise StatusListError(_corecall.message(exc)) from None


def decode_bitstring(encoded: Any) -> bytes:
    """Decode an ``encodedList`` under the strict profile.

    The value must be the multibase prefix ``u`` followed by base64url with
    no padding and canonical trailing bits. It must hold exactly one gzip
    member and nothing after it (RFC 1952: compression method 8, no reserved
    flag bits, a correct header CRC when one is present, a correct CRC-32 and
    size). The member decompresses to at most 16 MiB, and the bitstring must
    be at least 131,072 bits long.

    Raises:
        StatusListError: on any deviation from the profile.
    """
    if not isinstance(encoded, str) or not encoded:
        raise StatusListError("encodedList must be a non-empty string")
    return base64.b64decode(_rules({"op": "decode", "encodedList": encoded})["bits"])


# --------------------------------------------------------------------------- #
# Full status check for a credential (verifier side).
# --------------------------------------------------------------------------- #

STATUS_OK = "status_ok"
STATUS_NONE = "no_status"
STATUS_REVOKED = "revoked"
STATUS_SUSPENDED = "suspended"
STATUS_UNAVAILABLE = "status_unavailable"

# A credential may list several status entries; more than this is refused
# rather than fetched.
MAX_STATUS_ENTRIES = 8

_ASSERTION_METHOD = "assertionMethod"


@dataclass(frozen=True)
class StatusCheckResult:
    """
    Outcome of :func:`check_credential_status`.

    Attributes:
      ok: True when the credential may be accepted on status grounds (it has
        no status entry, or every entry was checked and none is set).
      reason: One of ``status_ok``, ``no_status``, ``revoked``, ``suspended``
        or ``status_unavailable``.
      detail: A short fixed explanation for logs. It never contains a fetched
        body or a fetch error message.
    """

    ok: bool
    reason: str
    detail: str = ""


class _Unavailable(Exception):
    """Internal: the status could not be established."""


KeyResolver = Callable[[str, str], Any]
StatusListFetch = Callable[[str], Dict[str, Any]]


def _issuer_id(value: Any) -> Optional[str]:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        inner = value.get("id")
        if isinstance(inner, str) and inner:
            return inner
    return None


def _coerce_ed25519(key: Any) -> Any:
    """An Ed25519PublicKey from the forms a resolver may return, else None."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if isinstance(key, Ed25519PublicKey):
        return key
    raw: Optional[bytes] = None
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        raw = bytes(key)
    elif isinstance(key, str) and key.startswith("z"):
        from vouch.crypto import multikey

        try:
            alg, decoded = multikey.decode(key)
        except (ValueError, TypeError):
            return None
        if alg == "Ed25519":
            raw = decoded
    elif isinstance(key, dict) or hasattr(key, "export_public"):
        import json

        try:
            jwk_dict = json.loads(key.export_public()) if hasattr(key, "export_public") else key
        except (ValueError, TypeError):
            return None
        if jwk_dict.get("kty") == "OKP" and jwk_dict.get("crv") == "Ed25519":
            x = jwk_dict.get("x")
            if isinstance(x, str) and _B64URL_RE.fullmatch(x):
                try:
                    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
                except (binascii.Error, ValueError):
                    return None
    if raw is None or len(raw) != 32:
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        return None


def _coerce_mldsa(key: Any) -> Optional[bytes]:
    """An ML-DSA public key of any level: raw bytes or a "u" Multikey."""
    from vouch.crypto import multikey

    if isinstance(key, (bytes, bytearray)) and multikey.mldsa_algorithm_of_length(len(key)):
        return bytes(key)
    if isinstance(key, str) and key.startswith("u"):
        try:
            alg, decoded = multikey.decode(key)
        except (ValueError, TypeError):
            return None
        if alg in multikey.MLDSA_ALGORITHMS:
            return decoded
    return None


def _coerce_slhdsa128(key: Any) -> Optional[bytes]:
    """An SLH-DSA-SHA2-128s public key: 32 raw bytes or a Multikey string."""
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        return bytes(key)
    if isinstance(key, str):
        from vouch.crypto import multikey

        try:
            alg, decoded = multikey.decode(key)
        except (ValueError, TypeError):
            return None
        if alg == multikey.SLHDSA128 and len(decoded) == 32:
            return decoded
    return None


def _document_key(doc: Any, issuer: str, verification_method: str) -> Any:
    """The key a list proof names in the issuer's DID document: an
    Ed25519PublicKey, or a Multikey string for an ML-DSA or SLH-DSA key.
    None when the method is not one of the issuer's assertionMethod keys."""
    from vouch.crypto import multikey

    ed = doc.get_ed25519_public_key(verification_method)
    if ed is not None:
        return ed
    for algorithm, encode in (
        ("ML-DSA", multikey.encode_mldsa_public),
        (multikey.SLHDSA128, multikey.encode_slhdsa128_public),
    ):
        try:
            return encode(doc.assertion_key(issuer, verification_method, algorithm))
        except ValueError:
            continue
    return None


def default_key_resolver(issuer: str, verification_method: str) -> Any:
    """Resolve the key a status list proof names, for a did:key, did:web or
    did:webvh issuer.

    A did:key carries its key in the identifier. A did:web issuer is resolved
    through its DID document (vouch.did.web, fetched through vouch.net.ssrf), a
    did:webvh issuer through the latest state of its verified log
    (vouch.did.webvh, checked against ``vouch.did.webvh.DEFAULT_RECORD`` so a
    rolled-back log is refused), and the method must be one of the
    document's assertionMethod keys.

    Returns:
        The key (an Ed25519PublicKey; an ML-DSA-44 or SLH-DSA key from a DID
        document comes back as its Multikey string), or None when it cannot
        be resolved.
    """
    if issuer.startswith("did:key:"):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        from vouch.did.key import ed25519_public_from_did_key

        try:
            return Ed25519PublicKey.from_public_bytes(ed25519_public_from_did_key(issuer))
        except (ValueError, TypeError):
            return None
    return _key_in(_issuer_document(issuer), issuer, verification_method)


def _key_in(doc: Any, issuer: str, verification_method: str) -> Any:
    """:func:`_document_key`, or None when there is no usable document."""
    if doc is None:
        return None
    try:
        return _document_key(doc, issuer, verification_method)
    except Exception:  # noqa: BLE001 - an unusable document means "no key"
        return None


def _issuer_document(issuer: str) -> Any:
    """The DID document of a did:web or did:webvh issuer (a did:webvh issuer's
    from the latest state of its verified log), or None when it has none or
    it cannot be read."""
    if not (issuer.startswith("did:web:") or issuer.startswith("did:webvh:")):
        return None
    from vouch.did import web as did_web, webvh as did_webvh

    try:
        if issuer.startswith("did:webvh:"):
            # The latest state of the issuer's verified log.
            doc = did_webvh._resolve_for_verifier(
                issuer, timeout=10.0, record=did_webvh.DEFAULT_RECORD
            ).document
        else:
            doc = did_web.resolve_did_web_sync(issuer)
    except Exception:  # noqa: BLE001 - unresolvable means "no document"
        return None
    return doc if getattr(doc, "id", None) == issuer else None


def _from_the_issuer(
    issuer: str, require_post_quantum: bool, require_suites: List[str]
) -> Tuple[KeyResolver, Tuple[bool, List[str]]]:
    """What a check uses when no ``key_resolver`` is given: the resolver for
    the issuer's keys (as :func:`default_key_resolver` finds them), and the
    proofs a list must carry, with the post-quantum keys the issuer's DID
    document publishes added: a published ML-DSA-44 key requires the ML-DSA-44
    proof, a published SLH-DSA key the SLH-DSA proof. The document is read
    once, so the keys and the proofs asked for come from the same one."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    if issuer.startswith("did:key:"):
        return default_key_resolver, (require_post_quantum, require_suites)
    doc = _issuer_document(issuer)

    def resolver(did: str, verification_method: str) -> Any:
        return _key_in(doc if did == issuer else None, did, verification_method)

    if doc is None:
        return resolver, (require_post_quantum, require_suites)
    # Each published key asks for its own proof, by name: a proof of the other
    # suite does not stand in for it.
    suites = list(require_suites)
    if doc.publishes_mldsa_assertion_key(issuer):
        published = doc.get_mldsa_public_key()
        ml_suite = (
            hybrid.mldsa_suite_of_public(published) if published else hybrid.CRYPTOSUITE_MLDSA44
        )
        if ml_suite not in suites:
            suites.append(ml_suite)
    if doc.publishes_slhdsa128_assertion_key(issuer) and hybrid.CRYPTOSUITE_SLHDSA128 not in suites:
        suites.append(hybrid.CRYPTOSUITE_SLHDSA128)
    return resolver, (require_post_quantum, suites)


def _resolve(key_resolver: KeyResolver, issuer: str, vm: str) -> Any:
    try:
        return key_resolver(issuer, vm)
    except Exception as exc:  # noqa: BLE001 - a failed lookup is "no key"
        raise _Unavailable("no key to check the status list signature with") from exc


def _check_list(
    lst: Any,
    issuer: str,
    key_resolver: KeyResolver,
    now: datetime,
    clock_skew_seconds: Union[int, float],
    require_post_quantum: bool = True,
    require_suites: Optional[List[str]] = None,
) -> None:
    """The core's checks of one fetched list (issuer, window, every proof,
    type, subject, purpose, size and encodedList), with the keys the resolver
    gives for the proofs' verification methods. Raises _Unavailable."""
    from vouch import _corecall

    keys = _list_keys(lst, issuer, key_resolver)
    request = {
        "op": "validate",
        "list": lst,
        "issuer": issuer,
        "now": _time_text(now),
        "clockSkewSeconds": clock_skew_seconds,
        **keys.request(),
    }
    # Always said: the core requires the proof when it is left out.
    request["requirePostQuantum"] = bool(require_post_quantum)
    if require_suites:
        request["requireSuites"] = list(require_suites)
    if keys.missing:
        # Every proof on a list must verify with a key the issuer lists for
        # its assertions: a proof whose key cannot be found is refused.
        raise _Unavailable("no key to check the status list signature with")
    try:
        res = _corecall.call("status_list_rules", request)
    except (_corecall.CoreError, TypeError, ValueError, RecursionError) as exc:
        raise _Unavailable(_corecall.message(exc)) from None
    if res["ok"]:
        return
    raise _Unavailable(res["reason"])


@dataclass
class _ListKeys:
    """The issuer's keys for a list's proofs, one per suite, and whether a key
    a proof names could not be found."""

    ed25519: Optional[bytes] = None
    mldsa: Optional[bytes] = None
    slhdsa128: Optional[bytes] = None
    missing: bool = False

    def request(self) -> Dict[str, Optional[str]]:
        """The keys as the core's status list rules read them."""

        def b64(raw: Optional[bytes]) -> Optional[str]:
            return None if raw is None else base64.b64encode(raw).decode("ascii")

        return {
            "ed25519Key": b64(self.ed25519),
            "mldsaKey": b64(self.mldsa),
            "slhdsa128Key": b64(self.slhdsa128),
        }


def _list_keys(
    lst: Any,
    issuer: Optional[str],
    key_resolver: KeyResolver,
    mldsa_pin: Optional[bytes] = None,
) -> _ListKeys:
    """The issuer's keys for a list's proofs, from the resolver, each proof's
    key read as the kind its cryptosuite needs (Ed25519, ML-DSA-44 or
    SLH-DSA). With ``mldsa_pin`` (the issuer's pinned ML-DSA key), an ML-DSA
    proof is checked with that key only, and the resolver is never asked for
    one. Raises _Unavailable for a list that is not a JSON object."""
    from vouch import _corecall
    from vouch.crypto import data_integrity_hybrid as hybrid
    from vouch.crypto.ed25519_check import raw_public_key

    if not isinstance(lst, dict):
        raise _Unavailable("status list is not a JSON object")
    try:
        needed = _corecall.call("status_list_rules", {"op": "keysNeeded", "list": lst})
    except (_corecall.CoreError, TypeError, ValueError, RecursionError) as exc:
        raise _Unavailable("status list is not a JSON object") from exc
    found = _ListKeys()
    for proof in needed["proofs"]:
        vm = proof["verificationMethod"]
        if not data_integrity.proof_names_issuer(proof, issuer):
            continue  # the core refuses it as not the issuer's
        suite = proof["cryptosuite"]
        if suite in hybrid.MLDSA_LEVEL_OF_SUITE and mldsa_pin is not None:
            key = mldsa_pin
        else:
            try:
                key = key_resolver(issuer, vm)
            except Exception:  # noqa: BLE001 - a failed lookup is "no key"
                key = None
        if suite in hybrid.MLDSA_LEVEL_OF_SUITE:
            raw = _coerce_mldsa(key)
            if raw is None:
                found.missing = True
            elif found.mldsa is None:
                found.mldsa = raw
        elif suite == hybrid.CRYPTOSUITE_SLHDSA128:
            raw = _coerce_slhdsa128(key)
            if raw is None:
                found.missing = True
            elif found.slhdsa128 is None:
                found.slhdsa128 = raw
        elif suite == hybrid.CRYPTOSUITE_EDDSA:
            pk = _coerce_ed25519(key)
            if pk is None:
                found.missing = True
            elif found.ed25519 is None:
                found.ed25519 = raw_public_key(pk)
        # Any other suite has no key here; the core refuses the list.
    return found


def _time_text(moment: datetime) -> str:
    """A protocol time for the core, to the microsecond."""
    whole = timefmt.format_protocol_time(moment)
    micro = timefmt.require_aware(moment).microsecond
    return f"{whole[:-1]}.{micro:06d}Z" if micro else whole


def verify_status_list_signature(
    status_list_credential: Any,
    key_resolver: Optional[KeyResolver] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    *,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
) -> bool:
    """True when a status list credential is signed by the issuer it names.

    Checks the type (an array holding BitstringStatusListCredential), that the
    issuer is a DID (string or ``{id}``), that no validity bound is null, and
    every proof as :func:`check_credential_status` does (assertionMethod, a
    method of the issuer's DID, created and expires, the signature, with the
    key from ``key_resolver``, by default :func:`default_key_resolver`). With
    no ``key_resolver``, the list must also carry a proof for each post-quantum
    key the issuer's DID document lists. It does not judge the list's validity
    window; callers that weigh a snapshot's age (:func:`evaluate_freshness`) do
    that themselves.

    ``mldsa_keys`` (``{DID: ML-DSA public key}``) pins the issuer's ML-DSA
    key. A pinned issuer's list must carry an ML-DSA proof under that key,
    and the key comes from the pin only, never from ``key_resolver``.
    """
    from vouch import _corecall
    from vouch._limits import too_deep

    if not isinstance(status_list_credential, dict) or too_deep(status_list_credential):
        return False
    try:
        timefmt.check_clock_skew(clock_skew_seconds)
        moment = timefmt.resolve_now(now)
    except timefmt.ProtocolTimeError:
        return False
    issuer = _issuer_id(status_list_credential.get("issuer"))
    required: Tuple[bool, List[str]] = (False, [])
    pin: Optional[bytes] = None
    if mldsa_keys is not None and issuer in mldsa_keys:
        pin = _coerce_mldsa(mldsa_keys[issuer])
        if pin is None:
            return False  # a pin that is not an ML-DSA key checks nothing
        from vouch.crypto.data_integrity_hybrid import mldsa_suite_of_public

        required = (True, [mldsa_suite_of_public(pin)])
    if key_resolver is None:
        key_resolver, required = _from_the_issuer(issuer or "", *required)
    try:
        keys = _list_keys(status_list_credential, issuer, key_resolver, pin)
    except _Unavailable:
        return False
    if keys.missing:
        return False  # a key the list's proofs name could not be found
    request = {
        "op": "signature",
        "list": status_list_credential,
        "now": _time_text(moment),
        "clockSkewSeconds": clock_skew_seconds,
        "requirePostQuantum": required[0],
        "requireSuites": required[1] or None,
        **keys.request(),
    }
    try:
        return _corecall.call("status_list_rules", request)["ok"] is True
    except (_corecall.CoreError, TypeError, ValueError, RecursionError):
        return False


def _default_fetch(
    url: str,
    validate: Optional[Callable[[Dict[str, Any]], bool]] = None,
    timeout: Optional[float] = None,
    usable: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Dict[str, Any]:
    from vouch.net.fetch import default_fetcher

    return default_fetcher().get(url, validate=validate, usable=usable, timeout=timeout)


def _time_left(deadline: Optional[float]) -> Optional[float]:
    """Seconds left before ``deadline`` (a monotonic clock value), or None."""
    if deadline is None:
        return None
    return deadline - time.monotonic()


def check_credential_status(
    credential: Dict[str, Any],
    fetch: Optional[StatusListFetch] = None,
    key_resolver: Optional[KeyResolver] = None,
    now: Optional[datetime] = None,
    *,
    clock_skew_seconds: Union[int, float] = 30,
    deadline: Optional[float] = None,
    require_post_quantum: bool = True,
    require_suites: Optional[List[str]] = None,
) -> StatusCheckResult:
    """Check every status entry a credential carries, failing closed.

    For each ``credentialStatus`` entry (one object, or an array of them):

    1. The entry must be a ``BitstringStatusListEntry``. Any other entry type
       cannot be checked, so the result is ``status_unavailable``.
    2. The status list credential is fetched (``fetch(url)``; by default the
       shared :class:`~vouch.net.fetch.StatusListFetcher`, which goes
       through vouch.net.ssrf).
    3. The list's ``issuer`` must equal the credential's issuer, ``now`` must
       fall inside the list's validity window, and every proof on the list
       must use ``proofPurpose: assertionMethod`` with a verificationMethod of
       the issuer's DID and must verify with the key ``key_resolver(issuer,
       verificationMethod)`` returns (by default :func:`default_key_resolver`).
       With no ``key_resolver``, the list must also carry a proof for each
       post-quantum key the issuer's DID document lists.
    4. The strict profile of :func:`verify_status` is applied and the bit read.
       A set ``revocation`` bit gives ``revoked``, a set ``suspension`` bit
       gives ``suspended``; a ``message`` bit does not refuse.

    Any failure along the way gives ``status_unavailable``; nothing is
    cached here, so a later call tries again.

    Args:
        credential: The credential whose status is checked.
        fetch: ``url -> status list credential dict``. Must raise on failure.
        key_resolver: ``(issuer DID, verificationMethod id) -> key``. The key
            may be an Ed25519PublicKey, 32 raw bytes, a JWK (jwcrypto or dict)
            or a Multikey string; for an ML-DSA-44 proof, 1312 raw bytes or a
            Multikey string. It returns None (or raises) when the method is
            not one of the issuer's assertionMethod keys.
        now: The verifier's clock, timezone-aware. Defaults to the current UTC
            time.
        clock_skew_seconds: Tolerance on the list's validity window, 0 to 120.
        deadline: Optional ``time.monotonic()`` value by which every fetch must
            be done (a verifier's fetch budget). Each fetch of the shared
            fetcher gets only the time left, and once it is spent no further
            list is fetched: the result is ``status_unavailable``.
        require_post_quantum: Refuse a list without a verified ML-DSA-44
            proof, as a verifier that requires post-quantum proofs does.
        require_suites: Cryptosuites every list must carry a verified proof
            of (for example ``["eddsa-jcs-2022", "slhdsa128-jcs-2024"]``).

    Returns:
        A :class:`StatusCheckResult`.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``now`` is naive or the skew is out
            of range (a caller error, not a status result).
    """
    moment = timefmt.resolve_now(now)
    timefmt.check_clock_skew(clock_skew_seconds)
    if not isinstance(credential, dict):
        return StatusCheckResult(False, STATUS_UNAVAILABLE, "credential is not an object")
    if "credentialStatus" not in credential:
        return StatusCheckResult(True, STATUS_NONE, "credential carries no status entry")

    raw = credential["credentialStatus"]
    entries: List[Any] = [raw] if isinstance(raw, dict) else raw if isinstance(raw, list) else []
    if not entries:
        return StatusCheckResult(False, STATUS_UNAVAILABLE, "credentialStatus is malformed")
    if len(entries) > MAX_STATUS_ENTRIES:
        return StatusCheckResult(False, STATUS_UNAVAILABLE, "too many credentialStatus entries")
    issuer = _issuer_id(credential.get("issuer"))
    if issuer is None:
        return StatusCheckResult(False, STATUS_UNAVAILABLE, "credential has no issuer")

    if require_suites is not None and (
        isinstance(require_suites, str)
        or not all(isinstance(suite, str) for suite in require_suites)
    ):
        raise TypeError("require_suites must be a list of cryptosuite names")
    required = (require_post_quantum is True, list(require_suites or []))
    resolver = key_resolver
    if resolver is None:
        # Keys come from the issuer's DID document, so the post-quantum keys
        # it publishes are required on its lists.
        resolver, required = _from_the_issuer(issuer, *required)
    if fetch is not None:
        get = fetch
    else:

        def _passes(lst: Dict[str, Any]) -> bool:
            try:
                _check_list(lst, issuer, resolver, moment, clock_skew_seconds, *required)
            except _Unavailable:
                return False
            return True

        def get(url: str) -> Dict[str, Any]:
            # The shared cache only keeps lists whose issuer, window and
            # signature checked out.
            return _default_fetch(url, validate=_passes, timeout=_time_left(deadline))

    lists: Dict[str, Any] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != BITSTRING_STATUS_LIST_ENTRY_TYPE:
            return StatusCheckResult(
                False, STATUS_UNAVAILABLE, "credentialStatus entry type is not supported"
            )
        url = entry.get("statusListCredential")
        if not isinstance(url, str) or not url:
            return StatusCheckResult(False, STATUS_UNAVAILABLE, "credentialStatus is malformed")
        try:
            if url not in lists:
                if deadline is not None and _time_left(deadline) <= 0:
                    raise _Unavailable("the fetch time budget is spent")
                try:
                    lists[url] = get(url)
                except Exception as exc:  # noqa: BLE001 - any fetch failure fails closed
                    raise _Unavailable("status list could not be fetched") from exc
                _check_list(lists[url], issuer, resolver, moment, clock_skew_seconds, *required)
            try:
                is_set = verify_status(credential_status=entry, status_list_credential=lists[url])
            except StatusListError as exc:
                raise _Unavailable("status list does not match the strict profile") from exc
        except _Unavailable as exc:
            return StatusCheckResult(False, STATUS_UNAVAILABLE, str(exc))
        if is_set:
            purpose = entry.get("statusPurpose")
            if purpose == STATUS_PURPOSE_REVOCATION:
                return StatusCheckResult(False, STATUS_REVOKED, "credential is revoked")
            if purpose == STATUS_PURPOSE_SUSPENSION:
                return StatusCheckResult(False, STATUS_SUSPENDED, "credential is suspended")
    return StatusCheckResult(True, STATUS_OK, "every status entry checked")


# --------------------------------------------------------------------------- #
# DTN-aware bounded-staleness revocation freshness.
#
# `verify_status` answers "is this credential revoked, per the status list I am
# holding". A disconnected verifier holds a *snapshot* synced at last contact, so
# that answer is only as trustworthy as the snapshot is fresh. `evaluate_freshness`
# decides whether the snapshot is fresh ENOUGH for the consequence of the action
# being authorized, and fails closed when it is not. It is the verifier-side gate
# specified in docs/dtn-bounded-staleness-revocation.md.
# --------------------------------------------------------------------------- #

# Consequence tiers, ordered by how much a stale revocation view is tolerated.
CONSEQUENCE_ROUTINE = "routine"
CONSEQUENCE_SENSITIVE = "sensitive"
CONSEQUENCE_CRITICAL = "critical"

VALID_CONSEQUENCE_TIERS = (
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
    CONSEQUENCE_CRITICAL,
)

# Default maximum snapshot age each tier will accept. These are policy defaults,
# not protocol constants: a deployment tightens or loosens them per its threat
# model. The tiers and their ordering are the normative part; the numbers are not.
DEFAULT_STALENESS_BUDGETS: Dict[str, timedelta] = {
    CONSEQUENCE_ROUTINE: timedelta(days=30),
    CONSEQUENCE_SENSITIVE: timedelta(hours=24),
    CONSEQUENCE_CRITICAL: timedelta(hours=1),
}


@dataclass(frozen=True)
class FreshnessVerdict:
    """
    Outcome of a bounded-staleness freshness evaluation.

    Attributes:
      allow: Whether the snapshot is fresh enough for the requested tier. This is
        the freshness judgement ONLY; a caller still denies on a set revocation
        bit (`verify_status`) regardless of this verdict.
      tier: The consequence tier the decision was made against (after coercing an
        unknown tier to `critical`).
      reason: Human-readable explanation, suitable for an audit log.
      staleness: Age of the snapshot (now − validFrom), or None when there was no
        usable snapshot.
      budget: The staleness budget applied for `tier`.
    """

    allow: bool
    tier: str
    reason: str
    staleness: Optional[timedelta] = None
    budget: Optional[timedelta] = None


def _snapshot_as_of(snapshot: Any, now: datetime) -> Optional[datetime]:
    """
    Return the snapshot's freshness anchor (`validFrom`), or None if the snapshot
    is unusable: not an object, malformed timestamps, dated in the future, or
    expired past its own `validUntil`. An unusable snapshot is treated as absent
    by the caller (fail-closed).
    """
    if not isinstance(snapshot, dict):
        return None
    vf_raw = snapshot.get("validFrom")
    if vf_raw is None:
        return None
    vu_raw = snapshot.get("validUntil")
    try:
        valid_from = timefmt.parse_protocol_time(vf_raw)
        if timefmt.window_state(now, vf_raw, vu_raw) != "ok":
            # Expired past its own validUntil, inverted, or dated after `now`:
            # a snapshot from the future cannot say how fresh it is.
            return None
    except timefmt.ProtocolTimeError:
        return None
    return valid_from


def evaluate_freshness(
    *,
    tier: str,
    snapshot: Optional[Dict[str, Any]],
    now: Optional[datetime] = None,
    budgets: Optional[Dict[str, timedelta]] = None,
) -> FreshnessVerdict:
    """
    Decide whether a locally-held revocation `snapshot` is fresh enough to
    authorize an action of the given consequence `tier`.

    This is the freshness gate of the DTN bounded-staleness procedure. It does
    NOT verify the snapshot's Data Integrity proof or the target revocation bit;
    the caller MUST do both first (`data_integrity.verify_proof` then
    `verify_status`). This function judges only the snapshot's age against the
    tier budget, and fails closed on every ambiguous state.

    Args:
      tier: One of `routine`, `sensitive`, `critical`. An unknown tier is coerced
        to `critical` (fail-closed by default).
      snapshot: The fetched-at-last-contact `BitstringStatusListCredential` dict,
        whose `validFrom` is the freshness anchor. `None` means the verifier holds
        no revocation view at all. A snapshot past its own `validUntil`, dated
        after `now`, or with a malformed/missing `validFrom`, is treated as absent.
      now: Verifier's trusted clock, timezone-aware (a naive value raises
        vouch.timefmt.ProtocolTimeError). Defaults to current UTC. A verifier
        without a trusted clock cannot compute staleness and SHOULD NOT rely on
        this gate for anything above `routine`.
      budgets: Optional per-tier staleness budgets overriding
        `DEFAULT_STALENESS_BUDGETS`. Missing tiers fall back to the default.

    Returns:
      A `FreshnessVerdict`. `allow` is True only when the snapshot is present,
      usable, and within budget, OR when the tier is `routine` and no usable
      snapshot exists.

    Decision table (snapshot present ≡ present AND usable):

        bit set (checked by caller) → always DENY, independent of this gate
        snapshot present, age ≤ budget         → ALLOW
        snapshot present, age > budget         → DENY (fail-closed)
        snapshot absent, tier == routine       → ALLOW
        snapshot absent, tier  > routine       → DENY (fail-closed)
    """
    if tier not in VALID_CONSEQUENCE_TIERS:
        # An unrecognized consequence is treated as the most consequential.
        tier = CONSEQUENCE_CRITICAL

    budget = DEFAULT_STALENESS_BUDGETS[tier]
    if budgets is not None and tier in budgets:
        budget = budgets[tier]

    moment = timefmt.resolve_now(now)

    as_of = _snapshot_as_of(snapshot, moment) if snapshot is not None else None
    if as_of is None:
        if tier == CONSEQUENCE_ROUTINE:
            return FreshnessVerdict(
                True,
                tier,
                "no usable revocation snapshot; routine tier tolerates it",
                None,
                budget,
            )
        return FreshnessVerdict(
            False,
            tier,
            f"no usable revocation snapshot; {tier} tier fails closed",
            None,
            budget,
        )

    staleness = moment - as_of
    if staleness <= budget:
        return FreshnessVerdict(
            True,
            tier,
            f"snapshot age {_fmt_delta(staleness)} within {tier} budget {_fmt_delta(budget)}",
            staleness,
            budget,
        )
    return FreshnessVerdict(
        False,
        tier,
        f"snapshot age {_fmt_delta(staleness)} exceeds {tier} budget "
        f"{_fmt_delta(budget)}; fails closed",
        staleness,
        budget,
    )


def evaluate_snapshot_freshness(
    *,
    tier: str,
    credential_status: Optional[Dict[str, Any]],
    snapshot: Optional[Dict[str, Any]],
    credential_issuer: str,
    key_resolver: Optional[KeyResolver] = None,
    now: Optional[datetime] = None,
    budgets: Optional[Dict[str, timedelta]] = None,
    clock_skew_seconds: Union[int, float] = 30,
) -> FreshnessVerdict:
    """The verified bounded-staleness gate: signature, issuer, bit, then age.

    Use this instead of calling :func:`evaluate_freshness` on a snapshot you
    have not checked. In order:

    1. The snapshot's signature must verify (:func:`verify_status_list_signature`
       with `key_resolver`) and its issuer must be `credential_issuer`, the
       issuer of the credential being checked. A snapshot that fails either is
       treated as no snapshot at all (so only ``routine`` can still be allowed),
       and the reason says why.
    2. When the credential carries a status entry (`credential_status`), its
       bit is read from the verified snapshot. A set bit always denies. An
       entry that does not fit the snapshot denies. Pass the credential's own
       ``credentialStatus`` here: with `credential_status` None no bit is
       read at all, so a revoked credential would be judged on snapshot age
       alone.
    3. The snapshot's age is judged by :func:`evaluate_freshness`.

    A re-dated or edited snapshot no longer verifies, so it cannot buy itself
    freshness.
    """
    note = ""
    usable = snapshot
    if snapshot is not None:
        if _issuer_id(snapshot.get("issuer") if isinstance(snapshot, dict) else None) != (
            credential_issuer
        ):
            usable, note = None, "the snapshot is not from the credential's issuer"
        elif not verify_status_list_signature(
            snapshot, key_resolver=key_resolver, now=now, clock_skew_seconds=clock_skew_seconds
        ):
            usable, note = None, "the snapshot's signature does not verify"
    if usable is not None and credential_status is not None:
        try:
            revoked = verify_status(
                credential_status=credential_status, status_list_credential=usable
            )
        except StatusListError:
            t = tier if tier in VALID_CONSEQUENCE_TIERS else CONSEQUENCE_CRITICAL
            return FreshnessVerdict(False, t, "status entry does not fit the snapshot")
        if revoked:
            t = tier if tier in VALID_CONSEQUENCE_TIERS else CONSEQUENCE_CRITICAL
            return FreshnessVerdict(False, t, "status bit is set in the verified snapshot")
    verdict = evaluate_freshness(tier=tier, snapshot=usable, now=now, budgets=budgets)
    if note:
        return FreshnessVerdict(
            verdict.allow,
            verdict.tier,
            f"{verdict.reason} ({note})",
            verdict.staleness,
            verdict.budget,
        )
    return verdict


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso(s: str) -> datetime:
    return timefmt.parse_protocol_time(s)


def _fsync_dir(path: str) -> None:
    """Flush a directory entry to disk (POSIX); a no-op where unsupported."""
    import os

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fmt_delta(td: timedelta) -> str:
    total = int(td.total_seconds())
    if total < 3600:
        return f"{total // 60}m"
    if total < 86400:
        return f"{total // 3600}h"
    return f"{total // 86400}d"


__all__ = [
    "DEFAULT_BITSTRING_LENGTH",
    "STATUS_PURPOSE_REVOCATION",
    "STATUS_PURPOSE_SUSPENSION",
    "STATUS_PURPOSE_MESSAGE",
    "VALID_STATUS_PURPOSES",
    "BITSTRING_STATUS_LIST_CREDENTIAL_TYPE",
    "BITSTRING_STATUS_LIST_SUBJECT_TYPE",
    "BITSTRING_STATUS_LIST_ENTRY_TYPE",
    "MULTIBASE_BASE64URL_PREFIX",
    "MAX_DECODED_BITSTRING_BYTES",
    "MAX_STATUS_ENTRIES",
    "STATUS_OK",
    "STATUS_NONE",
    "STATUS_REVOKED",
    "STATUS_SUSPENDED",
    "STATUS_UNAVAILABLE",
    "StatusCheckResult",
    "check_credential_status",
    "verify_status_list_signature",
    "default_key_resolver",
    "decode_bitstring",
    "CONSEQUENCE_ROUTINE",
    "CONSEQUENCE_SENSITIVE",
    "CONSEQUENCE_CRITICAL",
    "VALID_CONSEQUENCE_TIERS",
    "DEFAULT_STALENESS_BUDGETS",
    "FreshnessVerdict",
    "StatusList",
    "StatusListError",
    "FilesystemStatusListStore",
    "build_status_list_credential",
    "build_status_list_entry",
    "verify_status",
    "evaluate_freshness",
    "evaluate_snapshot_freshness",
]
