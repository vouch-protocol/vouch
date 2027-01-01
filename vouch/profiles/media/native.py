"""
Native Vouch Media Signing (Certificate-Free)

.. deprecated::
    This module is DEPRECATED in favor of `vouch/media/c2pa.py` which provides
    C2PA-compliant signing interoperable with Adobe Verify and other industry tools.
    Use `from vouch.profiles.media.c2pa import sign_image, verify_image` instead.

This module signs images with Ed25519 and ML-DSA, without requiring CA certificates.
Uses EXIF/XMP metadata or sidecar files to embed signatures.

Key Benefits:
- No certificates required (just a keypair)
- Fully decentralized (DID-based identity)
- Simple user experience
- Compatible with existing Vouch identity system

Claim Types:
- CAPTURED: Photo taken by this device (requires EXIF proof)
- SIGNED: Person vouches for this image (weaker claim)
- SHARED: Resharing someone else's image (links to chain)

Signature format 3.2: a record has two signatures, Ed25519 (``signature``) and
ML-DSA (``mldsa_signature``). Each covers every field of the
signature record except the two signatures (DID, name, email, key, time,
pixel digest, tier, claim type, chain fields and organisation credentials),
in JCS canonical form under a version label. A verifier takes the public key
from the signer's DID (did:key offline, did:web through its DID document) and
refuses a record whose key is not the DID's key. The ML-DSA key is one you
give, or one the did:web document lists. The record never names it. A record
made with an older version has the Ed25519 signature alone: read it with
``require_post_quantum=False``.

The digest in a 3.2 record covers the whole file, byte for byte, so any
change to the file, including any change to what a browser or viewer could
show, breaks the signature. The record travels beside the image in a
``.vouch`` sidecar file. Records in format 3.1, whose digest covers the
decoded pixels plus a listed set of display settings (orientation, colour
profile and the PNG colour and transparency entries), and records in format
3.0, whose digest covers the pixels only, still verify, with a warning.
Records in the older 2.0 format, which signed only some of the fields and
trusted the key they carried, are refused with a reason that asks for the
image to be signed again.

Everything in the record except the DID is the signer's own claim: a verified
record proves the DID's key signed those claims, not that they are true.

⚠️  DEPRECATION NOTICE: For C2PA-compliant signing, use vouch.profiles.media.c2pa instead.
"""

from __future__ import annotations

import json
import hashlib
import base64
import struct
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Callable, Dict, List, Optional, Tuple, Union
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone, timedelta
from enum import Enum

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

if TYPE_CHECKING:
    from vouch.agent import AgentIdentity
    from vouch.signer import Signer

# Try to import PIL for image manipulation
try:
    from PIL import Image
    from PIL.ExifTags import TAGS

    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


# =============================================================================
# Constants
# =============================================================================

VOUCH_SIGNATURE_VERSION = "3.2"
# What the signature covers is labelled with the format version, so a record
# from one format can never be read as another.
_PAYLOAD_DOMAIN = b"vouch-protocol/media-native/v3\x00"
# Pixel digest versions. Version 2 covers the decoded pixels; version 3 also
# covers the settings that change how a viewer draws them. Version 3 is the
# default of compute_image_hash, which C2PA identities use.
PIXEL_DIGEST_VERSION = 3
_PIXELS_DOMAINS = {
    2: b"vouch-protocol/media-pixels/v2\x00",
    3: b"vouch-protocol/media-pixels/v3\x00",
}
# Digest version 4 covers the whole file, byte for byte. Native records in
# format 3.2 use it.
FILE_DIGEST_VERSION = 4
_FILE_DOMAIN = b"vouch-protocol/media-file/v4\x00"
# The digest version each record format uses.
_RECORD_PIXEL_VERSIONS = {"3.2": FILE_DIGEST_VERSION, "3.1": 3, "3.0": 2}
_EXIF_ORIENTATION = 0x0112
REASON_OLD_FORMAT = (
    "the image was signed in an older Vouch Protocol media format, which did not "
    "cover every field it shows or tie the key to the DID; sign the image again"
)
WARNING_PIXELS_ONLY = (
    "the image was signed in format 3.0, whose digest covers the pixels but not "
    "the orientation or colour settings that change how they are shown; sign the "
    "image again to cover them"
)
WARNING_LISTED_SETTINGS_ONLY = (
    "the image was signed in format 3.1, whose digest covers the pixels and a "
    "listed set of display settings but not the rest of the file, so some changes "
    "to how the image is shown go undetected; sign the image again to cover the "
    "whole file"
)
# The warning a record in an older format verifies with.
_RECORD_WARNINGS = {"3.0": WARNING_PIXELS_ONLY, "3.1": WARNING_LISTED_SETTINGS_ONLY}


def _version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


VOUCH_XMP_NAMESPACE = "http://vouch-protocol.com/xmp/1.0/"
VOUCH_COMMENT_PREFIX = "VOUCH-SIG:"


# =============================================================================
# Claim Types
# =============================================================================


class ClaimType(str, Enum):
    """Type of claim the signer is making about the image."""

    CAPTURED = "captured"  # I took this photo (device attestation)
    SIGNED = "signed"  # I vouch for this image (manual approval)
    SHARED = "shared"  # I'm resharing this (links to chain)


# =============================================================================
# EXIF Analysis
# =============================================================================


@dataclass
class EXIFAnalysis:
    """Analysis of image EXIF data to detect original vs downloaded."""

    has_camera_info: bool = False
    has_gps: bool = False
    has_lens_info: bool = False
    has_timestamp: bool = False
    is_timestamp_recent: bool = False
    camera_make: Optional[str] = None
    camera_model: Optional[str] = None
    capture_time: Optional[str] = None

    @property
    def confidence_score(self) -> float:
        """Score from 0-1 indicating likelihood this is an original capture."""
        score = 0.0
        if self.has_camera_info:
            score += 0.35
        if self.has_gps:
            score += 0.15
        if self.has_lens_info:
            score += 0.15
        if self.has_timestamp:
            score += 0.15
        if self.is_timestamp_recent:
            score += 0.20
        return min(score, 1.0)

    @property
    def is_likely_original(self) -> bool:
        """Returns True if this appears to be an original capture."""
        return self.confidence_score >= 0.5

    @property
    def suggested_claim_type(self) -> ClaimType:
        """Suggest appropriate claim type based on EXIF analysis."""
        if self.confidence_score >= 0.7:
            return ClaimType.CAPTURED
        else:
            return ClaimType.SIGNED


def analyze_exif(image_path: Path) -> EXIFAnalysis:
    """Analyze image EXIF data to determine if it's an original capture."""
    analysis = EXIFAnalysis()

    if not PIL_AVAILABLE:
        return analysis

    try:
        with Image.open(image_path) as img:
            exif = img._getexif()
            if not exif:
                return analysis

            # Build tag name lookup
            exif_dict = {}
            for tag_id, value in exif.items():
                tag_name = TAGS.get(tag_id, str(tag_id))
                exif_dict[tag_name] = value

            # Check camera info
            if exif_dict.get("Make") and exif_dict.get("Model"):
                analysis.has_camera_info = True
                analysis.camera_make = str(exif_dict.get("Make", "")).strip()
                analysis.camera_model = str(exif_dict.get("Model", "")).strip()

            # Check GPS
            if "GPSInfo" in exif_dict:
                analysis.has_gps = True

            # Check lens info
            if exif_dict.get("LensModel") or exif_dict.get("LensMake"):
                analysis.has_lens_info = True

            # Check timestamp
            capture_time = exif_dict.get("DateTimeOriginal") or exif_dict.get("DateTime")
            if capture_time:
                analysis.has_timestamp = True
                analysis.capture_time = str(capture_time)

                # Check if recent (within 24 hours)
                try:
                    # EXIF datetime format: "2024:01:07 12:30:45"
                    dt = datetime.strptime(str(capture_time), "%Y:%m:%d %H:%M:%S")
                    dt = dt.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) - dt < timedelta(hours=24):
                        analysis.is_timestamp_recent = True
                except (ValueError, TypeError):
                    pass

    except Exception:
        pass

    return analysis


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class VouchMediaSignature:
    """Represents a native Vouch signature for media."""

    version: str
    did: str
    display_name: str
    email: Optional[str]
    public_key: str  # Base64-encoded public key
    timestamp: str
    image_hash: str  # 3.2: digest of the file bytes; 3.1 / 3.0: pixel digest
    signature: str  # Base64-encoded Ed25519 signature
    credential_type: str = "FREE"
    claim_type: str = "signed"  # captured/signed/shared
    chain_id: Optional[str] = None  # Unique chain identifier
    chain_depth: int = 0  # 0 = original, 1+ = reshares
    parent_hash: Optional[str] = None  # For shared: parent signature hash
    credentials: Optional[List[Dict[str, Any]]] = None  # Employment credentials from org
    # Base64-encoded ML-DSA signature; None in a record signed with Ed25519 alone
    mldsa_signature: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary. ``mldsa_signature`` is left out of a record
        that has none."""
        data = asdict(self)
        if data["mldsa_signature"] is None:
            del data["mldsa_signature"]
        return data

    def to_json(self) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_json(cls, json_str: str) -> "VouchMediaSignature":
        """Create from JSON string.

        Raises:
            ValueError: the record is not a JSON object with the expected
                fields and types.
        """
        data = json.loads(json_str)
        if not isinstance(data, dict):
            raise ValueError("a media signature record is a JSON object")
        # Handle old signatures without new fields
        data.setdefault("claim_type", "signed")
        data.setdefault("chain_id", None)
        data.setdefault("chain_depth", 0)
        data.setdefault("parent_hash", None)
        data.setdefault("credentials", None)
        data.setdefault("credential_type", "FREE")
        _check_record_types(data)
        return cls(**data)

    def to_comment(self) -> str:
        """Format as image comment (for embedding in JPEG COM marker)."""
        return f"{VOUCH_COMMENT_PREFIX}{self.to_json()}"

    @classmethod
    def from_comment(cls, comment: str) -> Optional["VouchMediaSignature"]:
        """Parse from image comment."""
        if comment.startswith(VOUCH_COMMENT_PREFIX):
            json_str = comment[len(VOUCH_COMMENT_PREFIX) :]
            return cls.from_json(json_str)
        return None

    @property
    def chain_strength(self) -> float:
        """Calculate trust strength based on chain depth."""
        return 1.0 / (1 + 0.2 * self.chain_depth)


_STRING_FIELDS = (
    "version",
    "did",
    "display_name",
    "public_key",
    "timestamp",
    "image_hash",
    "signature",
    "credential_type",
    "claim_type",
)
_OPTIONAL_STRING_FIELDS = ("email", "chain_id", "parent_hash")


def _check_record_types(data: Dict[str, Any]) -> None:
    known = (
        set(_STRING_FIELDS)
        | set(_OPTIONAL_STRING_FIELDS)
        | {
            "chain_depth",
            "credentials",
            "mldsa_signature",
        }
    )
    unknown = set(data) - known
    if unknown:
        raise ValueError("the media signature record has unknown fields")
    for name in _STRING_FIELDS:
        if not isinstance(data.get(name), str):
            raise ValueError(f"the media signature field {name} is not a string")
    for name in _OPTIONAL_STRING_FIELDS:
        if data.get(name) is not None and not isinstance(data[name], str):
            raise ValueError(f"the media signature field {name} is not a string")
    if "mldsa_signature" in data and not isinstance(data["mldsa_signature"], str):
        raise ValueError("the media signature field mldsa_signature is not a string")
    depth = data.get("chain_depth")
    if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
        raise ValueError("the media signature field chain_depth is not a whole number")
    creds = data.get("credentials")
    if creds is not None and (
        not isinstance(creds, list) or not all(isinstance(c, dict) for c in creds)
    ):
        raise ValueError("the media signature field credentials is not a list of objects")


@dataclass
class NativeSignResult:
    """Result of native signing operation."""

    success: bool
    source_path: str
    output_path: str
    signature: Optional[VouchMediaSignature] = None
    sidecar_path: Optional[str] = None
    exif_analysis: Optional[EXIFAnalysis] = None
    warning: Optional[str] = None
    error: Optional[str] = None


@dataclass
class NativeVerifyResult:
    """Result of native verification operation."""

    is_valid: bool
    signature: Optional[VouchMediaSignature] = None
    source: Optional[str] = None  # "embedded" or "sidecar"
    error: Optional[str] = None
    # How the public key was tied to the DID: "did:key", "did:web" or "pinned".
    key_source: Optional[str] = None
    # Set when the record verifies but covers less than a current record.
    warning: Optional[str] = None


# =============================================================================
# Core Functions
# =============================================================================


def compute_image_hash(
    image_path: Union[str, Path, BinaryIO],
    *,
    pixel_version: int = PIXEL_DIGEST_VERSION,
) -> str:
    """
    Compute the SHA-256 digest of what an image shows.

    Version 3 (the default) covers, under a version label:

    - every frame's mode, size and pixel bytes (palette images are expanded
      to RGBA first, so the palette counts), and
    - the settings that change how a viewer draws those pixels, read from the
      first frame: the EXIF orientation (or an XMP ``tiff:Orientation`` when
      EXIF has none), the embedded ICC colour profile, and the PNG gamma,
      chromaticity, sRGB intent and transparency entries.

    Adding, removing or changing any of them changes the digest. Other
    metadata (camera details, comments, the C2PA manifest) does not.
    Because the settings come from the first frame, a multi-page TIFF whose
    later pages carry their own orientation or colour profile is covered for
    its pixels on every page but for those settings on the first page only.

    Version 2 covers the frames only. It is kept so records and identities
    made with it can still be checked.

    Version 4 covers the whole file, byte for byte (see
    :func:`compute_file_digest`). Native records in format 3.2 use it.

    Args:
        image_path: The image, as a path or an open binary file.
        pixel_version: 3 (default), 2, or 4.

    Raises:
        ImportError: Pillow is not installed.
        ValueError: ``pixel_version`` is unknown, or the image carries a
            display setting in a form this function does not read.
    """
    if pixel_version == FILE_DIGEST_VERSION:
        return compute_file_digest(image_path)
    if not PIL_AVAILABLE:
        raise ImportError("Pillow is required for media signing: pip install Pillow")
    domain = _PIXELS_DOMAINS.get(pixel_version)
    if domain is None:
        raise ValueError(f"unknown pixel digest version: {pixel_version}")

    h = hashlib.sha256()
    h.update(domain)
    with Image.open(image_path) as img:
        if pixel_version >= 3:
            img.load()
            display = _display_settings(img)
            h.update(struct.pack(">Q", len(display)))
            h.update(display)
        frames = int(getattr(img, "n_frames", 1) or 1)
        h.update(struct.pack(">I", frames))
        for index in range(frames):
            img.seek(index)
            frame = img.convert("RGBA") if img.mode in ("P", "PA") else img
            mode = frame.mode.encode("ascii")
            width, height = frame.size
            pixels = frame.tobytes()
            h.update(struct.pack(">I", len(mode)))
            h.update(mode)
            h.update(struct.pack(">II", width, height))
            h.update(struct.pack(">Q", len(pixels)))
            h.update(pixels)
    return h.hexdigest()


def compute_file_digest(image_path: Union[str, Path, BinaryIO]) -> str:
    """The SHA-256 digest of a file's exact bytes, under a version label.

    Any change to the file changes it: pixels, metadata, colour and display
    settings, chunk order, and bytes after the image data alike. Native
    records in format 3.2 carry this digest.

    Args:
        image_path: The file, as a path or an open binary file (read from
            its current position to the end).
    """
    h = hashlib.sha256()
    h.update(_FILE_DOMAIN)
    if isinstance(image_path, (str, Path)):
        with open(image_path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
    else:
        for block in iter(lambda: image_path.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _display_settings(img: "Image.Image") -> bytes:
    """The settings that change how ``img`` is shown, as JCS canonical JSON.

    Fields (each null when absent):

    - ``orientation``: the EXIF orientation (1 when absent, -1 when it is
      not a whole number);
    - ``icc_profile``: hex SHA-256 of the ICC profile bytes;
    - ``gamma``: the PNG gamma times 100000, as stored in the file;
    - ``chromaticity``: the eight PNG chromaticity values times 100000;
    - ``srgb``: the PNG sRGB rendering intent;
    - ``transparency``: the transparent colour or palette alpha (integers,
      a list of integers, or hex for bytes).
    """
    from vouch.crypto import jcs

    info = img.info
    orientation = img.getexif().get(_EXIF_ORIENTATION)
    if orientation is None:
        orientation = 1
    elif isinstance(orientation, bool) or not isinstance(orientation, int):
        orientation = -1
    icc = info.get("icc_profile")
    if icc is not None and not isinstance(icc, bytes):
        raise ValueError("the image's colour profile is not in a form that can be read")
    chromaticity = info.get("chromaticity")
    if chromaticity is not None:
        if not isinstance(chromaticity, (tuple, list)):
            raise ValueError("the image's chromaticity is not in a form that can be read")
        chromaticity = [_scaled(value, "chromaticity") for value in chromaticity]
    srgb = info.get("srgb")
    if srgb is not None and (isinstance(srgb, bool) or not isinstance(srgb, int)):
        raise ValueError("the image's sRGB intent is not in a form that can be read")
    gamma = info.get("gamma")
    settings = {
        "orientation": orientation,
        "icc_profile": hashlib.sha256(icc).hexdigest() if icc else None,
        "gamma": None if gamma is None else _scaled(gamma, "gamma"),
        "chromaticity": chromaticity,
        "srgb": srgb,
        "transparency": _transparency(info.get("transparency")),
    }
    return jcs.canonicalize(settings)


def _scaled(value: Any, name: str) -> int:
    """A PNG gamma or chromaticity value back as the integer the file stores."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        raise ValueError(f"the image's {name} is not in a form that can be read")
    return int(round(value * 100000))


def _transparency(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, (tuple, list)) and all(
        isinstance(v, int) and not isinstance(v, bool) for v in value
    ):
        return list(value)
    raise ValueError("the image's transparency is not in a form that can be read")


def signature_payload(signature: VouchMediaSignature) -> bytes:
    """The bytes each signature of a format 3.0, 3.1 or 3.2 record covers: a
    version label, then every field of the record except ``signature`` and
    ``mldsa_signature``, in JCS canonical form."""
    from vouch.crypto import jcs

    fields = signature.to_dict()
    fields.pop("signature", None)
    fields.pop("mldsa_signature", None)
    return _PAYLOAD_DOMAIN + jcs.canonicalize(fields)


def _did_key_public_bytes(did: str) -> Optional[bytes]:
    from vouch.verifier import _resolve_did_key

    key = _resolve_did_key(did)
    if key is None:
        return None
    return key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def _did_web_keys(did: str, algorithm: str, timeout: float) -> List[bytes]:
    """The keys of ``algorithm`` the did:web document lists for assertions."""
    from vouch.did import web as did_web

    doc = did_web.resolve_did_web_sync(did, timeout=timeout)
    if doc is None or doc.id != did:
        return []
    keys = []
    for vm_id in doc._assertion_ids(did):
        try:
            keys.append(doc.assertion_key(did, vm_id, algorithm))
        except ValueError:
            continue
    return keys


def _did_web_has_key(did: str, raw: bytes, timeout: float) -> bool:
    """True when the did:web document lists ``raw`` as one of the DID's
    Ed25519 assertion keys."""
    return raw in _did_web_keys(did, "Ed25519", timeout)


def _mldsa_verifies(raw: bytes, payload: bytes, signature: str) -> bool:
    """Whether ``signature`` (standard base64) is the ML-DSA signature of the
    key ``raw`` over ``payload``."""
    from vouch import _core
    from vouch.crypto.data_integrity_hybrid import MLDSA_SIZES, mldsa87_on

    if len(raw) == MLDSA_SIZES[87][0] and not mldsa87_on():
        return False
    try:
        signed = base64.b64decode(signature, validate=True)
    except ValueError:
        return False
    if base64.b64encode(signed).decode("ascii") != signature:
        return False
    return _core.mldsa_verify_proof(raw, payload, signed)


def _second_signature_problem(
    signature: VouchMediaSignature,
    mldsa_key: Optional[bytes],
    allow_did_resolution: bool,
    timeout: float,
) -> Optional[str]:
    """Why the record's ML-DSA signature does not hold, or None. The key is the
    one given, else one the signer's did:web document lists. The record never
    names it, and a did:key names the Ed25519 key alone."""
    from vouch.crypto.record_proofs import MLDSA_KEY_MISSING, POST_QUANTUM_REQUIRED

    if signature.mldsa_signature is None:
        return POST_QUANTUM_REQUIRED
    keys = [] if mldsa_key is None else [mldsa_key]
    if not keys and allow_did_resolution and signature.did.startswith("did:web:"):
        try:
            keys = _did_web_keys(signature.did, "ML-DSA", timeout)
        except Exception:  # noqa: BLE001 - an unresolvable DID has no key
            return "the signer's DID document could not be read"
    if not keys:
        return MLDSA_KEY_MISSING
    payload = signature_payload(signature)
    if any(_mldsa_verifies(raw, payload, signature.mldsa_signature) for raw in keys):
        return None
    return "Signature verification failed"


def _signing_keys(
    private_key: Any, did: str, mldsa_keypair: Any, post_quantum: Any
) -> Tuple[Ed25519PrivateKey, Optional[Tuple[bytes, bytes]]]:
    """The Ed25519 key and the ML-DSA key pair (None with
    ``post_quantum=False``) to sign with. ``private_key`` is the Ed25519 key, or
    what holds both: a :class:`vouch.Signer` or a :class:`vouch.AgentIdentity`.

    Raises:
        ValueError: a key is missing or held elsewhere, or is another DID's.
    """
    from vouch.crypto import data_integrity_hybrid, record_proofs

    record_proofs.check_rule(post_quantum, "post_quantum")
    signer = getattr(private_key, "signer", private_key)
    if callable(getattr(signer, "_ensure_mldsa_keypair", None)):
        if signer.get_did() != did:
            raise ValueError(f"the signer is {signer.get_did()}, and the record names {did}")
        if mldsa_keypair is not None:
            raise ValueError("the signer holds its own ML-DSA key: leave mldsa_keypair out")
        if signer._raw_priv is None:
            raise ValueError(
                f"the key of {did} is held elsewhere, and a picture is signed with a key in "
                "this process"
            )
        private_key = signer._raw_priv
        if post_quantum:
            signer._ensure_mldsa_keypair()  # no key: says how to add one, or to opt out
            mldsa_keypair = (signer._mldsa_public, signer._mldsa_secret)
    record_proofs.need_keypair(did, post_quantum, mldsa_keypair, ValueError)
    if not post_quantum:
        return private_key, None
    public, _secret = mldsa_keypair
    if len(public) == data_integrity_hybrid.MLDSA_SIZES[87][0] and (
        not data_integrity_hybrid.mldsa87_on()
    ):
        raise ValueError(data_integrity_hybrid.REASON_SUITE_NOT_DEFINED)
    return private_key, mldsa_keypair


def _key_problem(
    signature: VouchMediaSignature,
    raw: bytes,
    public_key: Optional[Ed25519PublicKey],
    allow_did_resolution: bool,
    timeout: float,
) -> Tuple[Optional[str], Optional[str]]:
    """``(problem, key_source)``: why the record's key is not the DID's key,
    or None and how the key was tied to the DID."""
    did = signature.did
    if did.startswith("did:key:"):
        expected = _did_key_public_bytes(did)
        if expected is None:
            return "the signer's did:key does not decode to an Ed25519 key", None
        if expected != raw:
            return "the signature's key is not the key of the signer's DID", None
        source = "did:key"
    else:
        source = None
    if public_key is not None:
        pinned = public_key.public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        if pinned != raw:
            return "the signature's key is not the public key given", None
        return None, source or "pinned"
    if source is not None:
        return None, source
    if did.startswith("did:web:"):
        if not allow_did_resolution:
            return "the signer's did:web key cannot be checked offline", None
        try:
            found = _did_web_has_key(did, raw, timeout)
        except Exception:  # noqa: BLE001 - an unresolvable DID has no key
            return "the signer's DID document could not be read", None
        if not found:
            return "the signature's key is not listed in the signer's DID document", None
        return None, "did:web"
    return "the signer's DID is not a did:key or did:web", None


def sign_image_native(
    source_path: Union[str, Path],
    private_key: Union[Ed25519PrivateKey, "Signer", "AgentIdentity"],
    did: str,
    display_name: str,
    email: Optional[str] = None,
    credential_type: str = "FREE",
    output_path: Optional[Union[str, Path]] = None,
    embed_in_image: bool = False,
    create_sidecar: bool = True,
    claim_type: Optional[ClaimType] = None,
    parent_signature: Optional[VouchMediaSignature] = None,
    credentials: Optional[List[Dict[str, Any]]] = None,  # Org credentials
    *,
    mldsa_keypair: Optional[Tuple[bytes, bytes]] = None,
    post_quantum: bool = True,
) -> NativeSignResult:
    """
    Sign an image with both keys, Ed25519 and ML-DSA (no certificates needed).

    Args:
        source_path: Path to source image
        private_key: The signer (a ``vouch.Signer`` or ``vouch.AgentIdentity``),
            which holds both keys, or its Ed25519 private key alone
        did: Signer's DID (e.g., "did:key:z6Mk...")
        display_name: Human-readable name
        email: Optional email address
        credential_type: "FREE" or "PRO"
        output_path: Output path (default: source_signed.ext)
        embed_in_image: Whether to embed signature in image (PNG only)
        create_sidecar: Whether to create .vouch sidecar file (recommended)
        claim_type: Type of claim (captured/signed/shared) - auto-detected if None
        parent_signature: For SHARED claims, the parent signature
        credentials: List of org credentials (EmploymentCredential dicts)
        mldsa_keypair: The signer's ML-DSA key pair ``(public, secret)``, when
            ``private_key`` is the Ed25519 key alone
        post_quantum: Sign with both keys (the default). False signs with the
            Ed25519 key alone, and a reader then needs
            ``require_post_quantum=False``

    Returns:
        NativeSignResult with signature details. A signer with no ML-DSA key is
        refused: ``error`` says how to add one.
    """
    source_path = Path(source_path)
    warning = None

    if not source_path.exists():
        return NativeSignResult(
            success=False,
            source_path=str(source_path),
            output_path="",
            error=f"File not found: {source_path}",
        )

    try:
        private_key, mldsa_keypair = _signing_keys(private_key, did, mldsa_keypair, post_quantum)
    except ValueError as e:
        return NativeSignResult(
            success=False, source_path=str(source_path), output_path="", error=str(e)
        )

    if isinstance(did, str) and did.startswith("did:key:"):
        own = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        if _did_key_public_bytes(did) != own:
            return NativeSignResult(
                success=False,
                source_path=str(source_path),
                output_path="",
                error="the private key is not the key of the did:key given",
            )

    # Analyze EXIF data
    exif_analysis = analyze_exif(source_path)

    # Determine claim type
    if claim_type is None:
        claim_type = exif_analysis.suggested_claim_type

    # Validate claim type against EXIF
    if claim_type == ClaimType.CAPTURED and not exif_analysis.is_likely_original:
        warning = (
            f"⚠️  This image appears to be downloaded (EXIF score: {exif_analysis.confidence_score:.0%}). "
            f"Using 'signed' claim instead of 'captured'."
        )
        claim_type = ClaimType.SIGNED

    # Handle chain for SHARED claims
    chain_id = None
    chain_depth = 0
    parent_hash = None

    if claim_type == ClaimType.SHARED:
        if parent_signature:
            # Continue existing chain
            chain_id = parent_signature.chain_id or f"vouch:chain:{uuid.uuid4().hex[:12]}"
            chain_depth = parent_signature.chain_depth + 1
            parent_hash = hashlib.sha256(parent_signature.signature.encode()).hexdigest()[:16]
        else:
            return NativeSignResult(
                success=False,
                source_path=str(source_path),
                output_path="",
                error="SHARED claim requires parent_signature",
            )
    else:
        # New chain for captured/signed
        chain_id = f"vouch:chain:{uuid.uuid4().hex[:12]}"
        chain_depth = 0

    # Generate output path
    if output_path is None:
        output_path = source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
    output_path = Path(output_path)

    try:
        # Copy source to output first (lossless copy)
        import shutil

        shutil.copy2(source_path, output_path)

        # The file must be an image this module can read; the record then
        # covers the output file byte for byte.
        compute_image_hash(output_path)
        image_hash = compute_file_digest(output_path)

        # Get timestamp
        timestamp = datetime.now(timezone.utc).isoformat()

        # Get public key
        public_key_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        public_key_b64 = base64.b64encode(public_key_bytes).decode("ascii")

        # Build the record, then sign every field of it with each key.
        vouch_sig = VouchMediaSignature(
            version=VOUCH_SIGNATURE_VERSION,
            did=did,
            display_name=display_name,
            email=email,
            public_key=public_key_b64,
            timestamp=timestamp,
            image_hash=image_hash,
            signature="",
            credential_type=credential_type,
            claim_type=claim_type.value if isinstance(claim_type, ClaimType) else claim_type,
            chain_id=chain_id,
            chain_depth=chain_depth,
            parent_hash=parent_hash,
            credentials=credentials,
        )
        _check_record_types(vouch_sig.to_dict())
        payload = signature_payload(vouch_sig)
        vouch_sig.signature = base64.b64encode(private_key.sign(payload)).decode("ascii")
        if mldsa_keypair is not None:
            from vouch import _core

            second = _core.mldsa_sign_proof(mldsa_keypair[1], payload)
            vouch_sig.mldsa_signature = base64.b64encode(second).decode("ascii")
            if not _mldsa_verifies(mldsa_keypair[0], payload, vouch_sig.mldsa_signature):
                raise ValueError("mldsa_keypair is not one ML-DSA key pair (public, secret)")

        sidecar_path = None

        # Create sidecar file (recommended - always works)
        if create_sidecar:
            sidecar_path = output_path.with_suffix(output_path.suffix + ".vouch")
            sidecar_path.write_text(vouch_sig.to_json())

        # Embed in image if requested (only for PNG, not JPEG)
        if embed_in_image and PIL_AVAILABLE:
            if output_path.suffix.lower() == ".png":
                # TODO: Implement _embed_signature_in_png
                # For now, embedding in PNG is not implemented - use sidecar
                pass
            else:
                # For JPEG, embedding changes pixel data, so we skip it
                pass

        return NativeSignResult(
            success=True,
            source_path=str(source_path),
            output_path=str(output_path),
            signature=vouch_sig,
            sidecar_path=str(sidecar_path) if sidecar_path else None,
            exif_analysis=exif_analysis,
            warning=warning,
        )

    except Exception as e:
        return NativeSignResult(
            success=False,
            source_path=str(source_path),
            output_path=str(output_path),
            error=str(e),
        )


def verify_image_native(
    image_path: Union[str, Path],
    sidecar_path: Optional[Union[str, Path]] = None,
    *,
    public_key: Optional[Union[Ed25519PublicKey, "Signer", "AgentIdentity"]] = None,
    allow_did_resolution: bool = True,
    timeout: float = 10.0,
    min_version: Optional[str] = None,
    mldsa_public_key: Optional[Union[bytes, str]] = None,
    require_post_quantum: bool = True,
) -> NativeVerifyResult:
    """
    Verify a natively-signed image.

    Checks both embedded signature and sidecar file. The record must be in
    format 3.2, 3.1 or 3.0; its public key must be the signer DID's key
    (did:key offline, did:web through its DID document, or ``public_key``
    when you pin one); both signatures, Ed25519 and ML-DSA, must cover the
    whole record; and the image must still match the signed digest. A 3.2 digest covers the whole
    file byte for byte. A 3.1 digest covers the pixels and a listed set of
    display settings, and a 3.0 digest covers the pixels only, so a 3.1 or
    3.0 record that verifies comes back with ``warning`` set.

    An older record keeps verifying because files signed before 3.2 are still
    around. The catch is that a 3.1 or 3.0 sidecar also verifies a copy whose
    display settings were edited outside the listed set. To accept only
    records that cover the whole file, pass ``min_version="3.2"`` (strict
    mode): an older record then fails with an error naming its format.

    Args:
        image_path: Path to image
        sidecar_path: Optional path to sidecar file
        public_key: Optional pinned Ed25519 key for the signer (for a did:web
            signer checked offline). The record's key must equal it. The signer
            itself (a ``vouch.Signer`` or ``vouch.AgentIdentity``) gives both
            its keys.
        allow_did_resolution: Fetch a did:web document to find the keys
            (default True).
        timeout: Seconds to wait for a DID document.
        min_version: The oldest record format accepted ("3.0", "3.1" or
            "3.2"). None (the default) accepts all three.
        mldsa_public_key: The signer's ML-DSA key (raw bytes or a "u"
            Multikey). A did:key names the Ed25519 key alone, so for one it is
            needed: the signer prints it with ``vouch whoami --mldsa-key``. A
            did:web document lists its own.
        require_post_quantum: Ask for both signatures (the default). False
            checks the Ed25519 signature alone, which reads a record made with
            an older version.

    Returns:
        NativeVerifyResult with verification status. ``error`` is
        ``post_quantum_required`` for a record with one signature, and
        ``mldsa_key_missing`` when there is no key to check the second with.

    Raises:
        ValueError: ``min_version`` is not a known record format,
            ``require_post_quantum`` is not True or False, or
            ``mldsa_public_key`` is not an ML-DSA public key.
    """
    from vouch.crypto import record_proofs

    record_proofs.check_rule(require_post_quantum)
    mldsa_raw = record_proofs.mldsa_raw(mldsa_public_key)
    return _verify_image(
        image_path,
        sidecar_path,
        public_key=public_key,
        allow_did_resolution=allow_did_resolution,
        timeout=timeout,
        min_version=min_version,
        mldsa_key_of=lambda did: mldsa_raw,
        require_post_quantum=require_post_quantum,
        option=record_proofs.READ_ONE_SIGNATURE,
    )


def _verify_image(
    image_path: Union[str, Path],
    sidecar_path: Optional[Union[str, Path]],
    *,
    public_key: Any,
    allow_did_resolution: bool,
    timeout: float,
    min_version: Optional[str],
    mldsa_key_of: Callable[[str], Optional[bytes]],
    require_post_quantum: bool,
    option: str,
) -> NativeVerifyResult:
    """:func:`verify_image_native`, with the ML-DSA key looked up by the
    signer's DID (``mldsa_key_of``) and ``option`` as how this caller reads a
    record with one signature."""
    from vouch.crypto import record_proofs

    if min_version is not None and min_version not in _RECORD_PIXEL_VERSIONS:
        raise ValueError(
            f"min_version must be one of {sorted(_RECORD_PIXEL_VERSIONS)}, not {min_version!r}"
        )
    image_path = Path(image_path)

    if not image_path.exists():
        return NativeVerifyResult(
            is_valid=False,
            error=f"File not found: {image_path}",
        )

    # Try to find signature
    vouch_sig = None
    source = None

    # Check embedded signature first
    if PIL_AVAILABLE:
        vouch_sig = _extract_signature_from_image(image_path)
        if vouch_sig:
            source = "embedded"

    # Check sidecar file
    if vouch_sig is None:
        if sidecar_path is None:
            sidecar_path = image_path.with_suffix(image_path.suffix + ".vouch")
        else:
            sidecar_path = Path(sidecar_path)

        if sidecar_path.exists():
            try:
                vouch_sig = VouchMediaSignature.from_json(sidecar_path.read_text())
                source = "sidecar"
            except Exception:
                pass

    if vouch_sig is None:
        return NativeVerifyResult(
            is_valid=False,
            error="No Vouch signature found (checked embedded and sidecar)",
        )

    if vouch_sig.version not in _RECORD_PIXEL_VERSIONS:
        return NativeVerifyResult(
            is_valid=False, signature=vouch_sig, source=source, error=REASON_OLD_FORMAT
        )
    if min_version is not None and _version_key(vouch_sig.version) < _version_key(min_version):
        return NativeVerifyResult(
            is_valid=False,
            signature=vouch_sig,
            source=source,
            error=(
                f"the image was signed in format {vouch_sig.version}, older than the "
                f"format {min_version} this check requires; sign the image again"
            ),
        )

    try:
        from vouch.crypto.ed25519_check import WeakKeyError, public_key_from_bytes

        try:
            raw = base64.b64decode(vouch_sig.public_key, validate=True)
            public_key_from_bytes(raw)
        except (ValueError, WeakKeyError):
            return NativeVerifyResult(
                is_valid=False,
                signature=vouch_sig,
                source=source,
                error="the signature's public key is not a usable Ed25519 key",
            )
        if public_key is not None and not isinstance(public_key, Ed25519PublicKey):
            # The signer names both its keys, for its own DID only.
            from vouch.verifier import _coerce_ed25519_public_key

            own_key, own_mldsa = record_proofs.signer_keys(public_key, party=vouch_sig.did)
            public_key = None if own_key is None else _coerce_ed25519_public_key(own_key)
            if public_key is None:
                return NativeVerifyResult(
                    is_valid=False,
                    signature=vouch_sig,
                    source=source,
                    error="the signature's key is not the public key given",
                )
            own_raw = record_proofs.mldsa_raw(own_mldsa)
        else:
            own_raw = None
        problem, key_source = _key_problem(
            vouch_sig, raw, public_key, allow_did_resolution, timeout
        )
        if problem is not None:
            return NativeVerifyResult(
                is_valid=False, signature=vouch_sig, source=source, error=problem
            )

        # Verify the signatures
        is_valid = _verify_signature(image_path, vouch_sig)
        if is_valid and require_post_quantum:
            problem = _second_signature_problem(
                vouch_sig,
                mldsa_key_of(vouch_sig.did) or own_raw,
                allow_did_resolution,
                timeout,
            )
            if problem is not None:
                record_proofs.note(problem, vouch_sig.did, option=option)
                return NativeVerifyResult(
                    is_valid=False, signature=vouch_sig, source=source, error=problem
                )

        warning = _RECORD_WARNINGS.get(vouch_sig.version) if is_valid else None
        return NativeVerifyResult(
            is_valid=is_valid,
            signature=vouch_sig,
            source=source,
            error=None if is_valid else "Signature verification failed",
            key_source=key_source if is_valid else None,
            warning=warning,
        )

    except Exception as e:
        return NativeVerifyResult(
            is_valid=False,
            signature=vouch_sig,
            source=source,
            error=str(e),
        )


# =============================================================================
# Helper Functions
# =============================================================================


def _embed_signature_in_image(
    source_path: Path,
    output_path: Path,
    signature: VouchMediaSignature,
) -> None:
    """Embed signature in image EXIF comment field."""
    with Image.open(source_path) as img:
        # Get existing EXIF data
        exif = img.getexif()

        # Add signature as EXIF UserComment (tag 0x9286)
        # We use ImageDescription (tag 0x010E) as fallback
        comment = signature.to_comment()

        # For JPEG, we can add the signature as a comment
        if source_path.suffix.lower() in (".jpg", ".jpeg"):
            # Add to EXIF
            exif[0x010E] = comment  # ImageDescription
            img.save(output_path, exif=exif, quality=95)
        elif source_path.suffix.lower() == ".png":
            # For PNG, use pnginfo
            from PIL import PngImagePlugin

            pnginfo = PngImagePlugin.PngInfo()
            pnginfo.add_text("Vouch-Signature", signature.to_json())
            img.save(output_path, pnginfo=pnginfo)
        else:
            # For other formats, just copy
            img.save(output_path)


def _extract_signature_from_image(image_path: Path) -> Optional[VouchMediaSignature]:
    """Extract embedded Vouch signature from image."""
    try:
        with Image.open(image_path) as img:
            # Check EXIF
            exif = img.getexif()
            if exif:
                # Check ImageDescription
                if 0x010E in exif:
                    desc = exif[0x010E]
                    sig = VouchMediaSignature.from_comment(desc)
                    if sig:
                        return sig

            # Check PNG text chunks
            if hasattr(img, "text") and "Vouch-Signature" in img.text:
                return VouchMediaSignature.from_json(img.text["Vouch-Signature"])

            # Check info dict
            if hasattr(img, "info") and "Vouch-Signature" in img.info:
                return VouchMediaSignature.from_json(img.info["Vouch-Signature"])

    except Exception:
        pass

    return None


def _verify_signature(image_path: Path, signature: VouchMediaSignature) -> bool:
    """Verify the Ed25519 signature over the whole record, then the pixels.

    The caller has already checked that the record's key is the DID's key.
    """
    from cryptography.exceptions import InvalidSignature

    from vouch.crypto.ed25519_check import WeakKeyError, check_signature, public_key_from_bytes

    try:
        public_key = public_key_from_bytes(base64.b64decode(signature.public_key, validate=True))
        signature_bytes = base64.b64decode(signature.signature, validate=True)
        check_signature(signature_bytes)
        public_key.verify(signature_bytes, signature_payload(signature))
    except (ValueError, WeakKeyError, InvalidSignature):
        return False

    # The digest version follows the record's format.
    pixel_version = _RECORD_PIXEL_VERSIONS[signature.version]
    return compute_image_hash(image_path, pixel_version=pixel_version) == signature.image_hash


# =============================================================================
# Key Generation Helpers
# =============================================================================


def generate_keypair() -> Tuple[Ed25519PrivateKey, str]:
    """
    Generate a new Ed25519 keypair and DID. It has no ML-DSA key, so
    :func:`sign_image_native` takes it with ``post_quantum=False`` only. For an
    identity with both keys, use
    ``vouch.AgentIdentity.from_keypair(vouch.generate_identity())``.

    Returns:
        Tuple of (private_key, did)
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Create did:key from public key
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    # did:key uses multibase/multicodec encoding
    # Ed25519 public key multicodec prefix is 0xED01
    import base58

    multicodec_bytes = bytes([0xED, 0x01]) + public_bytes
    did = f"did:key:z{base58.b58encode(multicodec_bytes).decode('ascii')}"

    return private_key, did


def truncate_did(did: str, prefix_len: int = 12, suffix_len: int = 4) -> str:
    """
    Truncate a DID for display purposes.

    Example:
        did:key:z6MkvweFGBZYakNE2yGkVRCnuUgqeQvAPp6KAzTBjwtKzSKy
        → did:key:z6MkvweF...zSKy

    Args:
        did: Full DID string
        prefix_len: Characters to show after 'did:key:'
        suffix_len: Characters to show at end

    Returns:
        Truncated DID string
    """
    if not did or len(did) <= prefix_len + suffix_len + 10:
        return did

    # Find the key part after 'did:key:' or similar
    if ":" in did:
        parts = did.split(":")
        if len(parts) >= 3:
            method = ":".join(parts[:2])  # 'did:key'
            key = parts[2]  # 'z6Mkv...'
            if len(key) > prefix_len + suffix_len + 3:
                return f"{method}:{key[:prefix_len]}...{key[-suffix_len:]}"

    return did


def generate_verify_shortlink(signature: VouchMediaSignature, base_url: str | None = None) -> str:
    """
    Generate a verification shortlink for a signature.

    The shortlink contains a hash of the signature that can be used
    to look up the full verification details.

    Args:
        signature: The VouchMediaSignature object
        base_url: Base URL for shortlink (default: vouch.profiles.media.config.SHORTLINK_DOMAIN)

    Returns:
        Verification shortlink (e.g., "https://vch.sh/abc12345")
    """
    from vouch.profiles.media.config import SHORTLINK_DOMAIN

    # Use provided base_url or default from config
    domain = (base_url or SHORTLINK_DOMAIN).rstrip("/")

    # Create a short ID from signature hash (8 chars)
    sig_hash = hashlib.sha256(signature.signature.encode()).hexdigest()[:8]
    return f"{domain}/{sig_hash}"
