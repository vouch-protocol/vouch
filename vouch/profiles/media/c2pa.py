# vouch/profiles/media/c2pa.py
"""
C2PA Integration for Vouch Protocol

This module provides Content Authenticity Initiative (C2PA) compliant
media signing and verification, enabling cryptographic proof of
image/video provenance using the industry standard.

Key Features:
- Signs images with embedded C2PA manifests
- Adds vouch.identity assertions to manifests
- Verifies C2PA manifests and extracts signer info
- Compatible with Adobe Photoshop, Lightroom, etc.

What verification means here:
- Only a manifest embedded in the file is read. A file that points to a
  manifest stored somewhere else is refused, and nothing is fetched.
- A manifest is valid only when the C2PA reader says its state is "Valid" or
  "Trusted" and reports no failure codes. "Valid" means the claim signature
  and the content hashes check out; "Trusted" also means the signing
  certificate chains to a trust anchor. Current c2pa releases report a
  certificate that chains to no trust anchor as a failure
  (``signingCredential.untrusted``). Pass ``trust_anchors`` (PEM CA
  certificates) to trust a CA, for example the test CA that
  :func:`generate_self_signed_certificate` makes. Nothing extra is trusted
  by default. With c2pa 0.29 and later this applies to every manifest: one
  signed with a certificate from a real CA, or by the media bridge, is also
  invalid (``signingCredential.untrusted``) until its CA is in
  ``trust_anchors``. To check manifests from real cameras and editing tools,
  pass the PEM file of the C2PA trust list as ``trust_anchors``.
- The DID and name in a vouch.identity assertion are reported as the signer
  only when a Vouch Protocol credential issued by that DID (and checked
  against the DID's own key) ties them to this file. Anyone can write any DID
  into a manifest; without that credential the identity is reported as an
  unverified claim.
- In the current identity format (version 2) the credential ties the
  identity to the manifest it sits in: the certificate that signed the C2PA
  claim (whose key must have made the manifest's signature), the manifest's title and claim generator, and, for images, what the
  image shows (pixels, orientation and colour settings). Copying the
  identity into another manifest makes it unverified.
- Identities in the older format (version 1) tie the identity to the image's
  pixels only. They still verify, but the title, claim generator and signing
  time next to them are reported in ``unverified_fields``, and a warning says
  the image's orientation and colour settings are not covered.
"""

import base64
import hashlib
import io
import json
import re
import tempfile
import warnings
from pathlib import Path
from typing import Optional, Dict, Any, List, Mapping, Union
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

try:
    import c2pa

    C2PA_AVAILABLE = True
except (ImportError, SyntaxError):
    # SyntaxError: c2pa-python uses match statements (Python 3.10+)
    C2PA_AVAILABLE = False

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class VouchIdentity:
    """Represents a Vouch identity assertion in C2PA manifest."""

    did: str
    display_name: str
    email: Optional[str] = None
    credential_type: str = "FREE"  # FREE or PRO
    issued_at: Optional[str] = None
    expires_at: Optional[str] = None
    # A Vouch Protocol credential issued by ``did`` that ties the fields
    # above to the file and its manifest (see :func:`bind_identity`).
    vouch_credential: Optional[Dict[str, Any]] = None
    # The identity format: 2 for identities made by :func:`bind_identity`,
    # None (read as 1) for the older format.
    identity_version: Optional[int] = None

    def to_assertion(self) -> Dict[str, Any]:
        """Convert to C2PA assertion format."""
        data: Dict[str, Any] = {
            "did": self.did,
            "display_name": self.display_name,
            "email": self.email,
            "credential": {
                "type": self.credential_type,
                "issued_at": self.issued_at or datetime.now(timezone.utc).isoformat(),
                "expires_at": self.expires_at,
            },
        }
        if self.identity_version is not None:
            data["identity_version"] = self.identity_version
        if self.vouch_credential is not None:
            data["vouch_credential"] = self.vouch_credential
        return {"label": "vouch.identity", "data": data}


# What an identity credential binds, under a version label.
# Version 1: the identity fields and the image's pixels (pixel digest v2).
# Version 2: the identity fields, the kind of media, what the file shows (for
# images, pixel digest v3), the certificate that signed the C2PA claim, and
# the manifest's title and claim generator.
IDENTITY_RESOURCE_PREFIX = "media:c2pa-identity:v1:sha256:"
IDENTITY_RESOURCE_PREFIX_V2 = "media:c2pa-identity:v2:sha256:"
_IDENTITY_DOMAIN = b"vouch-protocol/c2pa-identity/v1\x00"
_IDENTITY_DOMAIN_V2 = b"vouch-protocol/c2pa-identity/v2\x00"
IDENTITY_VERSION = 2
MEDIA_KINDS = ("image", "audio")
DEFAULT_IDENTITY_VALID_SECONDS = 365 * 24 * 60 * 60
_GOOD_STATES = ("Valid", "Trusted")
_IDENTITY_LABEL = re.compile(r"vouch\.identity(__\d+)?")
# Manifest fields a result reports next to the identity.
_MANIFEST_FIELDS = ("title", "claim_generator", "signed_at")
# The ones a version 2 identity covers.
_V2_COVERED_FIELDS = ("title", "claim_generator")

WARNING_OLDER_IDENTITY = (
    "the identity is in the older format (version 1): it covers the image's pixels "
    "but not its orientation or colour settings, so the image may be shown rotated "
    "or with other colours than the signer saw"
)

REASON_REMOTE_MANIFEST = (
    "the C2PA manifest is stored outside the file; only manifests embedded "
    "in the file are read, and nothing is fetched"
)


def identity_binding_resource(identity: VouchIdentity, pixel_digest: str) -> str:
    """The ``intent.resource`` of a version 1 identity credential.

    Version 1 ties the identity to an image whose pixel digest
    (:func:`vouch.profiles.media.native.compute_image_hash` with ``pixel_version=2``)
    is ``pixel_digest``. It is kept so older images can still be checked;
    new identities use :func:`identity_binding_resource_v2`.
    """
    from vouch.crypto import jcs

    claims = {
        "did": identity.did,
        "display_name": identity.display_name,
        "email": identity.email,
        "credential_type": identity.credential_type,
        "pixels": pixel_digest,
    }
    digest = hashlib.sha256(_IDENTITY_DOMAIN + jcs.canonicalize(claims)).hexdigest()
    return IDENTITY_RESOURCE_PREFIX + digest


def identity_binding_resource_v2(
    identity: VouchIdentity,
    *,
    media: str,
    content: Optional[str],
    claim_signer: str,
    title: Optional[str],
    claim_generator: Optional[str],
) -> str:
    """The ``intent.resource`` of a version 2 identity credential.

    Args:
        identity: The identity fields (DID, name, email, tier, issue and
            expiry times).
        media: ``"image"`` or ``"audio"``.
        content: For images, the digest of what the image shows
            (:func:`vouch.profiles.media.native.compute_image_hash`). None for audio,
            whose content is covered by the C2PA claim's own hash.
        claim_signer: :func:`certificate_fingerprint` of the certificate that
            signs the C2PA claim.
        title: The manifest's title.
        claim_generator: The manifest's claim generator, as
            :func:`manifest_claim_generator` reads it.
    """
    from vouch.crypto import jcs

    claims = {
        "did": identity.did,
        "display_name": identity.display_name,
        "email": identity.email,
        "credential_type": identity.credential_type,
        "issued_at": identity.issued_at,
        "expires_at": identity.expires_at,
        "media": media,
        "content": content,
        "claim_signer": claim_signer,
        "title": title,
        "claim_generator": claim_generator,
    }
    digest = hashlib.sha256(_IDENTITY_DOMAIN_V2 + jcs.canonicalize(claims)).hexdigest()
    return IDENTITY_RESOURCE_PREFIX_V2 + digest


def bind_identity(
    vouch_signer: Any,
    identity: VouchIdentity,
    *,
    media: str,
    content: Optional[str],
    claim_signer: str,
    title: Optional[str],
    claim_generator: Optional[str],
    valid_seconds: int = DEFAULT_IDENTITY_VALID_SECONDS,
    post_quantum: bool = True,
) -> VouchIdentity:
    """Return ``identity`` with a version 2 Vouch Protocol credential attached.

    The credential is signed with the DID's own key (``vouch_signer`` must be
    a :class:`vouch.Signer` for ``identity.did``). It ties the identity to the
    manifest it will be embedded in: the C2PA claim signer's certificate, the
    manifest's title and claim generator, and (for images) what the image
    shows. Put the returned identity's assertion into a manifest with exactly
    that title and claim generator, signed with that certificate.

    Args:
        vouch_signer: A :class:`vouch.Signer` for ``identity.did``.
        identity: The identity to bind. Its ``issued_at`` is fixed now when
            it is not set, because the credential covers it.
        media: ``"image"`` or ``"audio"``.
        content: For images, :func:`vouch.profiles.media.native.compute_image_hash`
            of the image. None for audio.
        claim_signer: :func:`certificate_fingerprint` of the C2PA signing
            certificate.
        title: The manifest's title.
        claim_generator: The manifest's claim generator, as
            :func:`manifest_claim_generator` reads it from the manifest.
        valid_seconds: How long the credential stays valid.
        post_quantum: Sign the credential with both proofs, Ed25519 and
            ML-DSA (the default). False signs with the Ed25519 key alone: a
            signer whose key is held elsewhere needs it, and a verifier then
            needs ``require_post_quantum=False``.

    Raises:
        ValueError: the signer is not for ``identity.did``, ``media`` is
            unknown, an image has no content digest, or the signer holds no
            post-quantum key (or its key is held elsewhere) and
            ``post_quantum`` is True.
    """
    if getattr(vouch_signer, "did", None) != identity.did:
        raise ValueError("the Vouch Protocol signer is not for the identity's DID")
    if media not in MEDIA_KINDS:
        raise ValueError(f"unknown media kind: {media}")
    if media == "image" and not content:
        raise ValueError("an image identity needs the image's content digest")
    identity = replace(
        identity,
        issued_at=identity.issued_at or datetime.now(timezone.utc).isoformat(),
        identity_version=IDENTITY_VERSION,
        vouch_credential=None,
    )
    resource = identity_binding_resource_v2(
        identity,
        media=media,
        content=content,
        claim_signer=claim_signer,
        title=title,
        claim_generator=claim_generator,
    )
    credential = vouch_signer.sign(
        intent={"action": "vouch-media", "target": "c2pa-asset", "resource": resource},
        valid_seconds=valid_seconds,
        post_quantum=post_quantum,
    )
    return replace(identity, vouch_credential=credential)


def _pem_certificates(certificate_chain: Union[bytes, str], what: str) -> List[Any]:
    """The certificates in a PEM chain, parsed. Text around them (a comment
    in any language, say) is allowed and ignored.

    Raises:
        ValueError: the chain is not text, holds no certificate, or holds
            one that cannot be read.
    """
    from cryptography import x509

    raw = (
        certificate_chain.encode("utf-8")
        if isinstance(certificate_chain, str)
        else certificate_chain
    )
    if not isinstance(raw, bytes):
        raise ValueError(f"the {what} must be PEM text")
    try:
        certificates = x509.load_pem_x509_certificates(raw)
    except Exception as e:  # noqa: BLE001 - reported as an unusable chain
        raise ValueError(f"the {what} holds no readable PEM certificate: {e}") from e
    if not certificates:
        raise ValueError(f"the {what} holds no PEM certificate")
    return certificates


def certificate_chain_pem(certificate_chain: Union[bytes, str]) -> str:
    """A PEM certificate chain, parsed and written back out: the certificates
    alone, in order, as ASCII PEM. Text around them never reaches the C2PA
    library, and a chain with non-ASCII text around it still signs.

    Raises:
        ValueError: the chain holds no readable PEM certificate.
    """
    certificates = _pem_certificates(certificate_chain, "certificate chain")
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certificates)


def certificate_fingerprint(certificate_chain: Union[bytes, str]) -> str:
    """``"sha256:<hex>"`` of the first certificate in a PEM chain.

    That is the certificate C2PA signs the claim with (the chain is given
    leaf first). The chain is parsed the way trust anchors are, so text
    around the certificates, in any language, does not matter.

    Raises:
        ValueError: the chain holds no readable PEM certificate.
    """
    leaf = _pem_certificates(certificate_chain, "certificate chain")[0]
    return _der_fingerprint(leaf.public_bytes(serialization.Encoding.DER))


def _der_fingerprint(der: bytes) -> str:
    return "sha256:" + hashlib.sha256(der).hexdigest()


def manifest_claim_generator(manifest: Dict[str, Any]) -> Optional[str]:
    """The claim generator of a manifest, as ``name/version``.

    Reads the first ``claim_generator_info`` entry, or the older
    ``claim_generator`` string when there is no such entry. Works on a
    manifest definition before signing and on a manifest the reader returns,
    so signer and verifier read the same value.
    """
    info = manifest.get("claim_generator_info")
    if isinstance(info, list) and info and isinstance(info[0], dict):
        name = info[0].get("name")
        version = info[0].get("version")
        if isinstance(name, str) and name:
            return f"{name}/{version}" if isinstance(version, str) and version else name
    generator = manifest.get("claim_generator")
    return generator if isinstance(generator, str) and generator else None


class RemoteManifestError(ValueError):
    """The file's C2PA manifest is stored outside the file."""


# The C2PA action every created asset records, and how it was made. Current
# c2pa releases refuse a c2pa.created action without a digitalSourceType.
DIGITAL_SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"


def created_action(software_agent: str, when: str) -> Dict[str, Any]:
    """The ``c2pa.created`` action Vouch Protocol signers record."""
    return {
        "action": "c2pa.created",
        "when": when,
        "softwareAgent": software_agent,
        "digitalSourceType": DIGITAL_SOURCE_TYPE,
    }


def trust_anchor_pem(trust_anchors: Union[bytes, str, None]) -> Optional[str]:
    """Check and normalise C2PA trust anchors.

    Args:
        trust_anchors: PEM text of one or more CA certificates, as bytes or
            str, or None for none.

    Returns:
        The PEM text of the certificates (any text around them is dropped),
        or None when none were given.

    Raises:
        ValueError: the text holds no PEM certificate, or one that cannot
            be read.
    """
    if trust_anchors is None:
        return None
    from cryptography import x509

    raw = trust_anchors.encode("utf-8") if isinstance(trust_anchors, str) else trust_anchors
    if not isinstance(raw, bytes):
        raise ValueError("trust anchors must be PEM text")
    try:
        certificates = x509.load_pem_x509_certificates(raw)
    except Exception as e:  # noqa: BLE001 - reported as unusable anchors
        raise ValueError(f"the trust anchors are not PEM certificates: {e}") from e
    if not certificates:
        raise ValueError("the trust anchors hold no certificate")
    # Written back out from the parsed certificates, so text around them (a
    # comment in any language, say) never reaches the C2PA library.
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certificates)


def _reader_settings(trust_anchors: Optional[str]) -> Dict[str, Any]:
    """c2pa settings for one read: never fetch a remote manifest, and trust
    only the anchors given (none means the library's own default list)."""
    settings: Dict[str, Any] = {"verify": {"remote_manifest_fetch": False}}
    if trust_anchors is not None:
        settings["verify"]["verify_trust"] = True
        settings["trust"] = {"trust_anchors": trust_anchors}
    return settings


def _legacy_load_settings(trust_anchors: Optional[str]) -> None:
    """Apply the read settings on c2pa releases without ``Context``.

    Those releases keep one settings object per thread and merge each load
    into it, so every value is set each time: trust checking is on only when
    anchors are given (their default is off), and earlier anchors are cleared.
    """
    load = getattr(c2pa, "load_settings", None)
    if load is None:
        load = getattr(getattr(c2pa, "c2pa", None), "load_settings", None)
    if load is None:
        raise RuntimeError(
            "this c2pa version cannot turn off remote manifest fetching, so the file was not read"
        )
    load(
        json.dumps(
            {
                "verify": {
                    "remote_manifest_fetch": False,
                    "verify_trust": trust_anchors is not None,
                },
                "trust": {"trust_anchors": trust_anchors},
            }
        )
    )


def _open_reader(
    mime_type: str,
    data: bytes,
    manifest_data: Optional[bytes] = None,
    trust_anchors: Optional[str] = None,
) -> Any:
    """A ``c2pa.Reader`` over ``data`` that never fetches a remote manifest.

    Current c2pa releases take the settings in a ``Context`` passed to the
    reader; older ones take them through ``load_settings``.
    """
    context_class = getattr(c2pa, "Context", None)
    if context_class is not None and hasattr(context_class, "from_dict"):
        context = context_class.from_dict(_reader_settings(trust_anchors))
        return c2pa.Reader(mime_type, io.BytesIO(data), manifest_data, context)
    _legacy_load_settings(trust_anchors)
    if manifest_data is not None:
        return c2pa.Reader(mime_type, io.BytesIO(data), manifest_data)
    return c2pa.Reader(mime_type, io.BytesIO(data))


def _reader_report(reader: Any) -> Dict[str, Any]:
    try:
        report = json.loads(reader.json())
    finally:
        close = getattr(reader, "close", None)
        if close is not None:
            close()
    if not isinstance(report, dict):
        raise ValueError("the C2PA manifest report is not a JSON object")
    return report


def _is_remote_error(error: Exception) -> bool:
    return type(error).__name__ in ("RemoteManifest", "_C2paRemoteManifest") or str(
        error
    ).startswith("Remote")


def read_embedded_manifest(
    data: bytes, mime_type: str, *, trust_anchors: Union[bytes, str, None] = None
) -> Dict[str, Any]:
    """Read the C2PA manifest store embedded in ``data``.

    Remote manifests are never fetched: a file whose manifest lives at a URL
    is refused.

    Args:
        data: The file's bytes.
        mime_type: Its media type, for example ``image/jpeg``.
        trust_anchors: PEM text of CA certificates to trust for this read,
            for example the test CA from :func:`generate_self_signed_certificate`.
            A manifest whose signing certificate chains to one reads as
            "Trusted". None (the default) trusts nothing extra.

    Returns:
        The reader's JSON report of the manifest store.

    Raises:
        ImportError: c2pa-python is not installed.
        RemoteManifestError: the manifest is stored outside the file.
        RuntimeError: this c2pa version cannot turn off remote fetching.
        ValueError: the trust anchors are not PEM certificates.
        Exception: whatever c2pa raises for a file it cannot read.
    """
    if not C2PA_AVAILABLE:
        raise ImportError(
            'c2pa-python is required. Install with: pip install "vouch-protocol[media]"'
        )
    anchors = trust_anchor_pem(trust_anchors)
    try:
        reader = _open_reader(mime_type, data, trust_anchors=anchors)
    except Exception as e:
        if _is_remote_error(e):
            raise RemoteManifestError(REASON_REMOTE_MANIFEST) from e
        raise
    is_embedded = getattr(reader, "is_embedded", None)
    if is_embedded is not None and not is_embedded():
        close = getattr(reader, "close", None)
        if close is not None:
            close()
        raise RemoteManifestError(REASON_REMOTE_MANIFEST)
    return _reader_report(reader)


def signer_self_check_problem(store: Dict[str, Any]) -> Optional[str]:
    """Why a manifest a signer has just written does not validate, or None.

    A signer checks its own output for a sound signature and matching hashes.
    Whether a verifier trusts the signing certificate is the verifier's call,
    so a missing trust anchor alone is not a problem here.
    """
    failures = [code for code in _failure_codes(store) if code != _UNTRUSTED_CODE]
    if store.get("validation_state") not in _GOOD_STATES or failures:
        return "the signed manifest did not validate"
    if not _active_manifest(store):
        return "the signed manifest did not validate"
    return None


_UNTRUSTED_CODE = "signingCredential.untrusted"


@dataclass
class SignedMediaResult:
    """Result of signing an image."""

    source_path: str
    output_path: str
    manifest_hash: str
    identity: VouchIdentity
    timestamp: str
    success: bool
    error: Optional[str] = None


@dataclass
class VerificationResult:
    """Result of verifying an image.

    ``is_valid`` says the C2PA manifest checked out. ``signer_identity`` is
    set only when the identity is verified (``identity_verified``); an
    identity that is only written in the manifest is in ``claimed_identity``,
    with ``identity_error`` saying why it is not verified.

    ``title``, ``claim_generator`` and ``signed_at`` come from the manifest.
    ``unverified_fields`` names the ones that have a value and no verified
    identity covers: a version 2 identity covers the title and claim
    generator; the signing time is the C2PA time stamp and no identity
    covers it.

    ``warnings`` holds notes on a verified identity, for example that an
    identity in the older format (version 1) covers the image's pixels but
    not its orientation or colour settings.
    """

    is_valid: bool
    signer_identity: Optional[VouchIdentity] = None
    claim_generator: Optional[str] = None
    signed_at: Optional[str] = None
    manifest_json: Optional[Dict] = None
    error: Optional[str] = None
    validation_state: Optional[str] = None
    failure_codes: List[str] = field(default_factory=list)
    identity_verified: bool = False
    claimed_identity: Optional[VouchIdentity] = None
    identity_error: Optional[str] = None
    title: Optional[str] = None
    identity_version: Optional[int] = None
    unverified_fields: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# =============================================================================
# Signer Classes
# =============================================================================


class VouchC2PASigner:
    """
    Custom C2PA signer using Ed25519 for Vouch Protocol.

    This wraps the Vouch identity keypair to create C2PA-compliant signatures.
    """

    def __init__(self, private_key: Ed25519PrivateKey, certificate_pem: bytes):
        """
        Initialize with Ed25519 private key and certificate.

        Args:
            private_key: Ed25519 private key for signing
            certificate_pem: PEM-encoded certificate
        """
        if not C2PA_AVAILABLE:
            raise ImportError(
                'c2pa-python is required. Install with: pip install "vouch-protocol[media]"'
            )

        self._private_key = private_key
        self._certificate_pem = certificate_pem

        # Export private key as PEM
        self._private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def get_signer_info(self) -> "c2pa.C2paSignerInfo":
        """Get C2PA signer info for the builder."""
        return c2pa.C2paSignerInfo(
            alg=c2pa.C2paSigningAlg.ED25519,
            sign_cert=self._certificate_pem,
            private_key=self._private_key_pem,
            ta_url="http://timestamp.digicert.com",
        )


# =============================================================================
# Main Classes
# =============================================================================


class MediaSigner:
    """
    Signs images with C2PA manifests containing Vouch identity assertions.

    Usage:
        signer = MediaSigner(private_key, certificate_chain, identity)
        result = signer.sign_image("photo.jpg", "photo_signed.jpg")
    """

    CLAIM_GENERATOR = "Vouch Protocol/1.0.0"
    CLAIM_GENERATOR_INFO = {"name": "Vouch Protocol", "version": "1.0.0"}

    DEFAULT_TSA_URL = "http://timestamp.digicert.com"

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        certificate_chain: bytes,
        identity: VouchIdentity,
        *,
        vouch_signer: Optional[Any] = None,
        identity_valid_seconds: int = DEFAULT_IDENTITY_VALID_SECONDS,
        tsa_url: Optional[str] = DEFAULT_TSA_URL,
        post_quantum: bool = True,
    ):
        """
        Initialize MediaSigner.

        Args:
            private_key: Ed25519 private key for signing
            certificate_chain: PEM-encoded X.509 certificate chain, signing
                certificate first
            identity: Vouch identity to embed in manifests
            vouch_signer: A :class:`vouch.Signer` for ``identity.did``. With
                it, each signed image carries a Vouch Protocol credential
                that ties the identity to the image and to this manifest
                (signing certificate, title, claim generator), so verifiers
                report the identity as verified. Without it the identity is
                an unverified claim.
            identity_valid_seconds: How long that credential stays valid
                (default one year). After it lapses the identity reads as
                unverified.
            tsa_url: RFC 3161 time-stamp authority, or None for none.
            post_quantum: Sign that credential with both proofs, Ed25519 and
                ML-DSA (the default). False signs with the Ed25519 key alone,
                as a signer whose key is held elsewhere must.
        """
        if not C2PA_AVAILABLE:
            raise ImportError(
                'c2pa-python is required. Install with: pip install "vouch-protocol[media]"'
            )

        self._private_key = private_key
        self._certificate_chain = certificate_chain
        self._identity = identity
        self._vouch_signer = vouch_signer
        self._identity_valid_seconds = identity_valid_seconds
        self._tsa_url = tsa_url
        self._post_quantum = post_quantum

    def sign_image(
        self,
        source_path: Union[str, Path],
        output_path: Optional[Union[str, Path]] = None,
        title: Optional[str] = None,
    ) -> SignedMediaResult:
        """
        Sign an image with a C2PA manifest.

        Args:
            source_path: Path to source image
            output_path: Path for signed output (default: source_signed.ext)
            title: Optional title for the manifest (default: the file name)

        Returns:
            SignedMediaResult with signing status and details
        """
        source_path = Path(source_path)

        if not source_path.exists():
            return SignedMediaResult(
                source_path=str(source_path),
                output_path="",
                manifest_hash="",
                identity=self._identity,
                timestamp="",
                success=False,
                error=f"Source file not found: {source_path}",
            )

        # Generate output path if not provided
        if output_path is None:
            output_path = source_path.parent / f"{source_path.stem}_signed{source_path.suffix}"
        output_path = Path(output_path)
        writing = False

        try:
            from vouch.profiles.media.native import compute_image_hash

            identity = self._identity
            content: Optional[str] = None
            if self._vouch_signer is not None:
                content = compute_image_hash(source_path)
                identity = bind_identity(
                    self._vouch_signer,
                    identity,
                    media="image",
                    content=content,
                    claim_signer=certificate_fingerprint(self._certificate_chain),
                    title=title or source_path.name,
                    claim_generator=manifest_claim_generator(self._claim_header()),
                    valid_seconds=self._identity_valid_seconds,
                    post_quantum=self._post_quantum,
                )

            # Build the C2PA manifest
            manifest_json = self._build_manifest(source_path, title, identity)

            private_key = self._private_key
            signer = c2pa.Signer.from_callback(
                lambda data: private_key.sign(data),
                c2pa.C2paSigningAlg.ED25519,
                certificate_chain_pem(self._certificate_chain),
                self._tsa_url,
            )

            # Create builder and add manifest
            builder = c2pa.Builder(json.dumps(manifest_json))

            # Sign the image
            writing = True
            manifest_bytes = builder.sign_file(
                source_path=str(source_path),
                dest_path=str(output_path),
                signer=signer,
            )

            # The credential covers what the source showed; the signed file
            # must show the same.
            if content is not None and compute_image_hash(output_path) != content:
                raise ValueError(
                    "the signed image does not show the same pixels and display "
                    "settings as the source"
                )

            # Calculate manifest hash
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()[:16]
            timestamp = datetime.now(timezone.utc).isoformat()

            return SignedMediaResult(
                source_path=str(source_path),
                output_path=str(output_path),
                manifest_hash=manifest_hash,
                identity=self._identity,
                timestamp=timestamp,
                success=True,
            )

        except Exception as e:
            # Never leave a half-signed or mismatched file behind.
            if writing:
                output_path.unlink(missing_ok=True)
            return SignedMediaResult(
                source_path=str(source_path),
                output_path=str(output_path),
                manifest_hash="",
                identity=self._identity,
                timestamp="",
                success=False,
                error=str(e),
            )

    def _claim_header(self) -> Dict[str, Any]:
        return {
            "claim_generator": self.CLAIM_GENERATOR,
            "claim_generator_info": [dict(self.CLAIM_GENERATOR_INFO)],
        }

    def _build_manifest(
        self,
        source_path: Path,
        title: Optional[str] = None,
        identity: Optional[VouchIdentity] = None,
    ) -> Dict[str, Any]:
        """Build the C2PA manifest JSON."""
        identity = identity or self._identity
        return {
            **self._claim_header(),
            "title": title or source_path.name,
            "format": self._get_mime_type(source_path),
            "assertions": [
                # Standard C2PA action assertion
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            created_action(
                                self.CLAIM_GENERATOR, datetime.now(timezone.utc).isoformat()
                            )
                        ]
                    },
                },
                # Standard schema.org CreativeWork (C2PA interop)
                {
                    "label": "stds.schema-org.CreativeWork",
                    "data": {
                        "@context": "https://schema.org",
                        "@type": "CreativeWork",
                        "author": [
                            {
                                "@type": "Person",
                                "name": identity.display_name,
                                "identifier": identity.did,
                            }
                        ],
                        **({"name": title} if title else {}),
                    },
                },
                # Vouch identity assertion
                identity.to_assertion(),
            ],
        }

    def _get_mime_type(self, path: Path) -> str:
        """Get MIME type from file extension."""
        return _IMAGE_MIME_TYPES.get(path.suffix.lower(), "application/octet-stream")


_IMAGE_MIME_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".tiff": "image/tiff",
    ".tif": "image/tiff",
    ".avif": "image/avif",
}


class MediaVerifier:
    """
    Verifies C2PA manifests and extracts Vouch identity assertions.

    Usage:
        verifier = MediaVerifier()
        result = verifier.verify_image("photo_signed.jpg")
        if result.is_valid:
            print(f"Signed by: {result.signer_identity.display_name}")
    """

    def __init__(
        self,
        *,
        allow_did_resolution: bool = True,
        check_status: bool = True,
        trust_anchors: Union[bytes, str, None] = None,
        require_post_quantum: bool = True,
        mldsa_keys: Optional[Mapping[str, Union[bytes, str]]] = None,
    ):
        """Initialize MediaVerifier.

        Args:
            allow_did_resolution: Fetch did:web documents to check identity
                credentials (default True). did:key needs no fetch.
            check_status: Check an identity credential's revocation status.
            trust_anchors: PEM text of CA certificates whose manifests this
                verifier trusts, for example the test CA that
                :func:`generate_self_signed_certificate` makes, for local
                testing. Nothing extra is trusted by default.
            require_post_quantum: The identity credential must carry its
                ML-DSA proof (the default). False takes one signed with the
                Ed25519 key alone, unless its ML-DSA key is known.
            mldsa_keys: The ML-DSA public key of each identity DID you
                trust (raw bytes or a "u" Multikey), by DID. A did:key names
                only its Ed25519 key, so its ML-DSA key is pinned here. A
                did:web identity can publish it in its DID document instead.

        Raises:
            ValueError: the trust anchors are not PEM certificates.
        """
        if not C2PA_AVAILABLE:
            raise ImportError(
                'c2pa-python is required. Install with: pip install "vouch-protocol[media]"'
            )
        self._allow_did_resolution = allow_did_resolution
        self._check_status = check_status
        self._trust_anchors = trust_anchor_pem(trust_anchors)
        self._require_post_quantum = require_post_quantum
        self._mldsa_keys = dict(mldsa_keys or {})

    def verify_image(self, image_path: Union[str, Path]) -> VerificationResult:
        """
        Verify an image's C2PA manifest.

        Only a manifest embedded in the file is read; a file whose manifest
        is stored elsewhere is refused and nothing is fetched. The manifest
        is valid only when the reader's validation state is "Valid" or
        "Trusted" and no failure code is reported. The identity is verified
        only when a Vouch Protocol credential from its DID ties it to this
        image and, for a version 2 identity, to this manifest.

        Args:
            image_path: Path to image to verify

        Returns:
            VerificationResult with validation status and signer info
        """
        image_path = Path(image_path)

        if not image_path.exists():
            return VerificationResult(is_valid=False, error=f"File not found: {image_path}")
        try:
            data = image_path.read_bytes()
        except OSError as e:
            return VerificationResult(is_valid=False, error=f"Could not read {image_path}: {e}")

        return verify_c2pa_bytes(
            data,
            self._get_mime_type(image_path),
            suffix=image_path.suffix.lower(),
            media="image",
            allow_did_resolution=self._allow_did_resolution,
            check_status=self._check_status,
            trust_anchors=self._trust_anchors,
            require_post_quantum=self._require_post_quantum,
            mldsa_keys=self._mldsa_keys,
        )

    def _extract_vouch_identity(self, manifest_json: Dict) -> Optional[VouchIdentity]:
        """Extract the Vouch identity assertion from the active manifest.

        Returns None when there is none, or more than one.
        """
        return _extract_vouch_identity(manifest_json)

    def _get_mime_type(self, path: Path) -> str:
        """Get MIME type from file extension."""
        return _IMAGE_MIME_TYPES.get(path.suffix.lower(), "application/octet-stream")


def verify_c2pa_bytes(
    data: bytes,
    mime_type: str,
    *,
    suffix: str,
    media: str = "image",
    allow_did_resolution: bool = True,
    check_status: bool = True,
    trust_anchors: Union[bytes, str, None] = None,
    require_post_quantum: bool = True,
    mldsa_keys: Optional[Mapping[str, Union[bytes, str]]] = None,
) -> VerificationResult:
    """Verify the C2PA manifest embedded in ``data`` and its Vouch identity.

    The same rules as :meth:`MediaVerifier.verify_image`, for any media type
    c2pa reads.

    Args:
        data: The file's bytes.
        mime_type: Its media type, for example ``image/jpeg`` or ``audio/wav``.
        suffix: Its file extension, for example ``.jpg`` (c2pa reads some
            details by extension).
        media: ``"image"`` (the identity also covers what the image shows) or
            ``"audio"``.
        allow_did_resolution: Fetch did:web documents to check the identity.
        check_status: Check the identity credential's revocation status.
        trust_anchors: PEM text of CA certificates to trust (see
            :class:`MediaVerifier`).
        require_post_quantum: The identity credential must carry its ML-DSA
            proof (the default; see :class:`MediaVerifier`).
        mldsa_keys: The ML-DSA public key of each identity DID you trust,
            by DID (see :class:`MediaVerifier`).
    """
    if media not in MEDIA_KINDS:
        raise ValueError(f"unknown media kind: {media}")
    anchors = trust_anchor_pem(trust_anchors)
    try:
        manifest_json = read_embedded_manifest(data, mime_type, trust_anchors=anchors)
    except RemoteManifestError:
        return VerificationResult(is_valid=False, error=REASON_REMOTE_MANIFEST)
    except Exception as e:
        return VerificationResult(is_valid=False, error=f"No readable C2PA manifest: {e}")

    state = manifest_json.get("validation_state")
    failures = _failure_codes(manifest_json)
    active = _active_manifest(manifest_json)
    generator = manifest_claim_generator(active) if active else None
    claim_generator = (generator or "Unknown") if active else None
    title = active.get("title") if active else None
    title = title if isinstance(title, str) else None
    signature_info = active.get("signature_info") if active else None
    signed_at = signature_info.get("time") if isinstance(signature_info, dict) else None
    claimed = _extract_vouch_identity(manifest_json)

    if state not in _GOOD_STATES or failures or not active:
        reason = f"C2PA validation failed (state {state or 'unknown'}"
        reason += f", failures: {', '.join(failures)})" if failures else ")"
        return VerificationResult(
            is_valid=False,
            claim_generator=claim_generator,
            signed_at=signed_at,
            manifest_json=manifest_json,
            error=reason,
            validation_state=state,
            failure_codes=failures,
            claimed_identity=claimed,
            identity_error="the manifest did not validate",
            title=title,
            unverified_fields=_fields_with_values(title, claim_generator, signed_at, ()),
        )

    identity_error: Optional[str] = None
    if claimed is None:
        identity_error = "no single Vouch Protocol identity assertion in the manifest"
    else:
        identity_error = _identity_problem(
            claimed,
            data=data,
            suffix=suffix,
            mime_type=mime_type,
            manifest_json=manifest_json,
            active=active,
            media=media,
            allow_did_resolution=allow_did_resolution,
            check_status=check_status,
            trust_anchors=anchors,
            require_post_quantum=require_post_quantum,
            mldsa_keys=mldsa_keys,
        )
    verified = claimed is not None and identity_error is None
    version: Optional[int] = None
    if verified and claimed is not None:
        version = 1 if claimed.identity_version is None else claimed.identity_version
    covered = _V2_COVERED_FIELDS if version == IDENTITY_VERSION else ()
    warnings_out: List[str] = []
    if version == 1:
        warnings_out.append(WARNING_OLDER_IDENTITY)

    return VerificationResult(
        is_valid=True,
        signer_identity=claimed if verified else None,
        claim_generator=claim_generator,
        signed_at=signed_at,
        manifest_json=manifest_json,
        validation_state=state,
        identity_verified=verified,
        claimed_identity=claimed,
        identity_error=identity_error,
        title=title,
        identity_version=version,
        unverified_fields=_fields_with_values(title, claim_generator, signed_at, covered),
        warnings=warnings_out,
    )


def _fields_with_values(
    title: Optional[str],
    claim_generator: Optional[str],
    signed_at: Optional[str],
    covered: Any,
) -> List[str]:
    """The manifest fields that have a value and no verified identity covers."""
    values = {"title": title, "claim_generator": claim_generator, "signed_at": signed_at}
    return [name for name in _MANIFEST_FIELDS if name not in covered and values[name] is not None]


def _identity_problem(
    claimed: VouchIdentity,
    *,
    data: bytes,
    suffix: str,
    mime_type: str,
    manifest_json: Dict[str, Any],
    active: Dict[str, Any],
    media: str,
    allow_did_resolution: bool,
    check_status: bool,
    trust_anchors: Optional[str] = None,
    require_post_quantum: bool,
    mldsa_keys: Optional[Mapping[str, Union[bytes, str]]],
) -> Optional[str]:
    """Why the claimed identity is not tied to this file and manifest, or None."""
    from vouch.profiles.media.native import compute_image_hash
    from vouch.verifier import Verifier

    credential = claimed.vouch_credential
    if not isinstance(credential, dict):
        return "no Vouch Protocol credential from the DID ties it to this file"
    version = 1 if claimed.identity_version is None else claimed.identity_version
    if version == 1:
        if media != "image":
            return "an identity in the older format can only be checked on an image"
        try:
            pixels = compute_image_hash(io.BytesIO(data), pixel_version=2)
        except Exception:  # noqa: BLE001 - an image we cannot decode is not verified
            return "the image pixels could not be read to check the identity"
        expected = identity_binding_resource(claimed, pixels)
    elif version == IDENTITY_VERSION:
        content: Optional[str] = None
        if media == "image":
            try:
                content = compute_image_hash(io.BytesIO(data))
            except Exception:  # noqa: BLE001 - an image we cannot decode is not verified
                return "the image pixels could not be read to check the identity"
        try:
            claim_signer = _claim_signer_fingerprint(
                data,
                suffix,
                manifest_json,
                active,
                mime_type=mime_type,
                trust_anchors=trust_anchors,
            )
        except Exception as e:  # noqa: BLE001 - an unknown signer is not verified
            return f"the certificate that signed the manifest could not be read: {e}"
        title = active.get("title")
        expected = identity_binding_resource_v2(
            claimed,
            media=media,
            content=content,
            claim_signer=claim_signer,
            title=title if isinstance(title, str) else None,
            claim_generator=manifest_claim_generator(active),
        )
    else:
        return "the identity is in a format this version of Vouch Protocol cannot check"
    try:
        outcome = Verifier.verify(
            credential,
            allow_did_resolution=allow_did_resolution,
            check_status=check_status,
            replay_store=False,
            expected_resource=expected,
            # The DID is tied to the manifest's signer above; the issuer
            # must be that DID (checked next).
            require_pinned_did_key=False,
            _callers_by_name=(claimed.did,),
            require_post_quantum=bool(require_post_quantum),
            mldsa_key_resolver=(dict(mldsa_keys).get if mldsa_keys else None),
        )
    except Exception:  # noqa: BLE001 - a credential that cannot be checked is not verified
        return "the identity credential could not be checked"
    if not outcome.valid:
        return f"the identity credential does not verify: {outcome.reason}"
    if outcome.passport.issuer != claimed.did:
        return "the identity credential was issued by another DID"
    return None


def _claim_signer_fingerprint(
    data: bytes,
    suffix: str,
    manifest_json: Dict[str, Any],
    active: Dict[str, Any],
    *,
    mime_type: str,
    trust_anchors: Optional[str] = None,
) -> str:
    """:func:`certificate_fingerprint` of the certificate that signed the
    active manifest's claim.

    The reader does not return the certificate, so the manifest store is
    taken from the file and the certificate read from it. The certificate
    counts only when:

    - the c2pa reader, given exactly that store and this file, reports the
      same manifests and validation results it reported for the file (so the
      store is the one that was checked), and
    - the COSE signature over the claim in that store checks out with the
      certificate's own key (see
      :func:`vouch.profiles.media._manifest_store.claim_signer_certificate`).

    Raises:
        ValueError: the certificate cannot be found or does not check out.
    """
    from cryptography import x509

    from vouch.profiles.media._manifest_store import claim_signer_certificate

    label = manifest_json.get("active_manifest")
    if not isinstance(label, str):
        raise ValueError("the manifest store has no active manifest")
    store = _manifest_store_bytes(data, suffix, mime_type, label, trust_anchors)
    try:
        checked = _reader_report(_open_reader(mime_type, data, store, trust_anchors))
    except Exception as e:  # noqa: BLE001 - a store c2pa cannot read is not the one checked
        raise ValueError("the manifest store could not be checked again") from e
    if checked != manifest_json:
        raise ValueError("the manifest store found is not the one the reader checked")
    leaf = claim_signer_certificate(store, label)
    # A sanity check only: the leaf's signature over the claim is the binding.
    certificate = x509.load_der_x509_certificate(leaf)
    signature_info = active.get("signature_info")
    serial = signature_info.get("cert_serial_number") if isinstance(signature_info, dict) else None
    if serial is not None and serial != str(certificate.serial_number):
        raise ValueError("the certificate found is not the one the reader checked")
    return _der_fingerprint(leaf)


def _manifest_store_bytes(
    data: bytes, suffix: str, mime_type: str, label: str, trust_anchors: Optional[str]
) -> bytes:
    """The manifest store embedded in ``data``.

    PNG, JPEG, WAV and WebP files are read here; other types use c2pa's
    ``read_ingredient_file`` where the installed c2pa still has it.

    Raises:
        ValueError: the store cannot be found or read.
    """
    from vouch.profiles.media._manifest_store import extract_manifest_store

    store = extract_manifest_store(data, mime_type)
    if store is not None:
        return store
    read_ingredient = getattr(c2pa, "read_ingredient_file", None)
    if read_ingredient is None:
        raise ValueError("this c2pa version cannot hand back the manifest store for this file type")
    if not re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix):
        raise ValueError("the file extension is not usable")
    with tempfile.TemporaryDirectory(prefix="vouch-c2pa-") as tmp:
        asset = Path(tmp) / f"asset{suffix}"
        asset.write_bytes(data)
        resources = Path(tmp) / "resources"
        if getattr(c2pa, "Context", None) is None:
            _legacy_load_settings(trust_anchors)
        elif hasattr(c2pa, "load_settings"):
            c2pa.load_settings(json.dumps({"verify": {"remote_manifest_fetch": False}}))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ingredient = json.loads(read_ingredient(str(asset), str(resources)))
        if not isinstance(ingredient, dict) or ingredient.get("active_manifest") != label:
            raise ValueError("the manifest store does not match the manifest that was checked")
        reference = ingredient.get("manifest_data")
        name = reference.get("identifier") if isinstance(reference, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name):
            raise ValueError("the manifest store was not handed back")
        if name in (".", ".."):
            raise ValueError("the manifest store was not handed back")
        return (resources / name).read_bytes()


def _extract_vouch_identity(manifest_json: Dict) -> Optional[VouchIdentity]:
    """The Vouch identity assertion of the active manifest, or None when
    there is none, or more than one."""
    active = _active_manifest(manifest_json)
    assertions = active.get("assertions") if active else None
    if not isinstance(assertions, list):
        return None
    # C2PA labels a repeated assertion "<label>__1", "<label>__2", ...
    found = [
        a
        for a in assertions
        if isinstance(a, dict)
        and isinstance(a.get("label"), str)
        and _IDENTITY_LABEL.fullmatch(a["label"])
    ]
    if len(found) != 1:
        return None
    data = found[0].get("data")
    if not isinstance(data, dict):
        return None
    credential = data.get("credential")
    credential = credential if isinstance(credential, dict) else {}

    def text(value: Any) -> Optional[str]:
        return value if isinstance(value, str) else None

    version = data.get("identity_version")
    if "identity_version" not in data:
        version = None
    elif isinstance(version, bool) or not isinstance(version, int):
        # Present but not a whole number: a format nobody can check.
        version = -1
    vouch_credential = data.get("vouch_credential")
    return VouchIdentity(
        did=text(data.get("did")) or "",
        display_name=text(data.get("display_name")) or "",
        email=text(data.get("email")),
        credential_type=text(credential.get("type")) or "FREE",
        issued_at=text(credential.get("issued_at")),
        expires_at=text(credential.get("expires_at")),
        vouch_credential=vouch_credential if isinstance(vouch_credential, dict) else None,
        identity_version=version,
    )


def _active_manifest(manifest_json: Dict[str, Any]) -> Dict[str, Any]:
    label = manifest_json.get("active_manifest")
    manifests = manifest_json.get("manifests")
    if not isinstance(label, str) or not isinstance(manifests, dict):
        return {}
    active = manifests.get(label)
    return active if isinstance(active, dict) else {}


def _failure_codes(manifest_json: Dict[str, Any]) -> List[str]:
    """Every failure code the reader reports, for the active manifest and its
    ingredients. Older readers only give ``validation_status``."""
    codes: List[str] = []

    def collect(entries: Any) -> None:
        if isinstance(entries, list):
            for entry in entries:
                code = entry.get("code") if isinstance(entry, dict) else None
                codes.append(code if isinstance(code, str) else "unknown")

    results = manifest_json.get("validation_results")
    if isinstance(results, dict):
        active = results.get("activeManifest")
        if isinstance(active, dict):
            collect(active.get("failure"))
        deltas = results.get("ingredientDeltas")
        if isinstance(deltas, list):
            for delta in deltas:
                inner = delta.get("validationDeltas") if isinstance(delta, dict) else None
                if isinstance(inner, dict):
                    collect(inner.get("failure"))
    else:
        collect(manifest_json.get("validation_status"))
    return codes


# =============================================================================
# Convenience Functions
# =============================================================================


def sign_image(
    source_path: Union[str, Path],
    private_key: Ed25519PrivateKey,
    certificate_chain: bytes,
    identity: VouchIdentity,
    output_path: Optional[Union[str, Path]] = None,
    *,
    vouch_signer: Optional[Any] = None,
    tsa_url: Optional[str] = MediaSigner.DEFAULT_TSA_URL,
    post_quantum: bool = True,
) -> SignedMediaResult:
    """
    Sign an image with Vouch identity.

    Args:
        source_path: Path to source image
        private_key: Ed25519 private key
        certificate_chain: PEM certificate chain
        identity: Vouch identity to embed
        output_path: Optional output path
        vouch_signer: Optional :class:`vouch.Signer` for ``identity.did``, so
            the identity can be verified (see :class:`MediaSigner`).
        tsa_url: RFC 3161 time-stamp authority, or None for none.
        post_quantum: Sign the identity credential with both proofs (the
            default); False signs with the Ed25519 key alone.

    Returns:
        SignedMediaResult
    """
    signer = MediaSigner(
        private_key,
        certificate_chain,
        identity,
        vouch_signer=vouch_signer,
        tsa_url=tsa_url,
        post_quantum=post_quantum,
    )
    return signer.sign_image(source_path, output_path)


def verify_image(
    image_path: Union[str, Path],
    *,
    allow_did_resolution: bool = True,
    check_status: bool = True,
    trust_anchors: Union[bytes, str, None] = None,
    require_post_quantum: bool = True,
    mldsa_keys: Optional[Mapping[str, Union[bytes, str]]] = None,
) -> VerificationResult:
    """
    Verify an image's C2PA manifest (see :meth:`MediaVerifier.verify_image`).

    Args:
        image_path: Path to image
        allow_did_resolution: Fetch did:web documents to check the identity.
        check_status: Check the identity credential's revocation status.
        trust_anchors: PEM text of CA certificates to trust (see
            :class:`MediaVerifier`).
        require_post_quantum: The identity credential must carry its ML-DSA
            proof (the default).
        mldsa_keys: The ML-DSA public key of each identity DID you trust.

    Returns:
        VerificationResult
    """
    verifier = MediaVerifier(
        allow_did_resolution=allow_did_resolution,
        check_status=check_status,
        trust_anchors=trust_anchors,
        require_post_quantum=require_post_quantum,
        mldsa_keys=mldsa_keys,
    )
    return verifier.verify_image(image_path)


# =============================================================================
# Certificate Generation Helpers
# =============================================================================


def generate_self_signed_certificate(
    private_key: Ed25519PrivateKey,
    common_name: str,
    organization: str = "Vouch Protocol",
) -> bytes:
    """
    Make a throwaway certificate chain for signing C2PA manifests in local tests.

    C2PA refuses a lone self-signed certificate, so this makes two: a signing
    certificate for ``private_key`` and a one-off test CA that issues it. The
    CA's key is discarded, so nobody can issue anything else under it. The
    chain is for development and tests only:

    - no trust list holds the test CA. Older c2pa releases report manifests
      signed with it as "Valid"; current ones add the failure
      ``signingCredential.untrusted``. To verify them locally, give the test
      CA (the second certificate in the chain) as ``trust_anchors`` to
      :class:`MediaVerifier` or :class:`vouch.profiles.media.audio.AudioVerifier`, and the
      reader reports "Trusted". Never trust it outside local tests;
    - the certificate's names say nothing about who signed. To show an
      identity that verifiers accept, sign with a ``vouch_signer`` (see
      :class:`MediaSigner`).

    For production, use a certificate from a CA on the C2PA trust list.

    Args:
        private_key: Ed25519 private key the signing certificate is for
        common_name: Certificate common name (e.g., email or DID)
        organization: Organization name

    Returns:
        PEM-encoded chain (signing certificate, then the test CA), as bytes
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from datetime import timedelta

    now = datetime.now(timezone.utc)
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} test CA (not trusted)"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, algorithm=None)
    )
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    return leaf.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(
        serialization.Encoding.PEM
    )
