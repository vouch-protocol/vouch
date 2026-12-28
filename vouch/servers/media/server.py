"""
Vouch Protocol media server: a FastAPI service wrapping C2PA signing and the
QR badge. Run it with ``vouch media serve`` (default 127.0.0.1:21001).

Endpoints:
    POST /sign    - Sign an image (C2PA manifest + QR badge)
    POST /verify  - Verify a signed image's C2PA manifest
    GET  /health  - Health check

Auth:
    All endpoints except /health and /audio/health require:
        Authorization: Bearer <token>
    The token is VOUCH_MEDIA_TOKEN when it is set (at least 32 characters on
    an address other than loopback). Without one
    the token is the one saved in $VOUCH_DIR/media-token (made on first
    start and readable only by your account), so other accounts on the same machine cannot use the
    bridge. A bridge without a secret also serves only this machine: it
    binds to 127.0.0.1, refuses to start on any other address, and serves a
    request only when it comes from a loopback address, names a local Host
    (127.0.0.1, [::1] or localhost on the bridge's port), carries no Origin
    (unless the policy's network.allowedOrigins names it) and no proxy
    headers, and sends a POST body as application/json. Put a token on any
    server that sits behind a proxy.

    The token is checked before the request body is read, and a body larger
    than --max-body-bytes (default 32 MiB) is refused with
    413.

Requests:
    POST /sign          {image_base64, did, display_name, email?,
                         credential_type?, title?, badge_position?,
                         shortlink_domain?}
    POST /verify        {image_base64}
    POST /audio/sign    {audio_base64, did, display_name?, covenant?, title?}
    POST /audio/embed   {audio_base64, did, display_name?, covenant?}
    POST /audio/detect  {audio_base64}

Signing:
    The server signs only for the identity VOUCH_KEY names (VOUCH_DID picks
    the DID when the key alone does not). Each signed image carries a Vouch Protocol
    credential from the DID's key that ties the identity to the image, so
    verifiers can check who signed. The QR badge is drawn before signing, so
    the manifest covers the badged image.
"""

import argparse
import base64
import logging
import tempfile
import uuid
from pathlib import Path
from typing import List, Optional
from datetime import datetime, timezone

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from vouch.exceptions import PolicyError
from vouch.servers.media.auth import check_auth, held_key
from vouch.servers.media.config import BridgeSettings, is_loopback_host, load_settings

logger = logging.getLogger(__name__)

# =============================================================================
# Pydantic Models
# =============================================================================


class SignRequest(BaseModel):
    """Request body for POST /sign."""

    image_base64: str = Field(..., description="Base64-encoded source image")
    did: str = Field(..., description="DID of the signer (one whose key the bridge holds)")
    display_name: str = Field(..., description="Human-readable signer name")
    email: Optional[str] = Field(None, description="Signer email (optional)")
    credential_type: str = Field("FREE", description="FREE or PRO")
    title: Optional[str] = Field(None, description="Image title for C2PA manifest")
    badge_position: Optional[str] = Field("bottom-right", description="QR badge position")
    shortlink_domain: Optional[str] = Field(
        None, description="Override shortlink domain (e.g. https://example.com)"
    )


class SignResponse(BaseModel):
    """Response body for POST /sign."""

    success: bool
    signed_image_base64: Optional[str] = None
    manifest_hash: Optional[str] = None
    verify_url: Optional[str] = None
    timestamp: Optional[str] = None
    error: Optional[str] = None


class VerifyRequest(BaseModel):
    """Request body for POST /verify."""

    image_base64: str = Field(..., description="Base64-encoded image to verify")


class VerifyResponse(BaseModel):
    """Response body for POST /verify.

    ``signer_identity`` is set only when the identity is verified (a Vouch
    Protocol credential from the DID ties it to the image). An identity that
    is only written in the manifest comes back as ``claimed_identity``, with
    ``identity_error`` saying why it is not verified.
    """

    is_valid: bool
    signer_identity: Optional[dict] = None
    identity_verified: bool = False
    claimed_identity: Optional[dict] = None
    identity_error: Optional[str] = None
    validation_state: Optional[str] = None
    title: Optional[str] = None
    signed_at: Optional[str] = None
    claim_generator: Optional[str] = None
    identity_version: Optional[int] = None
    unverified_fields: List[str] = Field(
        default_factory=list,
        description="Manifest fields (title, claim_generator, signed_at) no verified identity covers",
    )
    warnings: List[str] = Field(
        default_factory=list,
        description="Notes on a verified identity, such as what an older identity format does not cover",
    )
    error: Optional[str] = None


class HealthResponse(BaseModel):
    """Response body for GET /health."""

    status: str
    version: str
    c2pa_available: bool


# =============================================================================
# App Setup
# =============================================================================


app = FastAPI(
    title="Vouch Protocol media server",
    description="C2PA image signing, QR badge overlay, and audio watermarking service (vouch media serve)",
    version="1.0.0",
)

# Register audio routes
from vouch.servers.media.audio_routes import router as audio_router

app.include_router(audio_router)

_settings: Optional[BridgeSettings] = None


def get_settings() -> BridgeSettings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def _check_auth(request: Request, authorization: Optional[str]) -> None:
    """Validate the bearer token (and, with no secret set, a local request)."""
    check_auth(request, authorization, get_settings())


#: Paths every caller may reach.
_OPEN_PATHS = ("/health", "/audio/health")


async def _send_refusal(scope, send, status: int, detail: str) -> None:
    response = JSONResponse(status_code=status, content={"detail": detail})
    await response(scope, _no_body, send)


async def _no_body() -> dict:
    return {"type": "http.request", "body": b"", "more_body": False}


class _GateMiddleware:
    """Check who is calling, and how much they send, before any body is read.

    For every path except the health checks, the bearer token (and, with no
    secret set, the local-request rules) are checked from the request line
    and headers alone (see vouch.servers.media.auth); the endpoints check again. A
    request with a Content-Length that is not one whole number is refused
    with 400, and one whose Content-Length exceeds
    VOUCH_MEDIA_BRIDGE_MAX_BODY_BYTES with 413, before the body is read. A
    body that grows past that size while it streams is cut off with 413.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = get_settings()
        if scope.get("path") not in _OPEN_PATHS:
            request = Request(scope)
            try:
                check_auth(request, request.headers.get("authorization"), settings)
            except HTTPException as refused:
                await _send_refusal(scope, send, refused.status_code, refused.detail)
                return
        limit = settings.max_body_bytes
        lengths = [
            value for name, value in scope.get("headers", []) if name.lower() == b"content-length"
        ]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                await _send_refusal(scope, send, 400, "The Content-Length header is not valid")
                return
            if int(lengths[0]) > limit:
                await _send_refusal(scope, send, 413, "The request body is too large")
                return
        received = 0

        async def capped_receive() -> dict:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(status_code=413, detail="The request body is too large")
            return message

        await self.app(scope, capped_receive, send)


app.add_middleware(_GateMiddleware)


def _generate_cert_chain(common_name: str) -> tuple:  # (Ed25519PrivateKey, bytes)
    """
    Generate a 3-level certificate chain for C2PA signing.

    Returns (end_entity_private_key, pem_chain); see
    :func:`_generate_cert_chain_with_root`.
    """
    key, chain_pem, _root_pem = _generate_cert_chain_with_root(common_name)
    return key, chain_pem


def _generate_cert_chain_with_root(common_name: str) -> tuple:
    """
    Generate a 3-level certificate chain for C2PA signing.

    C2PA requires: Root CA → Intermediate CA → End-entity.
    The sign_cert chain must contain end-entity + intermediate (NO root).

    Returns (end_entity_private_key, pem_chain, root_pem). The root is
    returned so the bridge can check its own output against it; nothing
    else trusts it.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from datetime import timedelta

    now = datetime.now(timezone.utc)

    # --- Root CA (self-signed) ---
    root_key = Ed25519PrivateKey.generate()
    root_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Vouch Protocol"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Vouch Root CA"),
        ]
    )
    _root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, algorithm=None)
    )

    # --- Intermediate CA (signed by root) ---
    inter_key = Ed25519PrivateKey.generate()
    inter_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Vouch Protocol"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Vouch Intermediate CA"),
        ]
    )
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3000))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, algorithm=None)
    )

    # --- End-entity signing cert (signed by intermediate) ---
    ee_key = Ed25519PrivateKey.generate()
    ee_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Vouch Protocol"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    ee_cert = (
        x509.CertificateBuilder()
        .subject_name(ee_name)
        .issuer_name(inter_name)
        .public_key(ee_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    ExtendedKeyUsageOID.EMAIL_PROTECTION,
                    x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36"),  # documentSigning
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ee_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(inter_key.public_key()),
            critical=False,
        )
        .sign(inter_key, algorithm=None)
    )

    # Chain: end-entity + intermediate (NO root, per the C2PA spec)
    chain_pem = ee_cert.public_bytes(serialization.Encoding.PEM) + inter_cert.public_bytes(
        serialization.Encoding.PEM
    )

    return ee_key, chain_pem, _root_cert.public_bytes(serialization.Encoding.PEM)


def _detect_mime_type(ext: str) -> str:
    """Map file extension to MIME type."""
    return {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".gif": "image/gif",
        ".webp": "image/webp",
        ".tiff": "image/tiff",
        ".tif": "image/tiff",
        ".avif": "image/avif",
    }.get(ext, "application/octet-stream")


def _detect_extension(image_bytes: bytes) -> str:
    """Detect image format from magic bytes and return file extension."""
    if image_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    if image_bytes[:2] == b"\xff\xd8":
        return ".jpg"
    if image_bytes[:4] == b"RIFF" and image_bytes[8:12] == b"WEBP":
        return ".webp"
    if image_bytes[:3] == b"GIF":
        return ".gif"
    if image_bytes[:4] in (b"II\x2a\x00", b"MM\x00\x2a"):
        return ".tiff"
    # Default to JPEG
    return ".jpg"


# =============================================================================
# Endpoints
# =============================================================================


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Health check (no auth required)."""
    try:
        from vouch.profiles.media.c2pa import C2PA_AVAILABLE
    except (ImportError, SyntaxError):
        C2PA_AVAILABLE = False

    return HealthResponse(
        status="ok",
        version="1.0.0",
        c2pa_available=C2PA_AVAILABLE,
    )


@app.post("/sign", response_model=SignResponse)
async def sign_image(
    req: SignRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
) -> SignResponse:
    """Sign an image with a QR badge and a C2PA manifest.

    The badge is drawn first and the badged image is signed, so the manifest
    in the returned image covers exactly what is returned. Only DIDs whose
    keys this bridge holds can sign.
    """
    _check_auth(request, authorization)
    settings = get_settings()

    try:
        from vouch.profiles.media.c2pa import (
            C2PA_AVAILABLE,
            MediaSigner,
            MediaVerifier,
            VouchIdentity,
        )
        from vouch.profiles.media.badge import BadgeFactory, BadgeOptions
    except (ImportError, SyntaxError):
        return SignResponse(success=False, error="Media modules unavailable")

    if not C2PA_AVAILABLE:
        return SignResponse(success=False, error="c2pa-python not installed or Python < 3.10")

    # Decode image
    try:
        image_bytes = base64.b64decode(req.image_base64)
    except Exception:
        return SignResponse(success=False, error="Invalid base64 image data")

    if len(image_bytes) < 100:
        return SignResponse(success=False, error="Image data too small")

    private_jwk = held_key(settings, req.did)

    # Detect format
    ext = _detect_extension(image_bytes)

    # Use temp files for processing
    tmp_dir = tempfile.mkdtemp(prefix="vouch_bridge_")
    source_path = Path(tmp_dir) / f"source{ext}"
    signed_path = Path(tmp_dir) / f"signed{ext}"
    badged_path = Path(tmp_dir) / f"badged{ext}"

    try:
        from vouch import Signer

        # Write source image
        source_path.write_bytes(image_bytes)

        # QR badge overlay first: drawing it after signing would strip the
        # manifest from the image that is returned.
        shortlink_domain = req.shortlink_domain or settings.shortlink_domain
        badge_factory = BadgeFactory(
            options=BadgeOptions(
                position=req.badge_position or "bottom-right",
                base_url=shortlink_domain,
            )
        )
        badge_result = badge_factory.add_badge(
            source_path=str(source_path),
            signature_hash=uuid.uuid4().hex,
            output_path=str(badged_path),
        )
        if badge_result.success and badge_result.output_path:
            to_sign = Path(badge_result.output_path)
            verify_url = badge_result.verify_url
        else:
            # Badge failed (e.g. Pillow not installed): sign the image as given
            to_sign = source_path
            verify_url = None

        # Ephemeral 3-level cert chain for C2PA (Root → Intermediate → End-entity)
        private_key, cert_pem, root_pem = _generate_cert_chain_with_root(common_name=req.did)

        identity = VouchIdentity(
            did=req.did,
            display_name=req.display_name,
            email=req.email,
            credential_type=req.credential_type,
        )
        media_signer = MediaSigner(
            private_key,
            cert_pem,
            identity,
            vouch_signer=Signer(private_key=private_jwk, did=req.did),
            tsa_url=None,
            # The request hands over the Ed25519 key alone: no ML-DSA key here.
            post_quantum=False,
        )
        result = media_signer.sign_image(to_sign, signed_path, title=req.title or "image")
        if not result.success:
            logger.warning("Bridge signing failed: %s", result.error)
            return SignResponse(success=False, error="Signing failed")

        # The returned image must carry a manifest that validates. The bridge
        # trusts its own one-off root for this check only.
        check = MediaVerifier(allow_did_resolution=False, trust_anchors=root_pem).verify_image(
            signed_path
        )
        if not check.is_valid:
            logger.warning("Bridge signed image did not validate: %s", check.error)
            return SignResponse(success=False, error="The signed image did not validate")

        signed_image_base64 = base64.b64encode(signed_path.read_bytes()).decode("ascii")
        return SignResponse(
            success=True,
            signed_image_base64=signed_image_base64,
            manifest_hash=result.manifest_hash,
            verify_url=verify_url,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    except Exception:
        logger.exception("Bridge signing failed")
        return SignResponse(success=False, error="Signing failed")

    finally:
        # Cleanup temp files
        for f in (source_path, signed_path, badged_path):
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass
        try:
            Path(tmp_dir).rmdir()
        except Exception:
            pass


def _identity_dict(identity) -> dict:
    return {
        "did": identity.did,
        "display_name": identity.display_name,
        "email": identity.email,
        "credential_type": identity.credential_type,
    }


@app.post("/verify", response_model=VerifyResponse)
async def verify_image(
    req: VerifyRequest,
    request: Request,
    authorization: Optional[str] = Header(None),
) -> VerifyResponse:
    """Verify a signed image's C2PA manifest and its Vouch Protocol identity."""
    _check_auth(request, authorization)

    try:
        from vouch.profiles.media.c2pa import MediaVerifier, C2PA_AVAILABLE
    except (ImportError, SyntaxError):
        return VerifyResponse(is_valid=False, error="Media modules unavailable")

    if not C2PA_AVAILABLE:
        return VerifyResponse(is_valid=False, error="c2pa-python not installed or Python < 3.10")

    # Decode image
    try:
        image_bytes = base64.b64decode(req.image_base64)
    except Exception:
        return VerifyResponse(is_valid=False, error="Invalid base64 image data")

    ext = _detect_extension(image_bytes)

    tmp_dir = tempfile.mkdtemp(prefix="vouch_bridge_")
    image_path = Path(tmp_dir) / f"verify{ext}"

    try:
        image_path.write_bytes(image_bytes)

        verifier = MediaVerifier(trust_anchors=get_settings().trust_anchors or None)
        result = verifier.verify_image(image_path)

        return VerifyResponse(
            is_valid=result.is_valid,
            signer_identity=_identity_dict(result.signer_identity)
            if result.signer_identity
            else None,
            identity_verified=result.identity_verified,
            claimed_identity=_identity_dict(result.claimed_identity)
            if result.claimed_identity
            else None,
            identity_error=result.identity_error,
            validation_state=result.validation_state,
            title=result.title,
            signed_at=result.signed_at,
            claim_generator=result.claim_generator,
            identity_version=result.identity_version,
            unverified_fields=result.unverified_fields,
            warnings=result.warnings,
            error=result.error,
        )

    except Exception:
        logger.exception("Bridge verification failed")
        return VerifyResponse(is_valid=False, error="Verification failed")

    finally:
        try:
            image_path.unlink(missing_ok=True)
        except Exception:
            pass
        try:
            Path(tmp_dir).rmdir()
        except Exception:
            pass


# =============================================================================
# Entry Point
# =============================================================================


_DESCRIPTION = """Run the Vouch Protocol media server (C2PA image and audio signing).

It signs for the identity VOUCH_KEY names (VOUCH_DID picks the DID). Every
request except GET /health and GET /audio/health sends
Authorization: Bearer <token>: VOUCH_MEDIA_TOKEN, or the token the server keeps
in $VOUCH_DIR/media-token (mode 600), which also limits it to this machine.
An address other than loopback needs VOUCH_MEDIA_TOKEN, at least 32
characters; the token never goes on the command line.
The policy file's network.allowedOrigins and network.allowedHosts say which
web origins and host names it serves.
"""


def build_parser(prog: str = "vouch media serve") -> argparse.ArgumentParser:
    """The media server's command line."""
    parser = argparse.ArgumentParser(prog=prog, description=_DESCRIPTION)
    parser.add_argument("--host", help="address to listen on (VOUCH_MEDIA_HOST, default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="port (VOUCH_MEDIA_PORT, default 21001)")
    parser.add_argument(
        "--policy", help="policy file (else VOUCH_POLICY, else ./vouch-policy.json if present)"
    )
    parser.add_argument(
        "--trust-anchors",
        metavar="PEM",
        help="CA certificates trusted for C2PA verification (with c2pa 0.29 and later a "
        "manifest from any CA not in it is invalid: use the C2PA trust list PEM)",
    )
    parser.add_argument(
        "--max-body-bytes", type=int, help="largest request body (default 33554432)"
    )
    return parser


def startup_notes(settings: BridgeSettings) -> List[str]:
    """What the bridge says when it starts: how callers authenticate, which
    DIDs it signs for, and the routes it serves."""
    notes = []
    if settings.local_only:
        notes.append(
            f"Token (send as Authorization: Bearer): saved in {settings.token_file}. "
            "Set VOUCH_MEDIA_TOKEN to use your own."
        )
    else:
        notes.append("Callers send Authorization: Bearer <VOUCH_MEDIA_TOKEN>.")
    if not settings.held_keys:
        notes.append(
            "No signing key, so POST /sign, /audio/sign and /audio/embed answer 403. "
            "Set VOUCH_KEY to a key file (`vouch keys convert` writes one), keyring:<did>, "
            "or ephemeral for a throwaway test identity."
        )
    else:
        notes.append(f"Signing for {', '.join(settings.held_keys)}")
    notes.append(
        "Routes: POST /sign {image_base64, did, display_name}, POST /verify {image_base64}, "
        "POST /audio/sign and /audio/embed {audio_base64, did}, POST /audio/detect "
        "{audio_base64}, GET /health."
    )
    return notes


def main(argv: Optional[List[str]] = None) -> None:
    """Entry point of ``vouch media serve``.

    It refuses to start on a non-loopback address without a token, and when a
    removed setting (VOUCH_MEDIA_BRIDGE_*) is still set.
    """
    import sys

    args = build_parser().parse_args(argv)

    import uvicorn

    from vouch.servers.media.config import BridgeConfigError, configure

    configure(
        host=args.host,
        port=args.port,
        trust_anchors=args.trust_anchors,
        max_body_bytes=args.max_body_bytes,
        policy=args.policy,
    )
    global _settings
    try:
        settings = load_settings()
    except BridgeConfigError as e:
        print(f"Refusing to start: {e}", file=sys.stderr)
        sys.exit(2)
    except PolicyError as e:
        print(f"Refusing to start: {e}", file=sys.stderr)
        sys.exit(2)
    if settings.local_only and not is_loopback_host(settings.bridge_host):
        print(
            f"Refusing to start on {settings.bridge_host} without a token: "
            "set VOUCH_MEDIA_TOKEN (at least 32 characters), or bind to 127.0.0.1.",
            file=sys.stderr,
        )
        sys.exit(2)
    _settings = settings
    print(
        f"Starting the Vouch Protocol media server on {settings.bridge_host}:{settings.bridge_port}"
    )
    for line in startup_notes(settings):
        print(line)
    uvicorn.run(
        app,
        host=settings.bridge_host,
        port=settings.bridge_port,
        # The client address is the real peer; a proxy header never makes a
        # caller look local.
        proxy_headers=False,
    )
