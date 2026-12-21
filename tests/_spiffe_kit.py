"""SPIFFE test material: a trust domain's CA, X.509-SVIDs, JWT-SVIDs, and a
fake SPIFFE Workload API served over a Unix socket with py-spiffe's own
generated gRPC code. Everything is generated per test; nothing is checked in.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from concurrent import futures
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


class Authority:
    """One trust domain's X.509 authority."""

    def __init__(self, trust_domain: str = "example.org", now: datetime = NOW) -> None:
        self.trust_domain = trust_domain
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, trust_domain)])
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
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
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"spiffe://{trust_domain}")]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )

    def svid(
        self,
        path: str = "/ns/prod/sa/agent",
        *,
        not_before: Optional[datetime] = None,
        not_after: Optional[datetime] = None,
        uris: Optional[List[str]] = None,
        ca: bool = False,
        trust_domain: Optional[str] = None,
        dns: Optional[List[str]] = None,
        subject: str = "SPIRE",
    ) -> Tuple[x509.Certificate, Any]:
        """(leaf certificate, its private key) for a workload, or for a web
        server when ``dns`` gives its host names."""
        key = ec.generate_private_key(ec.SECP256R1())
        td = trust_domain or self.trust_domain
        names = uris if uris is not None else [f"spiffe://{td}{path}"]
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject)]))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before or NOW - timedelta(minutes=5))
            .not_valid_after(not_after or NOW + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=True,
                    key_cert_sign=ca,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        kinds = [x509.UniformResourceIdentifier(u) for u in names]
        if dns:
            kinds = [x509.DNSName(name) for name in dns]
        if kinds:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(kinds),
                critical=False,
            )
        return builder.sign(self.key, hashes.SHA256()), key

    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def pkcs8(key: Any) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


# ---------------------------------------------------------------------------
# JWT-SVIDs
# ---------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class JwtAuthority:
    """One trust domain's JWT signing key (ES256)."""

    def __init__(self, trust_domain: str = "example.org", kid: str = "k1") -> None:
        self.trust_domain = trust_domain
        self.kid = kid
        self.key = ec.generate_private_key(ec.SECP256R1())

    def jwks(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return json.dumps(
            {
                "keys": [
                    {
                        "kty": "EC",
                        "crv": "P-256",
                        "kid": self.kid,
                        "use": "jwt-svid",
                        "x": _b64(numbers.x.to_bytes(32, "big")),
                        "y": _b64(numbers.y.to_bytes(32, "big")),
                    }
                ]
            }
        ).encode()

    def token(self, spiffe_id: str, audience: str, *, expires: datetime) -> str:
        import jwt  # pyjwt, a py-spiffe dependency

        return jwt.encode(
            {"sub": spiffe_id, "aud": [audience], "exp": int(expires.timestamp())},
            self.key,
            algorithm="ES256",
            headers={"kid": self.kid, "typ": "JWT"},
        )


# ---------------------------------------------------------------------------
# A fake SPIFFE Workload API
# ---------------------------------------------------------------------------


class FakeWorkloadApi:
    """The SPIFFE Workload API over a Unix socket, answering with the SVIDs
    and bundles it was given. It insists on the ``workload.spiffe.io``
    header, as a real agent does."""

    def __init__(
        self,
        *,
        x509: Optional[Tuple[str, bytes, bytes, bytes]] = None,
        jwt: Optional[Tuple[str, str]] = None,
        jwt_bundles: Optional[dict] = None,
    ) -> None:
        import grpc
        from spiffe._proto import workload_pb2, workload_pb2_grpc

        self._dir = tempfile.mkdtemp(prefix="spiffe-")
        self.path = os.path.join(self._dir, "agent.sock")
        self.address = f"unix://{self.path}"
        api = self

        class Servicer(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
            def _check(self, context: Any) -> None:
                meta = dict(context.invocation_metadata())
                if meta.get("workload.spiffe.io") != "true":
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, "missing security header")

            def FetchX509SVID(self, request: Any, context: Any) -> Any:
                self._check(context)
                if api._x509 is None:
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, "no identity issued")
                spiffe_id, chain, key, bundle = api._x509
                yield workload_pb2.X509SVIDResponse(
                    svids=[
                        workload_pb2.X509SVID(
                            spiffe_id=spiffe_id, x509_svid=chain, x509_svid_key=key, bundle=bundle
                        )
                    ]
                )

            def FetchJWTSVID(self, request: Any, context: Any) -> Any:
                self._check(context)
                if api._jwt is None:
                    context.abort(grpc.StatusCode.PERMISSION_DENIED, "no identity issued")
                spiffe_id, token = api._jwt
                return workload_pb2.JWTSVIDResponse(
                    svids=[workload_pb2.JWTSVID(spiffe_id=spiffe_id, svid=token)]
                )

            def FetchJWTBundles(self, request: Any, context: Any) -> Any:
                self._check(context)
                yield workload_pb2.JWTBundlesResponse(bundles=api._jwt_bundles or {})

        self._x509 = x509
        self._jwt = jwt
        self._jwt_bundles = jwt_bundles
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
        workload_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(Servicer(), self._server)
        self._server.add_insecure_port(f"unix:{self.path}")
        self._server.start()

    def close(self) -> None:
        self._server.stop(0)
        try:
            os.unlink(self.path)
        except OSError:
            pass
        os.rmdir(self._dir)
