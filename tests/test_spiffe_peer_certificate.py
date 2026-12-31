"""Guard adapters read the mTLS peer certificate themselves (opt-in).

The FastAPI/Starlette/ASGI adapter takes the caller's SPIFFE ID from the
verified client certificate the server reports (the ASGI ``tls`` extension, or
a transport whose SSL context verified it), feeds it to the SPIFFE bridge, and
refuses everything else. Adversarial by default: a certificate the TLS layer
did not verify, two SPIFFE SANs, a trust domain that is not listed, a spoofed
header, and no TLS at all.
"""

from __future__ import annotations

import asyncio
import json
import ssl
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from _guard_kit import TARGET, guard, identity
from _spiffe_kit import Authority, der
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from vouch.guard import Call
from vouch.identity import spiffe as sp

PEER = "spiffe://example.org/ns/prod/sa/agent"
OTHER = "spiffe://example.org/ns/prod/sa/intruder"

NOW = datetime.now(timezone.utc)
CA = Authority("example.org", now=NOW)
ROGUE = Authority("example.org", now=NOW)


def svid(authority=CA, **kw):
    kw.setdefault("not_before", NOW - timedelta(minutes=5))
    kw.setdefault("not_after", NOW + timedelta(hours=1))
    return authority.svid(**kw)


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def scope_with(tls, **extra):
    return {"type": "http", "extensions": {"tls": tls}, **extra}


def tls_scope(chain, **kw):
    tls = {"tls_used": True, "client_cert_chain": [pem(c) for c in chain]}
    tls.update(kw)
    return scope_with(tls)


peer_reader = sp.PeerCertificate({"example.org": [CA.cert]})


# ---------------------------------------------------------------------------
# The ASGI tls extension
# ---------------------------------------------------------------------------


def test_a_verified_client_certificate_gives_its_spiffe_id():
    cert, _ = svid()
    assert peer_reader.read(tls_scope([cert])) == PEER


def test_a_leaf_must_chain_to_the_bundle_of_the_trust_domain_it_names():
    # A rogue or federated CA mints a leaf that names example.org: it is refused,
    # even though a server that trusts that CA for TLS would let it connect.
    rogue, _ = svid(ROGUE)
    with pytest.raises(sp.SpiffeError) as info:
        peer_reader.read(tls_scope([rogue]))
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED
    both = sp.PeerCertificate({"example.org": [CA.cert], "partner.example": [ROGUE.cert]})
    assert both.read_or_none(tls_scope([rogue])) is None
    # The partner CA is accepted for the partner's own trust domain.
    partner, _ = svid(ROGUE, uris=["spiffe://partner.example/ns/prod/sa/agent"])
    assert both.read(tls_scope([partner])) == "spiffe://partner.example/ns/prod/sa/agent"
    # And the example.org CA cannot mint partner.example IDs.
    forged, _ = svid(CA, uris=["spiffe://partner.example/ns/prod/sa/agent"])
    assert both.read_or_none(tls_scope([forged])) is None


@pytest.mark.parametrize(
    "tls, reason",
    [
        ({"tls_used": False}, sp.REASON_SVID_UNAVAILABLE),
        ({"tls_used": True}, sp.REASON_SVID_UNAVAILABLE),
        ({"tls_used": True, "client_cert_chain": []}, sp.REASON_SVID_UNAVAILABLE),
        ({"tls_used": True, "client_cert_chain": "not a list"}, sp.REASON_SVID_UNAVAILABLE),
        ({"tls_used": "yes"}, sp.REASON_SVID_UNAVAILABLE),
        ("a string", sp.REASON_SVID_UNAVAILABLE),
    ],
)
def test_no_tls_or_no_client_certificate_gives_no_id(tls, reason):
    with pytest.raises(sp.SpiffeError) as info:
        peer_reader.read(scope_with(tls))
    assert info.value.reason == reason


def test_a_certificate_the_tls_layer_did_not_verify_is_not_read():
    cert, _ = svid()
    scope = tls_scope([cert], client_cert_error="certificate verify failed")
    with pytest.raises(sp.SpiffeError) as info:
        peer_reader.read(scope)
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED
    assert peer_reader.read_or_none(scope) is None


def test_two_spiffe_uri_sans_are_refused():
    cert, _ = svid(uris=[PEER, OTHER])
    with pytest.raises(sp.SpiffeError) as info:
        peer_reader.read(tls_scope([cert]))
    assert info.value.reason == sp.REASON_SVID_MALFORMED


def test_a_trust_domain_outside_the_list_is_refused():
    cert, _ = svid(uris=["spiffe://evil.org/ns/prod/sa/agent"])
    with pytest.raises(sp.SpiffeError) as info:
        peer_reader.read(tls_scope([cert]))
    assert info.value.reason == sp.REASON_TRUST_DOMAIN


def test_a_ca_certificate_an_id_without_a_path_and_an_expired_one_are_refused():
    for kw in (
        {"ca": True},
        {"uris": ["spiffe://example.org"]},
        {"not_before": NOW - timedelta(hours=3), "not_after": NOW - timedelta(hours=2)},
        {"uris": ["https://example.org/x"]},
        {"uris": []},
    ):
        cert, _ = svid(**kw)
        assert peer_reader.read_or_none(tls_scope([cert])) is None, kw


def test_a_trust_bundle_for_every_domain_is_required():
    for bad in (
        {},
        None,
        [],
        ["example.org"],
        {"example.org": []},
        {"Not A Domain": [CA.cert]},
        {"example.org": None},
        {"example.org": ["not a certificate"]},
    ):
        with pytest.raises((ValueError, TypeError)):
            sp.PeerCertificate(bad)


def test_no_scope_and_no_extension_give_no_id():
    assert peer_reader.read_or_none({"type": "http"}) is None
    assert peer_reader.read_or_none({"type": "http", "extensions": {}}) is None
    # The server's transport is not a source: only the ASGI tls extension is.
    assert peer_reader.read_or_none({"type": "http", "transport": object()}) is None
    assert peer_reader.read_or_none(None) is None


def test_the_headers_in_a_scope_are_never_the_peer():
    headers = [
        (b"x-forwarded-client-cert", f"URI={PEER}".encode()),
        (b"x-spiffe-id", PEER.encode()),
        (b"ssl-client-cert", pem(svid()[0]).replace("\n", " ").encode()),
    ]
    assert peer_reader.read_or_none({"type": "http", "headers": headers}) is None


# ---------------------------------------------------------------------------
# The tls extension built from a real TLS connection
# ---------------------------------------------------------------------------


def _write(directory: Path, name: str, cert, key) -> tuple:
    cert_file = directory / f"{name}.pem"
    key_file = directory / f"{name}.key"
    cert_file.write_text(pem(cert))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_file), str(key_file)


async def _handshake(verify_mode, client_cert, trust_server=True):
    """Run a real TLS handshake; give the server-side transport scope or None."""
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        ca_file = directory / "ca.pem"
        ca_file.write_text(pem(CA.cert))
        server_cert, server_key = svid(uris=["spiffe://example.org/server"])
        server_files = _write(directory, "server", server_cert, server_key)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(*server_files)
        server_ctx.load_verify_locations(str(ca_file))
        server_ctx.verify_mode = verify_mode
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_REQUIRED
        client_ctx.load_verify_locations(str(ca_file))
        if client_cert is not None:
            client_ctx.load_cert_chain(*_write(directory, "client", *client_cert))
        got: dict = {}
        done = asyncio.Event()

        async def handle(reader, writer):
            extension = sp.tls_extension_from_ssl_object(writer.get_extra_info("ssl_object"))
            got["scope"] = {"type": "http", "extensions": {"tls": extension}}
            got["id"] = peer_reader.read_or_none(got["scope"])
            done.set()
            await asyncio.sleep(0.05)
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
        port = server.sockets[0].getsockname()[1]
        try:
            _r, w = await asyncio.open_connection("127.0.0.1", port, ssl=client_ctx)
            w.write(b"x")
            await w.drain()
            await asyncio.wait_for(done.wait(), 5)
            w.close()
        except (ssl.SSLError, ConnectionError, asyncio.TimeoutError):
            return None
        finally:
            server.close()
        return got


def test_the_extension_from_a_connection_that_verified_the_client_gives_its_id():
    got = asyncio.run(_handshake(ssl.CERT_REQUIRED, svid()))
    assert got is not None and got["id"] == PEER


def test_the_extension_from_a_connection_that_did_not_demand_a_certificate_gives_no_id():
    # The client offers a good certificate, but the server never required or
    # validated one, so the certificate is not trusted.
    for mode in (ssl.CERT_NONE, ssl.CERT_OPTIONAL):
        got = asyncio.run(_handshake(mode, svid()))
        assert got is not None and got["id"] is None, mode


def test_a_client_certificate_from_another_ca_never_gets_an_id():
    got = asyncio.run(_handshake(ssl.CERT_REQUIRED, svid(ROGUE)))
    assert got is None or got["id"] is None


def test_a_client_with_no_certificate_gets_no_id():
    got = asyncio.run(_handshake(ssl.CERT_OPTIONAL, None))
    assert got is not None and got["id"] is None


# ---------------------------------------------------------------------------
# The FastAPI / Starlette adapter
# ---------------------------------------------------------------------------


def spiffe_guard(did, **kw):
    g = guard({"issuers": [did]})
    bindings = sp.SpiffeBindings(kw.pop("bindings"), trust_domains=["example.org"])
    return type(g)(g.policy, replay_store=g.replay_store, spiffe=bindings)


class InjectTls:
    """What a TLS-terminating ASGI server does: set scope['extensions']['tls']."""

    def __init__(self, app, tls):
        self.app, self.tls = app, tls

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.tls is not None:
            scope["extensions"] = {"tls": self.tls}
        await self.app(scope, receive, send)


@pytest.fixture
def adapter():
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    binding = sp.issue_binding(signer, PEER)

    def build(tls=None, *, opt_in=True, bundles=None):
        route_guard = RouteGuard(
            spiffe_guard(did, bindings=[binding]),
            peer_certificate=(
                sp.PeerCertificate(bundles or {"example.org": [CA.cert]}) if opt_in else None
            ),
        )
        api = FastAPI()

        @api.get("/items")
        async def items(passport=Depends(route_guard(action="read"))):  # noqa: B008
            return {"iss": passport.issuer}

        return TestClient(InjectTls(api, tls), raise_server_exceptions=False)

    def call(client, **headers):
        credential = json.dumps(
            signer.sign(
                {
                    "action": "read",
                    "target": TARGET,
                    "resource": "GET http://testserver/items",
                }
            )
        )
        return client.get("/items", headers={"Vouch-Credential": credential, **headers})

    return build, call, did


def tls_ext(chain, **kw):
    out = {"tls_used": True, "client_cert_chain": [pem(c) for c in chain]}
    out.update(kw)
    return out


def refused_for_no_peer(response):
    assert response.status_code == 401, response.text
    body = response.json()["detail"]
    assert body["reason"] == "untrusted issuer"
    assert body["detail"] == sp.DETAIL_NO_PEER


def test_the_route_runs_for_the_bound_workload_over_verified_tls(adapter):
    build, call, did = adapter
    response = call(build(tls_ext([svid()[0]])))
    assert response.status_code == 200, response.text
    assert response.json() == {"iss": did}


def test_a_certificate_the_tls_layer_did_not_verify_is_refused(adapter):
    build, call, _ = adapter
    refused_for_no_peer(call(build(tls_ext([svid()[0]], client_cert_error="bad certificate"))))


def test_two_spiffe_sans_and_a_wrong_trust_domain_are_refused(adapter):
    build, call, _ = adapter
    refused_for_no_peer(call(build(tls_ext([svid(uris=[PEER, OTHER])[0]]))))
    refused_for_no_peer(
        call(build(tls_ext([svid(uris=["spiffe://evil.org/ns/prod/sa/agent"])[0]])))
    )
    refused_for_no_peer(call(build(tls_ext([svid()[0]]), bundles={"other.org": [CA.cert]})))


def test_a_leaf_from_a_federated_ca_naming_this_domain_is_refused(adapter):
    build, call, _ = adapter
    refused_for_no_peer(call(build(tls_ext([svid(ROGUE)[0]]))))


def test_the_right_workload_is_still_checked_against_the_binding(adapter):
    build, call, _ = adapter
    response = call(build(tls_ext([svid(path="/ns/prod/sa/intruder")[0]])))
    assert response.status_code == 401
    assert response.json()["detail"]["detail"] == sp.DETAIL_MISMATCH


def test_a_spoofed_header_is_not_a_peer(adapter):
    build, call, _ = adapter
    spoof = {
        "X-Forwarded-Client-Cert": f"URI={PEER}",
        "X-Spiffe-Id": PEER,
        "X-Client-Cert": pem(svid()[0]),
    }
    # No TLS at all, and TLS without a client certificate.
    refused_for_no_peer(call(build(None), **spoof))
    refused_for_no_peer(call(build({"tls_used": True}), **spoof))
    # A header cannot replace a certificate that failed, either.
    refused_for_no_peer(call(build(tls_ext([svid()[0]], client_cert_error="bad")), **spoof))


def test_without_the_opt_in_the_adapter_reads_no_certificate(adapter):
    build, call, _ = adapter
    refused_for_no_peer(call(build(tls_ext([svid()[0]]), opt_in=False)))


def test_route_guard_takes_only_a_peer_certificate_reader():
    pytest.importorskip("fastapi")
    from vouch.guard.fastapi import RouteGuard

    did, _signer = identity()
    with pytest.raises(TypeError):
        RouteGuard(guard({"issuers": [did]}), peer_certificate="spiffe://example.org/x")


def test_a_call_made_by_hand_still_takes_the_peer_as_given():
    did, signer = identity()
    g = spiffe_guard(did, bindings=[sp.issue_binding(signer, PEER)])
    credential = json.dumps(
        signer.sign({"action": "read", "target": TARGET, "resource": "r"}, valid_seconds=60)
    )
    peer = sp.peer_spiffe_id(der(svid()[0]))
    assert g.check(credential, Call("read", "r", peer_spiffe_id=peer)).allowed


def test_the_extension_helper_reports_no_tls_for_no_connection():
    assert sp.tls_extension_from_ssl_object(None) == {"tls_used": False}
    assert peer_reader.read_or_none({"extensions": {"tls": {"tls_used": False}}}) is None


def _intermediate_authority():
    """An Authority whose certificate is an intermediate issued by CA."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    inter = Authority("example.org", now=NOW)
    inter.key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "intermediate")])
    inter.cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(CA.cert.subject)
        .public_key(inter.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(minutes=5))
        .not_valid_after(NOW + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(CA.key, hashes.SHA256())
    )
    return inter


class _FakeSslObject:
    """What the helper reads of an ssl.SSLObject."""

    def __init__(self, leaf, chain=None):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.verify_mode = ssl.CERT_REQUIRED
        self._leaf = der(leaf)
        self._chain = chain
        if chain is not None:
            self.get_verified_chain = lambda: [der(c) for c in chain]

    def getpeercert(self, binary_form=False):
        return self._leaf if binary_form else {"subject": ()}


def test_the_extension_carries_the_verified_chain_when_the_connection_has_it():
    inter = _intermediate_authority()
    leaf, _ = svid(inter)
    # Through an intermediate: the leaf alone does not chain to the bundle...
    alone = sp.tls_extension_from_ssl_object(_FakeSslObject(leaf))
    assert len(alone["client_cert_chain"]) == 1
    assert peer_reader.read_or_none({"extensions": {"tls": alone}}) is None
    # ...but the verified chain does.
    full = sp.tls_extension_from_ssl_object(_FakeSslObject(leaf, [leaf, inter.cert, CA.cert]))
    assert len(full["client_cert_chain"]) == 3
    assert peer_reader.read({"extensions": {"tls": full}}) == PEER
    # A chain that does not start at the presented leaf is not used.
    other, _ = svid()
    wrong = sp.tls_extension_from_ssl_object(_FakeSslObject(leaf, [other, inter.cert]))
    assert len(wrong["client_cert_chain"]) == 1


def test_a_real_handshake_through_an_intermediate():
    inter = _intermediate_authority()
    leaf, key = svid(inter)

    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "ca.pem").write_text(pem(CA.cert))
            server_cert, server_key = svid(uris=["spiffe://example.org/server"])
            server_files = _write(directory, "server", server_cert, server_key)
            client_files = _write(directory, "client", leaf, key)
            (directory / "client.pem").write_text(pem(leaf) + pem(inter.cert))
            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(*server_files)
            server_ctx.load_verify_locations(str(directory / "ca.pem"))
            server_ctx.verify_mode = ssl.CERT_REQUIRED
            client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_ctx.check_hostname = False
            client_ctx.load_verify_locations(str(directory / "ca.pem"))
            client_ctx.load_cert_chain(*client_files)
            got = {}
            done = asyncio.Event()

            async def handle(reader, writer):
                extension = sp.tls_extension_from_ssl_object(writer.get_extra_info("ssl_object"))
                got["id"] = peer_reader.read_or_none({"extensions": {"tls": extension}})
                got["chain"] = len(extension.get("client_cert_chain", []))
                done.set()
                await asyncio.sleep(0.05)
                writer.close()

            server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
            port = server.sockets[0].getsockname()[1]
            try:
                _r, w = await asyncio.open_connection("127.0.0.1", port, ssl=client_ctx)
                w.write(b"x")
                await w.drain()
                await asyncio.wait_for(done.wait(), 5)
                w.close()
            finally:
                server.close()
            return got

    got = asyncio.run(run())
    if hasattr(ssl.SSLObject, "get_verified_chain"):
        assert got["id"] == PEER and got["chain"] >= 2
    else:
        # Before Python 3.13 only the leaf is available, so a leaf issued through an intermediate is refused.
        assert got["id"] is None and got["chain"] == 1
