"""Tell the app which client certificate each HTTPS request came with, on uvicorn.

A guard given ``spiffe=`` checks which workspace (which SPIFFE ID) a call
comes from, and ``peer_certificate=`` reads it from the client's certificate.
uvicorn checks that certificate, and does not pass it on to the app. This
class does::

    uvicorn server:app --http vouch.integrations.uvicorn_tls:HTTPProtocol \\
        --ssl-keyfile server.key --ssl-certfile server.pem \\
        --ssl-ca-certs workspaces-ca.pem --ssl-cert-reqs 2

``--ssl-cert-reqs 2`` turns away a client that has no certificate from that
authority. uvicorn takes a class on its command line from release 0.36. In code
it is ``uvicorn.run("server:app", http=HTTPProtocol, ...)``, in any release.

It is the class uvicorn picks by itself, and changes one thing: each HTTP
request carries the ASGI ``tls`` extension, filled from the connection. A header
is never read. A WebSocket gets no certificate, so a guard refuses it.
"""

from __future__ import annotations

from typing import Any

try:
    from uvicorn.protocols.http.auto import AutoHTTPProtocol
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "vouch.integrations.uvicorn_tls is for the uvicorn web server: pip install uvicorn"
    ) from exc

from vouch.identity.spiffe import tls_extension_from_ssl_object

__all__ = ["HTTPProtocol"]


class HTTPProtocol(AutoHTTPProtocol):  # type: ignore[misc, valid-type]
    """uvicorn's own HTTP protocol, which also says who the client is.

    Give it to uvicorn as ``--http vouch.integrations.uvicorn_tls:HTTPProtocol``
    or, in code, ``http=HTTPProtocol``.
    """

    def connection_made(self, transport: Any) -> None:
        super().connection_made(transport)
        app = self.app
        # The handshake is over, and cannot change the certificate after.
        client = tls_extension_from_ssl_object(transport.get_extra_info("ssl_object"))

        async def with_client_certificate(scope: Any, receive: Any, send: Any) -> Any:
            # Always this connection's own, whatever was there before. The scope
            # itself stays uvicorn's: its access log reads what the app changes.
            scope["extensions"] = {**(scope.get("extensions") or {}), "tls": dict(client)}
            return await app(scope, receive, send)

        self.app = with_client_certificate
