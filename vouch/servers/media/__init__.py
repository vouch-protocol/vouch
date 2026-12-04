"""
Vouch Protocol media server: an HTTP API for C2PA image and audio signing and
verification (``pip install "vouch-protocol[media-server]"``).

It wraps the media profile (C2PA manifest embedding and the QR badge) as a
FastAPI service. Start it with:

    vouch media serve

It listens on 127.0.0.1:21001 unless ``--host`` / ``--port`` (or
VOUCH_MEDIA_HOST / VOUCH_MEDIA_PORT) say otherwise; any other address needs a
token of at least 32 characters in VOUCH_MEDIA_TOKEN. It signs only for the identity
VOUCH_KEY names. See :mod:`vouch.servers.media.config` for every setting.
"""

from vouch._extras import require as _require

_require("media-server", "the media server", "fastapi", "pydantic")
