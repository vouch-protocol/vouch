"""The generated API clients carry every field the media bridge's /verify
returns, and the committed spec matches the app."""

import base64
import io
import json
import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("pydantic")

ROOT = Path(__file__).resolve().parents[1]
CLIENTS = ROOT / "sdks" / "clients"


def _bridge_fields():
    from vouch.servers.media.server import VerifyResponse

    return list(VerifyResponse.model_fields)


def test_the_committed_spec_has_the_verify_response_the_app_serves():
    from vouch.servers.media.server import app

    served = app.openapi()["components"]["schemas"]["VerifyResponse"]
    committed = json.loads((CLIENTS / "openapi.json").read_text())
    assert committed["components"]["schemas"]["VerifyResponse"] == served


def test_the_python_client_reads_every_verify_field(monkeypatch):
    pytest.importorskip("dateutil")  # the generated client needs python-dateutil
    monkeypatch.syspath_prepend(str(CLIENTS / "python"))
    for name in [m for m in sys.modules if m.startswith("vouch_api_client")]:
        monkeypatch.delitem(sys.modules, name)
    from vouch_api_client.models.verify_response import VerifyResponse

    report = {name: None for name in _bridge_fields()}
    report.update(
        is_valid=True,
        identity_verified=True,
        title="Quay",
        identity_version=2,
        unverified_fields=["signed_at"],
    )
    parsed = VerifyResponse.from_dict(report)
    assert set(_bridge_fields()) <= set(VerifyResponse.model_fields)
    assert parsed.title == "Quay"
    assert parsed.identity_version == 2
    assert parsed.unverified_fields == ["signed_at"]


def test_the_typescript_client_reads_every_verify_field():
    source = (CLIENTS / "typescript" / "src" / "models" / "VerifyResponse.ts").read_text()
    for name in _bridge_fields():
        camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), name)
        assert f"json['{name}']" in source, name
        assert f"{camel}?:" in source or f"{camel}:" in source, camel


def test_a_real_verify_report_parses_in_the_python_client(monkeypatch, tmp_path):
    pytest.importorskip("c2pa")
    Image = pytest.importorskip("PIL.Image")
    from fastapi.testclient import TestClient

    import vouch.servers.media.audio_routes as audio_mod
    import vouch.servers.media.server as bridge_mod
    from vouch import generate_identity

    held = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", held.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", held.did)
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "client-secret")
    monkeypatch.delenv("VOUCH_MEDIA_HOST", raising=False)
    monkeypatch.setattr(bridge_mod, "_settings", None)
    monkeypatch.setattr(audio_mod, "_settings", None)
    from _bridge_test_ca import BridgeRoots

    BridgeRoots(monkeypatch, bridge_mod, audio_mod, tmp_path)
    auth = {"Authorization": "Bearer client-secret"}
    client = TestClient(bridge_mod.app)

    buf = io.BytesIO()
    Image.new("RGB", (96, 96), (10, 120, 60)).save(buf, "PNG")
    signed = client.post(
        "/sign",
        json={
            "image_base64": base64.b64encode(buf.getvalue()).decode(),
            "did": held.did,
            "display_name": "Desk",
            "title": "Harbour",
        },
        headers=auth,
    ).json()
    assert signed["success"] is True, signed
    report = client.post(
        "/verify", json={"image_base64": signed["signed_image_base64"]}, headers=auth
    ).json()

    pytest.importorskip("dateutil")  # the generated client needs python-dateutil
    monkeypatch.syspath_prepend(str(CLIENTS / "python"))
    for name in [m for m in sys.modules if m.startswith("vouch_api_client")]:
        monkeypatch.delitem(sys.modules, name)
    from vouch_api_client.models.verify_response import VerifyResponse

    parsed = VerifyResponse.from_dict(report)
    assert parsed.identity_verified is True
    assert parsed.title == "Harbour"
    assert parsed.identity_version == 2
    assert parsed.unverified_fields == []
