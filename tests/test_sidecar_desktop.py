"""The signing daemon's job, done by the Go sidecar: browser origins by
allow-list, a token saved for browser callers, and content signing only with
consent on."""

import os
import stat
import urllib.error
import urllib.request

import _go_sidecar  # noqa: E402

# A browser caller. (The policy schema takes http(s) origins only.)
EXT = "https://app.example.com"
DID = "did:web:localhost"


def _get(url, path, origin=None, token=None):
    request = urllib.request.Request(url + path)
    if origin:
        request.add_header("Origin", origin)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, dict(response.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


def test_browser_callers_need_the_saved_token(tmp_path):
    flags = ["--did", DID, "--key", "ephemeral"]
    policy = {"network": {"allowedOrigins": [EXT]}}
    with _go_sidecar.running(flags, str(tmp_path), policy=policy) as url:
        token_file = tmp_path / ".vouch" / "sidecar-token"
        assert token_file.exists()
        assert stat.S_IMODE(os.stat(token_file).st_mode) == 0o600
        token = token_file.read_text().strip()
        assert _get(url, "/health", EXT)[0] == 401
        status, headers = _get(url, "/health", EXT, token)
        assert status == 200 and headers.get("Access-Control-Allow-Origin") == EXT
        assert _get(url, "/health", "https://evil.example.com", token)[0] == 403
        # Without signing.consent the sidecar signs no free text.
        assert _go_sidecar.post(url, "/sign/content", {"content": "x"}, token)[0] == 404
    # The next start keeps the same token.
    with _go_sidecar.running(flags, str(tmp_path), policy=policy):
        assert token_file.read_text().strip() == token


def test_bad_desktop_settings_stop_the_start(tmp_path):
    flags = ["--did", DID, "--key", "ephemeral"]
    out = _go_sidecar.start_failure(flags, str(tmp_path), policy={"signing": {"consent": "prompt"}})
    assert "/signing/consent" in out and '"never", "first-use" or "always"' in out
    out = _go_sidecar.start_failure(
        flags, str(tmp_path), policy={"network": {"allowedOrigins": ["*"]}}
    )
    assert "/network/allowedOrigins" in out and "is not an origin" in out
    for removed in (["--consent", "always"], ["--allow-origin", EXT]):
        assert "flag provided but not defined" in _go_sidecar.start_failure(
            flags + removed, str(tmp_path)
        )
