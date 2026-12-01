"""
Tests for the Python signing sidecar (`vouch sidecar`).

The sidecar holds the agent's key and signs what the agent is about to do. These
tests drive it the way a caller would, check that what it signs really verifies,
and check that everything it should refuse is refused.
"""

import argparse
import copy
import io
import json
import threading
import types
import urllib.error
import urllib.request

import pytest

import vouch
from vouch import cli, sidecar
from vouch.keys import KeyManager, generate_identity
from vouch.sidecar import Sidecar, SidecarConfig, SidecarError
from vouch.verifier import MissingMLDSA44KeyError

DID = "did:web:agent.example.com"
HEADERS = {"Host": "127.0.0.1:8877", "Content-Type": "application/json"}
INTENT = {
    "action": "read.file",
    "target": "report",
    "resource": "https://api.example.com/private/customer-8842",
}


@pytest.fixture
def temp_keystore(tmp_path, monkeypatch):
    """Point KeyManager at a temp directory and clear the sidecar's env settings."""
    keystore = tmp_path / "keys"
    keystore.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keystore): orig_init(self, str(keystore))
    )
    for name in (
        sidecar.SEED_ENV,
        sidecar.PRIVATE_KEY_ENV,
        sidecar.DID_ENV,
        sidecar.PASSPHRASE_ENV,
        sidecar.PASSWORD_ENV,
        sidecar.TOKEN_ENV,
        sidecar.HOST_ENV,
        sidecar.DEFAULT_VALIDITY_ENV,
        sidecar.MAX_VALIDITY_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return keystore


def make(keys=None, log=None, **config):
    """A sidecar for a fresh identity, plus that identity."""
    keys = keys or generate_identity("agent.example.com")
    signer = vouch.Signer(private_key=keys.private_key_jwk, did=keys.did)
    return Sidecar(signer, SidecarConfig(did=keys.did, **config), log_stream=log), keys


def post(sc, body, path="/sign", headers=None, method="POST"):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return sc.handle(method, path, {**HEADERS, **(headers or {})}, raw)


def get(sc, path, headers=None):
    return sc.handle("GET", path, {**HEADERS, **(headers or {})}, b"")


def window(credential):
    from datetime import datetime

    fmt = "%Y-%m-%dT%H:%M:%SZ"
    start = datetime.strptime(credential["validFrom"], fmt)
    end = datetime.strptime(credential["validUntil"], fmt)
    return int((end - start).total_seconds())


def stored(domain="agent.example.com", password=None):
    keys = generate_identity(domain)
    KeyManager().save_identity(keys, password=password)
    return keys


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def test_sign_returns_a_credential_that_verifies():
    sc, keys = make()

    response = post(sc, {"intent": INTENT})

    assert response.status == 200
    credential = response.json()
    assert credential["issuer"] == DID
    ok, passport = vouch.verify(credential, keys.public_key_jwk)
    assert ok and passport.action == "read.file"

    # The key the sidecar publishes checks the same credential (a second
    # check of one credential, so replay protection is off).
    published = get(sc, "/pubkey").json()["publicKeyMultibase"]
    assert vouch.verify(credential, published, replay_store=False)[0]

    # Any other key, or any change to the credential, fails.
    assert not vouch.verify(credential, generate_identity("agent.example.com").public_key_jwk)[0]
    altered = copy.deepcopy(credential)
    altered["credentialSubject"]["intent"]["action"] = "ledger.transfer"
    assert not vouch.verify(altered, keys.public_key_jwk)[0]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"issuer": DID, "action": "read.file", "args": {}},
        {"intent": {"action": "a", "target": "t"}},
        {"intent": {"action": "", "target": "t", "resource": "r"}},
        {"intent": {"action": ["a"], "target": "t", "resource": "r"}},
        {"intent": "read.file"},
        {"intent": INTENT, "payload": {"x": 1}},
        {"payload": {"action": "read.file"}},
        {"intent": INTENT, "validSeconds": -5},
        {"intent": INTENT, "validSeconds": "soon"},
        {"intent": INTENT, "validSeconds": True},
        {"intent": INTENT, "validSeconds": 1.5},
        {"intent": INTENT, "reputationScore": "high"},
        {"intent": INTENT, "delegationChain": "chain"},
        {"intent": INTENT, "credentialStatus": "revoked"},
        [INTENT],
        b'{"intent":',
        b"\xff\xfe not text",
    ],
)
def test_malformed_requests_are_refused(body):
    sc, _ = make()
    assert post(sc, body).status == 400


def test_sign_needs_post_and_json():
    sc, _ = make()
    assert sc.handle("GET", "/sign", HEADERS, b"").status == 405
    for content_type in ("", "text/plain", "application/x-www-form-urlencoded"):
        response = post(sc, {"intent": INTENT}, headers={"Content-Type": content_type})
        assert response.status == 415, content_type
    ok = post(sc, {"intent": INTENT}, headers={"Content-Type": "application/json; charset=utf-8"})
    assert ok.status == 200


def test_oversized_body_is_refused():
    sc, _ = make()
    huge = {"intent": {**INTENT, "resource": "x" * (sidecar.MAX_BODY_BYTES + 1)}}
    assert post(sc, huge).status == 413


def test_unknown_paths_are_not_found():
    sc, _ = make()
    for path in ("/", "/sign/", "/signature", "/admin", "/sign/hybrid/x"):
        assert get(sc, path).status == 404, path


# ---------------------------------------------------------------------------
# Validity: the caller chooses, the operator sets the default and the ceiling
# ---------------------------------------------------------------------------


def test_caller_chooses_validity_and_gets_the_default_otherwise():
    sc, _ = make(default_valid_seconds=900, max_valid_seconds=7200)

    assert window(post(sc, {"intent": INTENT}).json()) == 900
    assert window(post(sc, {"intent": INTENT, "validSeconds": 0}).json()) == 900
    assert window(post(sc, {"intent": INTENT, "validSeconds": 60}).json()) == 60
    assert window(post(sc, {"intent": INTENT, "validSeconds": 7200}).json()) == 7200
    assert window(post(sc, {"intent": INTENT, "valid_seconds": 1800}).json()) == 1800

    refused = post(sc, {"intent": INTENT, "validSeconds": 7201})
    assert refused.status == 400
    assert b"7200" in refused.body and b"900" in refused.body


@pytest.mark.parametrize("seconds", [30, 300, 3600])
def test_changing_the_default_changes_what_callers_get(seconds):
    sc, _ = make(default_valid_seconds=seconds, max_valid_seconds=3600)
    assert window(post(sc, {"intent": INTENT}).json()) == seconds


def test_a_default_past_the_maximum_is_refused_at_startup():
    with pytest.raises(SidecarError):
        make(default_valid_seconds=7200, max_valid_seconds=3600)
    with pytest.raises(SidecarError):
        make(default_valid_seconds=0, max_valid_seconds=3600)


@pytest.mark.parametrize(
    "text,seconds",
    [("90", 90), ("90s", 90), ("5m", 300), ("1h", 3600), ("1h30m", 5400), (" 2H ", 7200)],
)
def test_parse_duration(text, seconds):
    assert sidecar.parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "soon", "5 minutes", "1d", "-5m", "5m30", "m5", "1.5h"])
def test_parse_duration_rejects_other_text(text):
    with pytest.raises(SidecarError):
        sidecar.parse_duration(text)


def test_validity_window():
    assert sidecar.validity_window("10m", "2h") == (600, 7200)
    assert sidecar.validity_window("1h", "1h") == (3600, 3600)
    for default, maximum in (("2h", "1h"), ("0s", "1h"), ("0", "1h")):
        with pytest.raises(SidecarError):
            sidecar.validity_window(default, maximum)


# ---------------------------------------------------------------------------
# Token, allow-list, host check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [
        None,
        "Bearer wrong-horse",
        "Bearer ",
        "correct-horse",
        "Basic correct-horse",
        "Bearer correct-horse-and-more",
        "Bearer correct",
        "bearer correct-horse",
    ],
)
def test_wrong_tokens_are_refused(header):
    sc, _ = make(token="correct-horse")
    headers = {"Authorization": header} if header is not None else {}
    response = post(sc, {"intent": INTENT}, headers=headers)
    assert response.status == 401 and response.www_authenticate


def test_the_right_token_signs_and_public_endpoints_stay_open():
    sc, _ = make(token="correct-horse")
    assert (
        post(sc, {"intent": INTENT}, headers={"Authorization": "Bearer correct-horse"}).status
        == 200
    )
    assert get(sc, "/health").status == 200
    assert get(sc, "/pubkey").status == 200


def test_allowlist_is_enforced():
    sc, _ = make(allowed_actions=frozenset({"read.file"}))
    assert post(sc, {"intent": INTENT}).status == 200
    for action in ("ledger.transfer", "READ.FILE", "read.file ", "read"):
        response = post(sc, {"intent": {**INTENT, "action": action}})
        assert response.status == 403, action
        assert post(sc, {"intent": {**INTENT, "action": action}}, path="/sign/hybrid").status == 403


@pytest.mark.parametrize(
    "host",
    ["evil.example:8877", "evil.example", "127.0.0.1.evil.example:8877", "10.0.0.5:8877", ""],
)
def test_local_sidecar_ignores_foreign_host_names(host):
    sc, _ = make()
    for path, method in (("/sign", "POST"), ("/pubkey", "GET"), ("/health", "GET")):
        body = json.dumps({"intent": INTENT}).encode() if method == "POST" else b""
        assert sc.handle(method, path, {**HEADERS, "Host": host}, body).status == 403


@pytest.mark.parametrize(
    "host", ["localhost:8877", "127.0.0.1:8877", "[::1]:8877", "localhost", "::1"]
)
def test_local_host_names_are_served(host):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": host}).status == 200


def test_a_shared_sidecar_is_reached_by_name_and_relies_on_the_token():
    sc, _ = make(token="t0ken", loopback_only=False)
    headers = {"Host": "vouch-sidecar:8877", "Authorization": "Bearer t0ken"}
    assert post(sc, {"intent": INTENT}, headers=headers).status == 200
    assert post(sc, {"intent": INTENT}, headers={"Host": "vouch-sidecar:8877"}).status == 401


def test_check_exposure():
    for host in ("127.0.0.1", "localhost", "LOCALHOST", "::1", "[::1]", "127.0.0.53"):
        sidecar.check_exposure(host, "")
    for host in ("0.0.0.0", "", "::", "192.168.1.20", "sidecar.internal", "127.0.0.1.example.com"):
        with pytest.raises(SidecarError):
            sidecar.check_exposure(host, "")
        sidecar.check_exposure(host, "s3cret")


def test_load_allowlist(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(
        json.dumps(
            {"issuer": DID, "actions": [{"name": "read.file"}, {"name": "http.post"}, {"name": ""}]}
        )
    )
    assert sidecar.load_allowlist(str(good), DID) == frozenset({"read.file", "http.post"})

    with pytest.raises(SidecarError):
        sidecar.load_allowlist(str(good), "did:web:someone-else.example")
    for name, content in (
        ("empty.json", '{"actions": []}'),
        ("bad.json", '{"actions":'),
        ("list.json", "[]"),
    ):
        path = tmp_path / name
        path.write_text(content)
        with pytest.raises(SidecarError):
            sidecar.load_allowlist(str(path), DID)
    with pytest.raises(SidecarError):
        sidecar.load_allowlist(str(tmp_path / "missing.json"), DID)


# ---------------------------------------------------------------------------
# Post-quantum proof set
# ---------------------------------------------------------------------------


def suites(credential):
    proof = credential["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


def test_hybrid_mode_signs_with_both_proofs():
    keys = generate_identity("agent.example.com")
    plain, _ = make(keys)
    hybrid, _ = make(keys, hybrid=True)

    assert suites(post(plain, {"intent": INTENT}).json()) == ["eddsa-jcs-2022"]
    for credential in (
        post(hybrid, {"intent": INTENT}).json(),
        post(plain, {"intent": INTENT}, path="/sign/hybrid").json(),
    ):
        assert sorted(suites(credential)) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_hybrid_credential_needs_both_keys_to_verify():
    sc, keys = make(hybrid=True)
    credential = post(sc, {"intent": INTENT}).json()
    pq_key = get(sc, "/pubkey").json()["mldsa44"]["publicKeyMultibase"]

    ok, _ = vouch.Verifier.verify(
        credential, public_key=keys.public_key_jwk, mldsa44_public_key=pq_key
    )
    assert ok

    other, _ = make(hybrid=True)
    other_pq = get(other, "/pubkey").json()["mldsa44"]["publicKeyMultibase"]
    assert not vouch.Verifier.verify(
        credential, public_key=keys.public_key_jwk, mldsa44_public_key=other_pq
    )[0]

    altered = copy.deepcopy(credential)
    altered["credentialSubject"]["intent"]["action"] = "ledger.transfer"
    assert not vouch.Verifier.verify(
        altered, public_key=keys.public_key_jwk, mldsa44_public_key=pq_key
    )[0]

    # With only the Ed25519 key at hand the second proof cannot be checked.
    with pytest.raises(MissingMLDSA44KeyError):
        vouch.Verifier.verify(credential, public_key=keys.public_key_jwk)


def test_post_quantum_key_is_published_in_hybrid_mode():
    keys = generate_identity("agent.example.com")
    plain, _ = make(keys)
    hybrid, _ = make(keys, hybrid=True)

    assert len(get(plain, "/.well-known/did.json").json()["verificationMethod"]) == 1
    document = get(hybrid, "/.well-known/did.json").json()
    first, second = document["verificationMethod"]
    assert first["id"] == f"{DID}#key-1" and second["id"] == f"{DID}#key-2"
    assert second["type"] == "Multikey"
    assert vouch.multikey.decode(second["publicKeyMultibase"])[0] == "ML-DSA-44"
    assert document["assertionMethod"] == [f"{DID}#key-1", f"{DID}#key-2"]


# ---------------------------------------------------------------------------
# Read-only endpoints, health, logs
# ---------------------------------------------------------------------------


def test_read_only_endpoints():
    sc, keys = make(key_source=sidecar.KEY_EPHEMERAL)

    assert get(sc, "/did").json() == {"did": DID, "verificationMethod": f"{DID}#key-1"}
    document = get(sc, "/.well-known/did.json").json()
    assert document["id"] == DID
    method = document["verificationMethod"][0]
    assert method == {
        "id": f"{DID}#key-1",
        "type": "Multikey",
        "controller": DID,
        "publicKeyMultibase": get(sc, "/pubkey").json()["publicKeyMultibase"],
    }
    private_d = json.loads(keys.private_key_jwk)["d"]
    for path in ("/health", "/did", "/pubkey", "/.well-known/did.json"):
        assert private_d not in get(sc, path).body.decode()


def test_health_reports_the_last_signature():
    sc, _ = make(
        key_source=sidecar.KEY_FROM_KEYSTORE, default_valid_seconds=120, max_valid_seconds=600
    )

    before = get(sc, "/health").json()
    assert before["ready"] is True and before["lastSignedAt"] is None
    assert before["key"] == "keystore"
    assert (before["defaultValiditySeconds"], before["maxValiditySeconds"]) == (120, 600)

    post(sc, {})  # refused: not a signature
    assert get(sc, "/health").json()["lastSignedAt"] is None

    post(sc, {"intent": INTENT})
    assert get(sc, "/health").json()["lastSignedAt"].endswith("Z")


def test_logs_are_json_and_carry_no_secrets():
    log = io.StringIO()
    sc, keys = make(log=log, token="s3cret-token-value", verbose=True)

    post(sc, {"intent": INTENT}, headers={"Authorization": "Bearer s3cret-token-value"})
    post(sc, {"intent": INTENT}, headers={"Authorization": "Bearer wrong-guess"})
    get(sc, "/health")

    lines = [json.loads(line) for line in log.getvalue().splitlines()]
    signed = next(line for line in lines if line["msg"] == "signed")
    refused = next(line for line in lines if line["msg"] == "refused")
    assert signed["action"] == "read.file" and signed["did"] == DID
    assert signed["credential_id"].startswith("urn:uuid:") and signed["proof"] == "eddsa-jcs-2022"
    assert refused["status"] == 401 and refused["reason"]
    assert sum(1 for line in lines if line["msg"] == "request") == 3

    text = log.getvalue()
    private_d = json.loads(keys.private_key_jwk)["d"]
    for secret in ("s3cret-token-value", "wrong-guess", "customer-8842", private_d, "proofValue"):
        assert secret not in text


def test_quiet_mode_logs_signatures_only():
    log = io.StringIO()
    sc, _ = make(log=log)
    get(sc, "/health")
    post(sc, {"intent": {**INTENT, "action": "a" * 5000}})
    lines = [json.loads(line) for line in log.getvalue().splitlines()]
    assert [line["msg"] for line in lines] == ["signed"]
    assert len(lines[0]["action"]) <= sidecar.MAX_LOGGED_TEXT


# ---------------------------------------------------------------------------
# Which identity: the keystore by default, with nothing to pass
# ---------------------------------------------------------------------------


def test_one_identity_in_the_keystore_needs_no_flags(temp_keystore):
    keys = stored()
    identity = sidecar.resolve_identity(environ={})
    assert identity.did == DID and identity.source == sidecar.KEY_FROM_KEYSTORE
    assert json.loads(identity.private_jwk)["d"] == json.loads(keys.private_key_jwk)["d"]


def test_identity_is_found_by_did(temp_keystore):
    stored("other.example.com")
    keys = stored()
    identity = sidecar.resolve_identity(did=DID, environ={})
    assert json.loads(identity.private_jwk)["d"] == json.loads(keys.private_key_jwk)["d"]


def test_several_identities_need_a_choice(temp_keystore):
    stored("a.example.com")
    stored("b.example.com")
    with pytest.raises(SidecarError) as error:
        sidecar.resolve_identity(environ={})
    assert "did:web:a.example.com" in str(error.value) and "--did" in str(error.value)


@pytest.mark.parametrize("did", [None, DID])
def test_no_key_anywhere_fails(temp_keystore, did):
    with pytest.raises(SidecarError) as error:
        sidecar.resolve_identity(did=did, environ={})
    assert "no signing key" in str(error.value) and "--dev" in str(error.value)


@pytest.mark.parametrize(
    "lookalike",
    ["did-web-agent.example.com", "did/web/agent.example.com", "../did-web-agent.example.com"],
)
def test_keystore_file_must_name_the_requested_did(temp_keystore, lookalike):
    stored()
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(did=lookalike, environ={})


def test_locked_identity_opens_with_the_passphrase(temp_keystore):
    keys = stored(password="correct horse battery staple")
    asked = []

    def ask(did):
        asked.append(did)
        return "correct horse battery staple"

    identity = sidecar.resolve_identity(environ={}, ask_passphrase=ask)
    assert asked == [DID]
    assert json.loads(identity.private_jwk)["d"] == json.loads(keys.private_key_jwk)["d"]

    from_env = sidecar.resolve_identity(
        environ={sidecar.PASSPHRASE_ENV: "correct horse battery staple"}
    )
    assert from_env.did == DID


def test_locked_identity_refuses_a_wrong_or_missing_passphrase(temp_keystore):
    stored(password="correct horse battery staple")
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(environ={}, ask_passphrase=lambda did: "wrong")
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(environ={}, ask_passphrase=lambda did: "")
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(environ={})


# ---------------------------------------------------------------------------
# Explicit key sources and --dev
# ---------------------------------------------------------------------------


def test_key_file_names_its_own_did(temp_keystore, tmp_path):
    keys = generate_identity("agent.example.com")
    path = tmp_path / "identity.json"
    path.write_text(
        json.dumps(
            {
                "id": DID,
                "encrypted": False,
                "public_key": keys.public_key_jwk,
                "private_key": keys.private_key_jwk,
            }
        )
    )

    identity = sidecar.resolve_identity(key_path=str(path), environ={})
    assert identity.did == DID and identity.source == sidecar.KEY_FROM_FILE
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(key_path=str(path), did="did:web:someone-else.example", environ={})


def test_bare_jwk_needs_a_did(temp_keystore, tmp_path):
    path = tmp_path / "agent.jwk"
    path.write_text(generate_identity().private_key_jwk)
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(key_path=str(path), environ={})
    assert sidecar.resolve_identity(key_path=str(path), did=DID, environ={}).did == DID
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(key_path=str(tmp_path / "missing.jwk"), did=DID, environ={})


def test_bad_key_files_are_refused(temp_keystore, tmp_path):
    good = json.loads(generate_identity().private_key_jwk)
    other = json.loads(generate_identity().private_key_jwk)
    cases = {
        "not json": "not json",
        "list": "[]",
        "wrong curve": json.dumps({**good, "crv": "X25519"}),
        "wrong type": json.dumps({**good, "kty": "EC"}),
        "public only": json.dumps({k: v for k, v in good.items() if k != "d"}),
        "short key": json.dumps({**good, "d": good["d"][:20]}),
        "mismatched public": json.dumps({**good, "x": other["x"]}),
        "locked": json.dumps({"id": DID, "encrypted": True, "cipher": {"ciphertext": "AAAA"}}),
        "empty": "{}",
    }
    for name, content in cases.items():
        path = tmp_path / "key.json"
        path.write_text(content)
        with pytest.raises(SidecarError):
            sidecar.resolve_identity(key_path=str(path), did=DID, environ={})
            pytest.fail(f"{name}: accepted")


def test_environment_keys(temp_keystore):
    keys = generate_identity("agent.example.com")
    from_jwk = sidecar.resolve_identity(
        environ={sidecar.PRIVATE_KEY_ENV: keys.private_key_jwk, sidecar.DID_ENV: DID}
    )
    assert from_jwk.did == DID and from_jwk.source == sidecar.KEY_FROM_ENV

    seed = bytes(range(100, 132))
    from_seed = sidecar.resolve_identity(did=DID, environ={sidecar.SEED_ENV: seed.hex().upper()})
    assert sidecar._b64url_decode(json.loads(from_seed.private_jwk)["d"]) == seed

    with pytest.raises(SidecarError):
        sidecar.resolve_identity(environ={sidecar.SEED_ENV: seed.hex()})  # no DID
    for bad in ("zz" * 32, "abcd", "ab" * 33):
        with pytest.raises(SidecarError) as error:
            sidecar.resolve_identity(did=DID, environ={sidecar.SEED_ENV: bad})
        assert bad not in str(error.value)


def test_two_explicit_key_sources_are_refused(temp_keystore, tmp_path):
    path = tmp_path / "agent.jwk"
    path.write_text(generate_identity().private_key_jwk)
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(key_path=str(path), did=DID, environ={sidecar.SEED_ENV: "ab" * 32})


def test_dev_mode_uses_a_fresh_random_key(temp_keystore):
    saved = stored()
    first = sidecar.resolve_identity(did=DID, dev=True, environ={})
    second = sidecar.resolve_identity(did=DID, dev=True, environ={})
    assert first.source == sidecar.KEY_EPHEMERAL
    keys = {
        json.loads(k)["d"] for k in (first.private_jwk, second.private_jwk, saved.private_key_jwk)
    }
    assert len(keys) == 3
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(dev=True, environ={})


def test_an_explicit_key_wins_over_the_keystore_and_dev(temp_keystore, tmp_path):
    stored()
    explicit = generate_identity("agent.example.com")
    path = tmp_path / "agent.jwk"
    path.write_text(explicit.private_key_jwk)
    identity = sidecar.resolve_identity(key_path=str(path), did=DID, dev=True, environ={})
    assert identity.source == sidecar.KEY_FROM_FILE
    assert json.loads(identity.private_jwk)["d"] == json.loads(explicit.private_key_jwk)["d"]


# ---------------------------------------------------------------------------
# Command line and the real HTTP server
# ---------------------------------------------------------------------------


def parse(*argv):
    parser = argparse.ArgumentParser()
    sidecar.add_arguments(parser)
    return parser.parse_args(list(argv))


@pytest.mark.parametrize("bad", ["65536", "189128381", "-1", "abc", "1.5", ""])
def test_port_outside_the_valid_range_is_refused(bad, capsys):
    with pytest.raises(SystemExit) as exc:
        parse("--port", bad)
    assert exc.value.code == 2
    assert "port" in capsys.readouterr().err


def test_port_in_range_is_accepted():
    # 0 asks the system for a free port; the startup line names the real one.
    assert parse("--port", "0").port == 0
    assert parse("--port", "1").port == 1
    assert parse("--port", "65535").port == 65535


def test_build_sidecar_from_flags(temp_keystore, tmp_path, monkeypatch):
    stored()
    allowlist = tmp_path / "vouch-allowlist.json"
    allowlist.write_text(json.dumps({"issuer": DID, "actions": [{"name": "read.file"}]}))

    sc = sidecar.build_sidecar(
        parse("--allowlist", str(allowlist), "--default-validity", "10m", "--max-validity", "2h")
    )
    assert sc.config.did == DID and sc.config.key_source == "keystore"
    assert (sc.config.default_valid_seconds, sc.config.max_valid_seconds) == (600, 7200)
    assert window(post(sc, {"intent": INTENT}).json()) == 600
    assert post(sc, {"intent": {**INTENT, "action": "ledger.transfer"}}).status == 403

    monkeypatch.setenv(sidecar.DEFAULT_VALIDITY_ENV, "90s")
    assert sidecar.build_sidecar(parse()).config.default_valid_seconds == 90


@pytest.mark.parametrize(
    "argv",
    [
        ["--host", "0.0.0.0"],
        ["--default-validity", "2h", "--max-validity", "1h"],
        ["--default-validity", "soon"],
        ["--allowlist", "/nonexistent/vouch-allowlist.json"],
        ["--did", "did:web:nobody.example.com"],
    ],
)
def test_bad_settings_stop_startup(temp_keystore, argv, capsys):
    stored()
    assert sidecar.run(parse(*argv)) == 1
    assert "vouch sidecar:" in capsys.readouterr().err


def test_startup_without_a_key_fails(temp_keystore, capsys):
    assert sidecar.run(parse()) == 1
    assert "no signing key" in capsys.readouterr().err


def test_secrets_are_dropped_from_the_environment(temp_keystore, monkeypatch):
    keys = generate_identity("agent.example.com")
    monkeypatch.setenv(sidecar.PRIVATE_KEY_ENV, keys.private_key_jwk)
    monkeypatch.setenv(sidecar.DID_ENV, DID)
    monkeypatch.setenv(sidecar.TOKEN_ENV, "t0ken")
    sc = sidecar.build_sidecar(parse("--host", "0.0.0.0"))
    import os

    assert sidecar.PRIVATE_KEY_ENV not in os.environ and sidecar.TOKEN_ENV not in os.environ
    assert sc.config.token == "t0ken" and sc.config.loopback_only is False


def test_cli_has_the_sidecar_command_and_valid_for(temp_keystore, capsys):
    with pytest.raises(SystemExit):
        cli.main(["sidecar", "--help"])
    help_text = capsys.readouterr().out
    for flag in (
        "--did",
        "--allowlist",
        "--default-validity",
        "--max-validity",
        "--hybrid",
        "--dev",
    ):
        assert flag in help_text

    stored()
    args = types.SimpleNamespace(
        message="approve order 42", json=False, key=None, did=None, header=False
    )
    for valid_for, seconds in (("2h", 7200), ("45", 45), (None, 300)):
        args.valid_for = valid_for
        assert cli.cmd_sign(args) == 0
        assert window(json.loads(capsys.readouterr().out)) == seconds
    args.valid_for = "soon"
    assert cli.cmd_sign(args) == 1


def test_vouch_bridge_with_a_did_runs_the_sidecar(monkeypatch):
    pytest.importorskip("fastapi")
    from vouch.bridge import server as bridge

    seen = {}
    monkeypatch.setattr(sidecar, "main", lambda argv: seen.setdefault("argv", argv) and 0)
    monkeypatch.setattr("sys.argv", ["vouch-bridge", "--did", DID, "--port", "8877"])
    with pytest.raises(SystemExit) as stop:
        bridge.main()
    assert stop.value.code == 0
    assert seen["argv"] == ["--did", DID, "--port", "8877"]


@pytest.fixture
def running(temp_keystore):
    """A sidecar listening on a free local port."""
    keys = stored()
    sc = sidecar.build_sidecar(parse())
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", keys
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def http(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def test_over_real_http(running):
    base, keys = running
    json_headers = {"Content-Type": "application/json"}

    status, body = http(f"{base}/sign", json.dumps({"intent": INTENT}).encode(), json_headers)
    assert status == 200
    assert vouch.verify(json.loads(body), keys.public_key_jwk)[0]

    assert http(f"{base}/health")[0] == 200
    assert http(f"{base}/sign")[0] == 405
    assert http(f"{base}/sign", b"{}", json_headers)[0] == 400
    assert http(f"{base}/sign", json.dumps({"intent": INTENT}).encode())[0] == 415
    assert http(f"{base}/nothing")[0] == 404
    assert http(f"{base}/pubkey", headers={"Host": "evil.example"})[0] == 403

    # An oversized body is refused before it is read: the caller sees a 413 or
    # a closed connection, and the sidecar keeps serving.
    huge = json.dumps(
        {"intent": {**INTENT, "resource": "x" * (sidecar.MAX_BODY_BYTES + 1)}}
    ).encode()
    try:
        assert http(f"{base}/sign", huge, json_headers)[0] == 413
    except (urllib.error.URLError, ConnectionError):
        pass
    assert http(f"{base}/health")[0] == 200


# ---------------------------------------------------------------------------
# Signing with a cloud key (--kms)
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_aws(monkeypatch):
    """A stand-in boto3 whose KMS client holds a local Ed25519 key."""
    from tests.test_kms import FakeAWS

    config_module = types.SimpleNamespace(Config=lambda **kwargs: kwargs)
    monkeypatch.setitem(
        __import__("sys").modules, "botocore", types.SimpleNamespace(config=config_module)
    )
    monkeypatch.setitem(__import__("sys").modules, "botocore.config", config_module)
    fake = FakeAWS()
    monkeypatch.setitem(
        __import__("sys").modules, "boto3", types.SimpleNamespace(client=lambda *a, **k: fake)
    )
    monkeypatch.delenv(sidecar.KMS_ENV, raising=False)
    return fake


def test_sidecar_signs_with_a_cloud_key(temp_keystore, fake_aws):
    from tests.test_kms import _public_jwk

    sc = sidecar.build_sidecar(parse("--kms", "aws:alias/agent", "--did", DID))
    assert sc.config.key_source == "cloud key" and sc.config.did == DID
    credential = post(sc, {"intent": INTENT}).json()
    ok, passport = vouch.Verifier.verify(credential, public_key=_public_jwk(fake_aws.key))
    assert ok and passport.issuer == DID
    assert get(sc, "/health").json()["key"] == "cloud key"
    document = get(sc, "/.well-known/did.json").json()
    assert document["id"] == DID


def test_cloud_key_without_did_signs_as_did_key(temp_keystore, fake_aws, monkeypatch):
    from vouch.verifier import verify

    monkeypatch.setenv(sidecar.KMS_ENV, "aws:alias/agent")
    sc = sidecar.build_sidecar(parse())
    assert sc.config.did.startswith("did:key:")
    ok, _ = verify(post(sc, {"intent": INTENT}).json())
    assert ok


def test_cloud_key_endpoints_and_post_quantum_answer(temp_keystore, fake_aws):
    sc = sidecar.build_sidecar(parse("--kms", "aws:alias/agent", "--did", DID))
    assert get(sc, "/pubkey").status == 200
    assert "#key-2" not in json.dumps(get(sc, "/.well-known/did.json").json())
    response = post(sc, {"intent": INTENT}, path="/sign/hybrid")
    assert response.status == 409 and b"cloud key" in response.body


@pytest.mark.parametrize("failure", ["service", "bad signature"])
def test_cloud_failure_while_signing_is_a_server_error(temp_keystore, fake_aws, failure):
    sc = sidecar.build_sidecar(parse("--kms", "aws:alias/agent", "--did", DID))
    if failure == "service":

        def broken(**kwargs):
            raise RuntimeError("ThrottlingException")

        fake_aws.sign = broken
    else:
        fake_aws.tamper = True
    response = post(sc, {"intent": INTENT})
    # A fixed text: the service's own error can name accounts and roles.
    assert response.status == 500
    assert response.body == b"signing failed: the cloud key service did not sign\n"


def test_unexpected_error_still_gets_an_answer():
    sc, _ = make()

    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    sc._route = explode
    response = post(sc, {"intent": INTENT})
    assert response.status == 500 and b"internal error" in response.body


@pytest.mark.parametrize(
    "argv, message",
    [
        (["--kms", "aws:k", "--dev", "--did", DID], "leave out --dev"),
        (["--kms", "aws:k", "--hybrid"], "post-quantum"),
        (["--kms", "azure:https://v.vault.azure.net/keys/k"], "Ed25519"),
        (["--kms", "vault:k"], "unknown service"),
        (["--kms", "aws"], "aws:<key id>"),
        (["--kms", "gcp:projects/p/locations/l/keyRings/r/cryptoKeys/k"], "cryptoKeyVersions"),
    ],
)
def test_cloud_key_settings_that_cannot_work_are_refused(temp_keystore, fake_aws, argv, message):
    with pytest.raises(SidecarError, match=message):
        sidecar.build_sidecar(parse(*argv))


def test_cloud_key_that_is_not_ed25519_stops_startup(temp_keystore, fake_aws, monkeypatch):
    from tests.test_kms import FakeAWS

    fake = FakeAWS(key_spec="ECC_NIST_P256")
    monkeypatch.setitem(
        __import__("sys").modules, "boto3", types.SimpleNamespace(client=lambda *a, **k: fake)
    )
    with pytest.raises(SidecarError, match="ECC_NIST_EDWARDS25519"):
        sidecar.build_sidecar(parse("--kms", "aws:alias/agent"))


# ---------------------------------------------------------------------------
# Request rules shared with the Go and TypeScript sidecars
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "literal", ["1e21", "1e300", "12345678901234567890", "9007199254740993", "-9007199254740992"]
)
def test_numbers_no_sidecar_can_hold_exactly_are_refused(literal):
    sc, _ = make()
    raw = ('{"intent":{"action":"a","target":"t","resource":"r","n":%s}}' % literal).encode()
    response = post(sc, raw)
    assert response.status == 400 and b"numbers in an intent" in response.body


def test_largest_safe_number_is_signed():
    sc, _ = make()
    raw = b'{"intent":{"action":"a","target":"t","resource":"r","n":9007199254740991}}'
    assert post(sc, raw).status == 200


@pytest.mark.parametrize(
    "raw",
    [
        b'{"intent":{"action":"a","target":"\\ud800","resource":"r"}}',
        b'{"intent":{"action":"a","target":"t","resource":"r","\\udc00":1}}',
    ],
)
def test_text_that_is_not_valid_unicode_is_refused(raw):
    sc, _ = make()
    response = post(sc, raw)
    assert response.status == 400 and b"not valid Unicode" in response.body


def test_nan_is_not_json():
    sc, _ = make()
    response = post(sc, b'{"intent":{"action":"a","target":"t","resource":"r","n":NaN}}')
    assert response.status == 400


@pytest.mark.parametrize("host", ["[::1]evil.example", "[::1]:x", "[::1]:8877evil"])
def test_bracketed_host_with_trailing_text_is_refused(host):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": host}).status == 403


def test_seed_with_spaces_inside_is_refused(temp_keystore, monkeypatch):
    monkeypatch.setenv(sidecar.SEED_ENV, " ".join(["ab"] * 32))
    with pytest.raises(SidecarError, match="64 hex characters"):
        sidecar.resolve_identity(did=DID)


def test_duplicate_host_and_absolute_targets_are_refused_over_http(temp_keystore):
    import http.client

    sc, _ = make()
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        for target, extra in (
            ("/sign", [("Host", "127.0.0.1"), ("Host", "127.0.0.1")]),
            ("http://evil.example/sign", [("Host", "127.0.0.1")]),
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", target, skip_host=True)
            for name, value in extra:
                conn.putheader(name, value)
            body = json.dumps({"intent": INTENT}).encode()
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            assert conn.getresponse().status == 400, target
            conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_cloud_error_detail_stays_in_the_log(temp_keystore, fake_aws):
    log = io.StringIO()

    def denied(**kwargs):
        raise RuntimeError("AccessDenied for arn:aws:sts::111122223333:assumed-role/secret-role")

    sc = sidecar.build_sidecar(parse("--kms", "aws:alias/agent", "--did", DID), log_stream=log)
    fake_aws.sign = denied
    response = post(sc, {"intent": INTENT})
    assert response.status == 500 and b"111122223333" not in response.body
    assert "111122223333" in log.getvalue()


def test_nesting_limit_is_shared():
    sc, _ = make()
    deep = {"intent": {**INTENT, "data": json.loads("[" * 62 + "]" * 62)}}
    assert post(sc, deep).status == 200
    deeper = {"intent": {**INTENT, "data": json.loads("[" * 63 + "]" * 63)}}
    response = post(sc, deeper)
    assert response.status == 400 and b"nested too deeply" in response.body


def test_post_quantum_check_comes_before_the_intent():
    sc, _ = make(post_quantum=sidecar.PQ_NONE)
    response = post(sc, {"intent": {}}, path="/sign/hybrid")
    assert response.status == 409


def test_did_key_of_another_key_is_refused_for_local_keys(temp_keystore):
    other = (
        "did:key:"
        + vouch.Signer(
            private_key=generate_identity().private_key_jwk, did="did:web:placeholder.example"
        ).get_public_key_multikey()
    )
    with pytest.raises(SidecarError, match="different key"):
        sidecar.resolve_identity(did=other, dev=True)


@pytest.mark.parametrize("damage", ["standard alphabet", "junk", "padding twice"])
def test_jwk_text_must_be_strict_base64url(tmp_path, damage):
    keys = generate_identity()
    jwk = json.loads(keys.private_key_jwk)
    if damage == "standard alphabet":
        jwk["d"] = jwk["d"].replace("-", "+").replace("_", "/") + (
            "+" if "-" not in jwk["d"] and "_" not in jwk["d"] else ""
        )
    elif damage == "junk":
        jwk["d"] = jwk["d"][:10] + "!." + jwk["d"][10:]
    else:
        jwk["d"] = jwk["d"] + "==="
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps(jwk))
    with pytest.raises(SidecarError):
        sidecar.resolve_identity(did=DID, key_path=str(path))


def test_early_refusals_are_logged(temp_keystore):
    import http.client

    log = io.StringIO()
    keys = generate_identity("agent.example.com")
    signer = vouch.Signer(private_key=keys.private_key_jwk, did=keys.did)
    sc = Sidecar(signer, SidecarConfig(did=keys.did), log_stream=log)
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.putrequest("POST", "/sign", skip_host=True)
        conn.putheader("Host", "127.0.0.1")
        conn.putheader("Host", "127.0.0.1")
        conn.putheader("Content-Length", "0")
        conn.endheaders()
        assert conn.getresponse().status == 400
    finally:
        server.shutdown()
        server.server_close()
    assert "the request repeats the Host header" in log.getvalue()


def test_key_file_must_state_its_own_public_key(temp_keystore, tmp_path):
    keys = generate_identity("agent.example.com")
    other = generate_identity("other.example.com")
    path = tmp_path / "identity.json"
    for public in (other.public_key_jwk, None):
        data = {"id": DID, "encrypted": False, "private_key": keys.private_key_jwk}
        if public:
            data["public_key"] = public
        path.write_text(json.dumps(data))
        with pytest.raises(SidecarError, match="damaged"):
            sidecar.resolve_identity(key_path=str(path), environ={})


def test_repeated_member_names_are_refused():
    sc, _ = make()
    raw = b'{"intent":{"action":"a","target":"t","resource":"r"},"intent":{"action":"b","target":"t","resource":"r"}}'
    response = post(sc, raw)
    assert response.status == 400 and b"repeats a member name" in response.body


def test_very_long_integer_gets_the_number_text():
    sc, _ = make()
    raw = ('{"intent":{"action":"a","target":"t","resource":"r","n":1%s}}' % ("0" * 5000)).encode()
    response = post(sc, raw)
    assert response.status == 400 and b"numbers in an intent" in response.body


def test_keystore_damage_is_named(temp_keystore):
    keys = generate_identity("agent.example.com")
    KeyManager().create_identity(keys)
    path = KeyManager()._get_filename(keys.did)
    with open(path, "a") as f:
        f.write(" " * (1 << 20))
    with pytest.raises(SidecarError, match="damaged"):
        sidecar.resolve_identity(did=keys.did, environ={})


# ---------------------------------------------------------------------------
# Rules shared with the Go and TypeScript sidecars (round three)
# ---------------------------------------------------------------------------


GO_ADVICE = (
    "this identity has no saved post-quantum key. Upgrade the Python package "
    "(pip install -U vouch-protocol), then run `vouch init --did {did} "
    "--add-post-quantum-key`: it keeps your key and adds the post-quantum one"
)


def test_post_quantum_answer_is_the_go_text():
    sc, _ = make(post_quantum=sidecar.PQ_NONE)
    response = post(sc, {"intent": INTENT}, path="/sign/hybrid")
    assert response.status == 409
    assert response.body.decode() == GO_ADVICE.format(did=DID) + "\n"
    assert sidecar._upgrade_advice("") == sidecar._NO_SAVED_PQ_KEY
    assert sidecar._NO_SAVED_PQ_KEY == GO_ADVICE.format(did="<your DID>")
    with pytest.raises(SidecarError) as error:
        make(post_quantum=sidecar.PQ_NONE, hybrid=True)
    assert str(error.value) == GO_ADVICE.format(did=DID)


def test_go_sidecar_sends_the_same_advice():
    import pathlib
    import re

    source = pathlib.Path(__file__).resolve().parent.parent / (
        "go-sidecar/cmd/vouch-sidecar/server.go"
    )
    if not source.exists():
        pytest.skip("the Go sidecar source is not here")
    text = source.read_text()
    body = text[text.index("const noSavedPQKey") : text.index("// noPQWithCloudKey")]
    joined = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', body))
    assert joined == sidecar._NO_SAVED_PQ_KEY


def test_credential_status_is_signed_on_the_post_quantum_path():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    sc, keys = make()
    status = {
        "id": "https://status.example.com/1#42",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "42",
        "statusListCredential": "https://status.example.com/1",
    }
    response = post(sc, {"intent": INTENT, "credentialStatus": status}, path="/sign/hybrid")
    assert response.status == 200
    credential = response.json()
    assert credential["credentialStatus"] == status
    pq_key = get(sc, "/pubkey").json()["mldsa44"]["publicKeyMultibase"]
    # This checks that the proofs cover the entry; the status list itself is
    # not published here, so the status check is turned off.
    ok, _ = vouch.Verifier.verify(
        credential, public_key=keys.public_key_jwk, mldsa44_public_key=pq_key, check_status=False
    )
    assert ok
    # Both proofs cover it: another status entry breaks them.
    altered = copy.deepcopy(credential)
    altered["credentialStatus"]["statusListIndex"] = "43"
    assert not vouch.Verifier.verify(
        altered, public_key=keys.public_key_jwk, mldsa44_public_key=pq_key, check_status=False
    )[0]
    # With the status check on (the default), an unreachable list refuses.
    outcome = vouch.Verifier.verify(
        credential, public_key=keys.public_key_jwk, mldsa44_public_key=pq_key
    )
    assert outcome == (False, None) and outcome.reason == "status_unavailable"
    assert post(sc, {"intent": INTENT, "credentialStatus": []}, path="/sign/hybrid").status == 400


def test_signer_sign_hybrid_takes_credential_status():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    keys = generate_identity("agent.example.com")
    signer = vouch.Signer(private_key=keys.private_key_jwk, did=keys.did)
    status = {"id": "urn:status:1", "type": "BitstringStatusListEntry"}
    credential = signer.sign_hybrid(intent=INTENT, credential_status=status)
    plain = signer.sign(intent=INTENT, credential_status=status)
    assert credential["credentialStatus"] == plain["credentialStatus"] == status


def test_dev_lists_the_post_quantum_key_from_the_start(temp_keystore):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    sc = sidecar.build_sidecar(parse("--did", DID, "--dev"))
    listed = get(sc, "/pubkey").json()["mldsa44"]
    assert listed["verificationMethod"] == f"{DID}#key-2"
    credential = post(sc, {"intent": INTENT}, path="/sign/hybrid").json()
    ok, _ = vouch.Verifier.verify(
        credential,
        public_key=get(sc, "/pubkey").json()["publicKeyMultibase"],
        mldsa44_public_key=listed["publicKeyMultibase"],
    )
    assert ok
    assert get(sc, "/pubkey").json()["mldsa44"] == listed


def test_dev_without_the_post_quantum_package_still_starts(temp_keystore, monkeypatch):
    from vouch import data_integrity_hybrid

    def missing():
        raise ImportError("no pqcrypto")

    monkeypatch.setattr(data_integrity_hybrid, "_import_pqcrypto", missing)
    sc = sidecar.build_sidecar(parse("--did", DID, "--dev"))
    assert "mldsa44" not in get(sc, "/pubkey").json()
    assert post(sc, {"intent": INTENT}).status == 200
    with pytest.raises(SidecarError, match="pqcrypto"):
        sidecar.build_sidecar(parse("--did", DID, "--dev", "--hybrid"))


def test_request_depth_is_checked_first():
    sc, _ = make()
    deep = b"[" * 65
    for body in (
        deep,
        deep + b"\xff",
        b'{"n": NaN, "x": ' + deep,
        b'{"n": ' + b"1" * 5000 + b', "x": ' + deep,
        b'{"a": 1, "a": 2, "x": ' + deep,
    ):
        response = post(sc, body)
        assert response.status == 400 and b"nested too deeply" in response.body, body[:20]
    # Brackets inside strings are text, escaped quotes included.
    text = {"intent": {**INTENT, "note": '\\"' + "[" * 100 + "{" * 100}}
    assert post(sc, text).status == 200


@pytest.mark.parametrize(
    "host",
    [
        "[::1%25lo]",
        "[::1%25lo]:8877",
        "[::1%lo]",
        "::1%lo",
        "[::1]]",
        "[[::1]]",
        "[::1]:",
        "[::1]:123456",
        "[::1]:+80",
        "[::1]:65536",
        "localhost:",
        "localhost:abc",
        "127.0.0.1:99999",
        "127.0.0.1: 80",
        "127.0.0.1:-1",
    ],
)
def test_malformed_host_headers_are_refused(host):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": host}).status == 403


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "[::1]", "[::1]:65535", "localhost:0", "::1", " 127.0.0.1:8877\t"]
)
def test_local_host_headers_are_served(host):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": host}).status == 200


def test_header_values_are_trimmed_of_spaces_and_tabs():
    sc, _ = make(token="tok")
    ok = post(sc, {"intent": INTENT}, headers={"Authorization": "Bearer tok \t"})
    assert ok.status == 200
    assert post(sc, {"intent": INTENT}, headers={"Authorization": "Bearer tok x"}).status == 401
    typed = post(
        sc,
        {"intent": INTENT},
        headers={"Content-Type": "\tapplication/json ", "Authorization": " Bearer tok"},
    )
    assert typed.status == 200


@pytest.mark.parametrize("path", ["/%73ign", "/sign/", "/SIGN", "/sign;x", "/sign#x"])
def test_paths_are_matched_as_sent(path):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, path=path).status == 404
    assert post(sc, {"intent": INTENT}, path="/sign?x=1").status == 200


@pytest.fixture
def served():
    """A sidecar for a fresh identity, listening on a free local port."""
    sc, keys = make()
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def raw_http(port, head, body=b""):
    """Send exactly these bytes and return (status, body text)."""
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(head.replace(b"\n", b"\r\n") + b"\r\n" + body)
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    status_line, _, rest = data.partition(b"\r\n")
    return int(status_line.split()[1]), rest.partition(b"\r\n\r\n")[2].decode()


BODY = json.dumps({"intent": INTENT}).encode()


def _head(target="/sign", headers=None):
    lines = [f"POST {target} HTTP/1.1"]
    lines += (
        headers if headers is not None else ["Host: 127.0.0.1", "Content-Type: application/json"]
    )
    lines.append(f"Content-Length: {len(BODY)}")
    lines.append("Connection: close")
    return ("\n".join(lines) + "\n").encode()


@pytest.mark.parametrize("target", ["//sign", "/./sign", "/%73ign", "//sign/hybrid"])
def test_paths_over_http_are_not_tidied(served, target):
    status, _ = raw_http(served, _head(target), BODY)
    assert status == 404
    assert raw_http(served, _head("/sign"), BODY)[0] == 200


def test_a_request_without_host_is_refused(served):
    status, text = raw_http(served, _head(headers=["Content-Type: application/json"]), BODY)
    assert (status, text) == (400, "invalid request: the request has no Host header\n")


@pytest.mark.parametrize(
    "name, value",
    [
        ("Host", "127.0.0.1"),
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer x"),
    ],
)
def test_repeated_headers_are_refused(served, name, value):
    headers = ["Host: 127.0.0.1", "Content-Type: application/json"]
    headers += [f"{name}: {value}", f"{name}: {value}"]
    if name == "Host":
        headers = headers[1:]
    if name == "Content-Type":
        headers = ["Host: 127.0.0.1", f"{name}: {value}", f"{name}: {value}"]
    status, text = raw_http(served, _head(headers=headers), BODY)
    assert (status, text) == (400, f"invalid request: the request repeats the {name} header\n")


def test_repeated_content_length_is_refused(served):
    head = (
        "POST /sign HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n"
        f"Content-Length: {len(BODY)}\nContent-Length: {len(BODY)}\nConnection: close\n"
    ).encode()
    status, text = raw_http(served, head, BODY)
    assert (status, text) == (
        400,
        "invalid request: the request repeats the Content-Length header\n",
    )


@pytest.mark.parametrize("coding", ["chunked", "identity", "gzip, chunked"])
def test_any_transfer_encoding_is_refused(served, coding):
    head = (
        "POST /sign HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n"
        f"Transfer-Encoding: {coding}\nConnection: close\n"
    ).encode()
    chunked = b"%x\r\n" % len(BODY) + BODY + b"\r\n0\r\n\r\n"
    status, text = raw_http(served, head, chunked)
    assert (status, text) == (400, "invalid request: send the body with a Content-Length header\n")


def test_too_large_content_length_is_refused_before_reading(served):
    import time

    for declared in (sidecar.MAX_BODY_BYTES + 1, 10**30):
        head = (
            "POST /sign HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n"
            f"Content-Length: {declared}\n"
        ).encode()
        began = time.monotonic()
        status, text = raw_http(served, head)  # no body is ever sent
        assert (status, text) == (413, "the request is too large\n")
        assert time.monotonic() - began < 3
    head = (
        "POST /sign HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n"
        "Content-Length: 12abc\nConnection: close\n"
    ).encode()
    assert raw_http(served, head, BODY)[0] == 400


def test_key_file_x_is_compared_as_exact_unpadded_text(temp_keystore, tmp_path, monkeypatch):
    keys = generate_identity()
    jwk = json.loads(keys.private_key_jwk)
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps({**jwk, "x": jwk["x"] + "="}))
    with pytest.raises(SidecarError, match="does not match"):
        sidecar.resolve_identity(key_path=str(path), did=DID, environ={})
    padded_env = json.dumps({**jwk, "x": jwk["x"] + "="})
    with pytest.raises(SidecarError, match="does not match"):
        sidecar.resolve_identity(did=DID, environ={sidecar.PRIVATE_KEY_ENV: padded_env})
    path.write_text(json.dumps(jwk))
    assert sidecar.resolve_identity(key_path=str(path), did=DID, environ={}).did == DID


def test_identity_file_without_a_public_key_says_so(temp_keystore, tmp_path):
    keys = generate_identity("agent.example.com")
    path = tmp_path / "identity.json"
    for public in (None, "", 5):
        data = {"id": DID, "encrypted": False, "private_key": keys.private_key_jwk}
        if public is not None:
            data["public_key"] = public
        path.write_text(json.dumps(data))
        with pytest.raises(SidecarError) as error:
            sidecar.resolve_identity(key_path=str(path), environ={})
        assert str(error.value) == (
            "the key file is damaged: identity file is damaged: it has no public key"
        )
    # A file whose "id" is not a string is read as a bare key file.
    path.write_text(json.dumps({"id": 7, **json.loads(keys.private_key_jwk)}))
    assert sidecar.resolve_identity(key_path=str(path), did=DID, environ={}).did == DID


@pytest.mark.parametrize(
    "content, message",
    [
        ('{"actions": ' + "[" * 64 + "]" * 64 + "}", "nested too deeply"),
        ('{"actions": [{"name": "read.file"}], "n": ' + "9" * 4301 + "}", "too long"),
        ('{"actions": [{"name": "read.file"}], "n": NaN}', "not valid JSON"),
        ('{"actions": [{"name": "read.file"}], "n": -Infinity}', "not valid JSON"),
        (b'{"actions": [{"name": "\xff"}]}', "not valid JSON"),
        (b'{"actions": ' + b"[" * 70 + b"\xff", "nested too deeply"),
    ],
)
def test_allowlist_is_read_strictly(tmp_path, content, message):
    path = tmp_path / "vouch-allowlist.json"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)
    with pytest.raises(SidecarError, match=message):
        sidecar.load_allowlist(str(path), DID)


def test_allowlist_with_depth_at_the_limit_is_read(tmp_path):
    path = tmp_path / "vouch-allowlist.json"
    path.write_text('{"actions": [{"name": "read.file", "x": ' + "[" * 61 + "]" * 61 + "}]}")
    assert sidecar.load_allowlist(str(path), DID) == frozenset({"read.file"})


def test_cloud_key_region_comes_from_aws_region(temp_keystore, monkeypatch):
    from tests.test_kms import FakeAWS

    made = {}
    config_module = types.SimpleNamespace(Config=lambda **kwargs: kwargs)
    monkeypatch.setitem(
        __import__("sys").modules, "botocore", types.SimpleNamespace(config=config_module)
    )
    monkeypatch.setitem(__import__("sys").modules, "botocore.config", config_module)
    monkeypatch.setitem(
        __import__("sys").modules,
        "boto3",
        types.SimpleNamespace(client=lambda name, **kw: made.update(kw) or FakeAWS()),
    )
    monkeypatch.delenv(sidecar.KMS_ENV, raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.setenv("AWS_REGION", "ap-south-1")
    sc = sidecar.build_sidecar(parse("--kms", "aws:alias/agent", "--did", DID))
    assert made["region_name"] == "ap-south-1"
    assert post(sc, {"intent": INTENT}).status == 200


@pytest.mark.parametrize(
    "raw, text",
    [
        (b'["\\ud800"]', b"not valid Unicode"),
        (b'"\\udc00"', b"not valid Unicode"),
        (b"[1, 2]", b"must be a JSON object"),
        (b'["a", "a"', b"not JSON"),
    ],
)
def test_unicode_is_checked_before_the_shape(raw, text):
    sc, _ = make()
    response = post(sc, raw)
    assert response.status == 400 and text in response.body


# ---------------------------------------------------------------------------
# Round four: deadlines, connection cap, methods, short bodies and the rest
# ---------------------------------------------------------------------------


@pytest.fixture
def fast_deadlines(monkeypatch):
    monkeypatch.setattr(sidecar, "HEADER_SECONDS", 0.6)
    monkeypatch.setattr(sidecar, "REQUEST_SECONDS", 1.5)


def _drip(port, first, gap, seconds):
    """Send ``first``, then one byte every ``gap`` seconds; return (what the
    server answered, how long the connection lasted)."""
    import socket
    import time

    conn = socket.create_connection(("127.0.0.1", port), timeout=10)
    began = time.monotonic()
    answer = b""
    try:
        conn.sendall(first)
        conn.settimeout(gap)
        while time.monotonic() - began < seconds:
            try:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                answer += chunk
            except socket.timeout:
                conn.sendall(b" ")
    except OSError:
        pass
    finally:
        conn.close()
    return answer, time.monotonic() - began


def test_a_client_dripping_its_headers_is_dropped_at_the_header_deadline(fast_deadlines, served):
    answer, lasted = _drip(served, b"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: ", 0.2, 6)
    assert answer == b"" and lasted < 2


def test_a_client_dripping_its_body_gets_no_signature(fast_deadlines, served):
    head = (
        b"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
        b"Content-Length: 1000\r\n\r\n{"
    )
    answer, lasted = _drip(served, head, 0.2, 8)
    assert answer.startswith(b"HTTP/1.0 400")
    assert answer.endswith(b"invalid request: the body is shorter than its Content-Length header\n")
    assert lasted < 3


def test_a_body_shorter_than_its_content_length_is_never_signed(temp_keystore):
    import socket

    log = io.StringIO()
    sc, _ = make(log=log)
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        body = json.dumps({"intent": INTENT}).encode()
        conn = socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5)
        conn.sendall(
            b"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\n\r\n" % (len(body) + 10) + body
        )
        conn.shutdown(socket.SHUT_WR)  # the client closes its side early
        answer = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            answer += chunk
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
    assert answer.split(b"\r\n")[0] == b"HTTP/1.0 400 Bad Request"
    assert answer.endswith(b"invalid request: the body is shorter than its Content-Length header\n")
    assert '"signed"' not in log.getvalue()


def test_connections_beyond_the_cap_are_turned_away(monkeypatch, temp_keystore):
    import socket
    import time

    monkeypatch.setattr(sidecar, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(sidecar, "HEADER_SECONDS", 5)
    sc, _ = make()
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        time.sleep(0.3)
        status, text = raw_http(port, b"GET /health HTTP/1.1\nHost: 127.0.0.1\n")
        assert status == 503 and "too many connections" in text
        for conn in idle:
            conn.close()
        time.sleep(0.5)  # their threads end and give their places back
        assert raw_http(port, b"GET /health HTTP/1.1\nHost: 127.0.0.1\n")[0] == 200
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("method", ["OPTIONS", "TRACE", "FOO", "get", "PUT", "CONNECT"])
def test_every_method_gets_the_sidecars_own_answer(served, method):
    status, text = raw_http(served, f"{method} /health HTTP/1.1\nHost: 127.0.0.1\n".encode())
    assert status == 200 and json.loads(text)["ready"] is True
    for path in ("/sign", "/sign/hybrid"):
        status, text = raw_http(served, f"{method} {path} HTTP/1.1\nHost: 127.0.0.1\n".encode())
        assert (status, text) == (405, "method not allowed\n")
    status, text = raw_http(served, f"{method} /nothing HTTP/1.1\nHost: 127.0.0.1\n".encode())
    assert (status, text) == (404, "not found\n")


def test_head_answers_carry_no_body(served):
    for path, expected in (("/health", 200), ("/pubkey", 200), ("/sign", 405), ("/x", 404)):
        status, text = raw_http(served, f"HEAD {path} HTTP/1.1\nHost: 127.0.0.1\n".encode())
        assert (status, text) == (expected, ""), path


def test_folded_header_lines_are_unfolded(temp_keystore):
    sc, _ = make(token="tok")
    server = sidecar.make_server(sc, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        head = (
            "POST /sign HTTP/1.1\nHost: 127.0.0.1\nContent-Type: application/json\n"
            f"Authorization: Bearer\n \t tok\nContent-Length: {len(BODY)}\n"
        ).encode()
        assert raw_http(server.server_address[1], head, BODY)[0] == 200
        wrong = head.replace(b"\t tok", b"\t other")
        assert raw_http(server.server_address[1], wrong, BODY)[0] == 401
    finally:
        server.shutdown()
        server.server_close()
    assert sidecar._unfold("a\r\n  b \r\n\tc") == "a b c"


@pytest.mark.parametrize("host", ["[::ffff:127.0.0.1]:8877", "[::ffff:7f00:1]", "::ffff:127.0.0.1"])
def test_ipv4_mapped_loopback_is_local_on_every_python(host):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": host}).status == 200
    assert sidecar.is_loopback_host(host.rpartition(":8877")[0] or host)


def test_ipv4_mapped_addresses_follow_their_ipv4_address():
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Host": "[::ffff:10.0.0.1]"}).status == 403
    sidecar.check_exposure("::ffff:127.0.0.1", "")
    with pytest.raises(SidecarError):
        sidecar.check_exposure("::ffff:10.0.0.1", "")


@pytest.mark.parametrize(
    "value, status",
    [
        (" application/json\t", 200),
        (" application/json", 415),
        ("application/json ", 415),
        ("application/json　; charset=utf-8", 415),
        ("\x0bapplication/json", 415),
    ],
)
def test_content_type_is_trimmed_of_spaces_and_tabs_only(value, status):
    sc, _ = make()
    assert post(sc, {"intent": INTENT}, headers={"Content-Type": value}).status == status


@pytest.mark.parametrize("issuer", [5, None, [], {"id": DID}, True])
def test_allowlist_issuer_must_be_text(tmp_path, issuer):
    path = tmp_path / "vouch-allowlist.json"
    path.write_text(json.dumps({"issuer": issuer, "actions": [{"name": "read.file"}]}))
    with pytest.raises(SidecarError) as error:
        sidecar.load_allowlist(str(path), DID)
    assert str(error.value) == f"{path} cannot be used: its issuer is not a DID"


def test_allowlist_without_an_issuer_or_with_an_empty_one_is_read(tmp_path):
    path = tmp_path / "vouch-allowlist.json"
    for doc in ({"actions": [{"name": "a"}]}, {"issuer": "", "actions": [{"name": "a"}]}):
        path.write_text(json.dumps(doc))
        assert sidecar.load_allowlist(str(path), DID) == frozenset({"a"})


@pytest.mark.parametrize("padding, accepted", [("", True), ("=", True), ("==", False)])
def test_jwk_d_takes_only_the_padding_its_length_needs(temp_keystore, tmp_path, padding, accepted):
    keys = generate_identity()
    jwk = json.loads(keys.private_key_jwk)
    path = tmp_path / "agent.jwk"
    path.write_text(json.dumps({**jwk, "d": jwk["d"] + padding}))
    if not accepted:
        with pytest.raises(SidecarError, match="32 bytes, base64url"):
            sidecar.resolve_identity(key_path=str(path), did=DID, environ={})
        return
    # The key is written the canonical way for the signer, so a padded "d"
    # signs on every jwcrypto release.
    sc = sidecar.build_sidecar(parse("--key", str(path), "--did", DID))
    credential = post(sc, {"intent": INTENT}).json()
    assert vouch.verify(credential, keys.public_key_jwk)[0]


def test_a_signer_that_cannot_be_made_stops_startup_cleanly(temp_keystore, tmp_path, monkeypatch):
    path = tmp_path / "agent.jwk"
    path.write_text(generate_identity().private_key_jwk)

    def broken(*args, **kwargs):
        raise ValueError('Invalid JWK private key: "d" is not base64url encoded')

    monkeypatch.setattr(sidecar, "Signer", broken)
    with pytest.raises(SidecarError, match="cannot use the signing key"):
        sidecar.build_sidecar(parse("--key", str(path), "--did", DID))


def test_a_looping_keystore_folder_is_named_not_mistaken_for_a_port(tmp_path, monkeypatch, capsys):
    import os

    loop = tmp_path / "keys"
    os.symlink("keys/sub", loop)  # keys -> keys/sub: it never resolves
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(loop): orig_init(self, str(loop))
    )
    for name in (sidecar.SEED_ENV, sidecar.PRIVATE_KEY_ENV, sidecar.DID_ENV, sidecar.KMS_ENV):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(OSError, match="cannot use the keystore"):
        KeyManager()
    with pytest.raises(SidecarError, match="cannot use the keystore"):
        sidecar.resolve_identity(environ={})
    assert sidecar.run(parse()) == 1
    err = capsys.readouterr().err
    assert "cannot use the keystore" in err and "cannot listen" not in err
