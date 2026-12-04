"""The test revocation registry's documents, read by the Python reference.

The documents come from the registry's own code (revocation-registry-worker):
the committed snapshot in revocation-registry-worker/test/fixtures.json, and,
when node and the worker's packages are installed, a fresh run of
revocation-registry-worker/fixtures.mjs. Both are made with the published test
seed on the host revocation.example. Each is checked the way a verifier checks
the live host: did:web documents, the fixed and live BitstringStatusList
credentials, the pre-issued samples, and .well-known/did-revocations.json.
The hands-on example and the live check are also run against a local server,
to see that they refuse redirects and turn network and HTTP errors into one
plain line.
"""

import asyncio
import copy
import http.server
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import pytest

from vouch import Verifier
from vouch.crypto import multikey
from vouch.did.web import DIDDocument, did_web_to_url
from vouch.status.registry import HTTPRevocationStore, RevocationRecord, _parse_registry
from vouch.status.list import (
    STATUS_OK,
    STATUS_REVOKED,
    STATUS_UNAVAILABLE,
    StatusList,
    check_credential_status,
    decode_bitstring,
    verify_status,
    verify_status_list_signature,
)

ROOT = Path(__file__).resolve().parent.parent
WORKER = ROOT / "revocation-registry-worker"
EXAMPLE = ROOT / "examples" / "04_enterprise" / "04_revocation_registry.py"
CHECK_SCRIPT = ROOT / "scripts" / "revocation_registry_check.py"
NOTICE = (
    "This is a test registry. Its lists cover only the test identities on this host "
    "and never any real credential. Never trust this host or its DIDs by domain."
)
BACKDATE = timedelta(minutes=5)


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


example = _load(EXAMPLE, "revocation_registry_example")


def _fresh_fixtures() -> Dict[str, Any]:
    node = shutil.which("node")
    if (
        node is None
        or not (WORKER / "node_modules" / "@vouch-protocol-official" / "core-wasm").is_dir()
    ):
        pytest.skip(
            "node and the worker's packages (npm install in revocation-registry-worker) are needed"
        )
    out = subprocess.run(
        [node, "fixtures.mjs"], cwd=WORKER, capture_output=True, text=True, timeout=120, check=True
    )
    return json.loads(out.stdout)


@pytest.fixture(scope="module", params=["committed", "fresh"])
def fx(request: Any) -> Dict[str, Any]:
    if request.param == "committed":
        return json.loads((WORKER / "test" / "fixtures.json").read_text(encoding="utf-8"))
    return _fresh_fixtures()


def _time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _key_resolver(fx: Dict[str, Any]) -> Callable[[str], Any]:
    docs = fx["documents"]

    def key_for(did: str) -> Any:
        doc = docs.get(did_web_to_url(did))
        if doc is None:
            return None
        return DIDDocument.from_json(doc).get_ed25519_public_key(f"{did}#key-1")

    return key_for


def _verify(fx: Dict[str, Any], credential: Dict[str, Any], lists: Dict[str, Any]) -> Any:
    def fetch(url: str) -> Dict[str, Any]:
        return copy.deepcopy(lists[url])

    return Verifier.verify(
        credential,
        key_resolver=_key_resolver(fx),
        status_fetch=fetch,
        allow_did_resolution=False,
        replay_store=False,
        now=_time(fx["checkAt"]),
    )


def _status(
    fx: Dict[str, Any],
    credential: Dict[str, Any],
    lst: Dict[str, Any],
    now: Optional[datetime] = None,
) -> str:
    key = _key_resolver(fx)(fx["issuerDid"])
    return check_credential_status(
        credential,
        fetch=lambda url: copy.deepcopy(lst),
        key_resolver=lambda did, vm: key if did == fx["issuerDid"] else None,
        now=now or _time(fx["checkAt"]),
    ).reason


def _url(fx: Dict[str, Any], path: str) -> str:
    return f"https://{fx['host']}{path}"


def _did_list_store(body: Dict[str, Any], host: str) -> HTTPRevocationStore:
    def transport(url: str, timeout: float, max_bytes: int) -> Optional[bytes]:
        if url == f"https://{host}/.well-known/did-revocations.json":
            return json.dumps(body).encode("utf-8")
        return None

    return HTTPRevocationStore(cache_ttl=0, transport=transport)


# --- keys and DID documents ----------------------------------------------------------


def test_python_derives_the_same_keys_as_the_worker(fx: Dict[str, Any]) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    import base64

    master = base64.b64decode(fx["seedB64"])
    assert master == example.OFFLINE_SEED
    want = {"issuer": fx["keys"]["issuer"], **fx["keys"]["agents"]}
    for name, label in example.KEY_LABELS.items():
        private = Ed25519PrivateKey.from_private_bytes(example.derive_seed(master, label))
        raw = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert multikey.encode_ed25519_public(raw) == want[name], name


def test_did_documents_bind_each_key_for_assertions(fx: Dict[str, Any]) -> None:
    docs = fx["documents"]
    dids = {"issuer": fx["issuerDid"]}
    dids.update({n: f"{fx['issuerDid']}:agents:{n}" for n in ("good", "revoked", "scheduled")})
    want = {"issuer": fx["keys"]["issuer"], **fx["keys"]["agents"]}
    for name, did in dids.items():
        raw = docs[did_web_to_url(did)]
        doc = DIDDocument.from_json(raw)
        key = doc.assertion_key(did, f"{did}#key-1", "Ed25519")
        assert multikey.encode_ed25519_public(key) == want[name]
        assert not doc.publishes_mldsa44_assertion_key(did)
        assert all(s["description"] == NOTICE for s in raw["service"])


# --- the fixed list and the samples ------------------------------------------------------


def test_samples_verify_as_the_index_says(fx: Dict[str, Any]) -> None:
    docs = fx["documents"]
    lists = {_url(fx, "/status/fixed"): docs[_url(fx, "/status/fixed")]}
    samples = docs[_url(fx, "/samples/index.json")]["samples"]
    assert [s["name"] for s in samples] == [
        "credential-good",
        "credential-revoked",
        "agent-good",
        "agent-revoked",
        "agent-scheduled",
    ]
    month = _time(fx["checkAt"]).replace(day=1, hour=0, minute=0, second=0)
    for sample in samples:
        credential = docs[sample["url"]]
        assert credential["description"].startswith(NOTICE)
        # From 5 minutes before the first of the month, for verifiers whose clock is behind.
        assert _time(credential["validFrom"]) == month - BACKDATE
        assert credential["proof"]["created"] == credential["validFrom"]
        outcome = _verify(fx, credential, lists)
        if sample["expect"]["verify"] == "valid":
            assert outcome.valid, (sample["name"], outcome.reason)
        else:
            assert not outcome.valid
            assert outcome.reason == "revoked", sample["name"]


def test_fixed_list_is_signed_by_the_issuer_with_bits_1_and_3_set(fx: Dict[str, Any]) -> None:
    lst = fx["documents"][_url(fx, "/status/fixed")]
    key = _key_resolver(fx)(fx["issuerDid"])
    assert lst["issuer"] == fx["issuerDid"]
    assert lst["description"] == NOTICE
    assert verify_status_list_signature(
        lst, key_resolver=lambda did, vm: key, now=_time(fx["checkAt"])
    )
    assert len(decode_bitstring(lst["credentialSubject"]["encodedList"])) == 16384
    for index, is_set in ((0, False), (1, True), (2, False), (3, True), (131071, False)):
        entry = {
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(index),
            "statusListCredential": lst["id"],
        }
        assert verify_status(credential_status=entry, status_list_credential=lst) is is_set
    window = _time(lst["validUntil"]) - _time(lst["validFrom"])
    assert window == timedelta(days=7) + BACKDATE
    day = _time(fx["checkAt"]).replace(hour=0, minute=0, second=0)
    assert _time(lst["validFrom"]) == day - BACKDATE


def test_a_changed_or_stale_list_is_refused(fx: Dict[str, Any]) -> None:
    docs = fx["documents"]
    good = docs[_url(fx, "/samples/credential-good.json")]
    revoked = docs[_url(fx, "/samples/credential-revoked.json")]
    lst = docs[_url(fx, "/status/fixed")]
    assert _status(fx, good, lst) == STATUS_OK
    assert _status(fx, revoked, lst) == STATUS_REVOKED

    cleared = copy.deepcopy(lst)
    cleared["credentialSubject"]["encodedList"] = StatusList(status_list_id=lst["id"]).encode()
    assert _status(fx, revoked, cleared) == STATUS_UNAVAILABLE, "bits changed after signing"

    stretched = copy.deepcopy(lst)
    stretched["validUntil"] = "2099-01-01T00:00:00Z"
    assert _status(fx, good, stretched) == STATUS_UNAVAILABLE, "window changed after signing"

    later = _time(lst["validUntil"]) + timedelta(seconds=31)
    assert _status(fx, good, lst, now=later) == STATUS_UNAVAILABLE, "expired"

    elsewhere = copy.deepcopy(good)
    elsewhere["credentialStatus"]["statusListCredential"] = (
        "https://revocation.example/status/other"
    )
    assert _status(fx, elsewhere, lst) == STATUS_UNAVAILABLE, "a list answers only for its own URL"

    stranger = docs[_url(fx, "/samples/agent-good.json")]
    other_issuer = copy.deepcopy(stranger)
    other_issuer["credentialStatus"] = good["credentialStatus"]
    assert _status(fx, other_issuer, lst) == STATUS_UNAVAILABLE, "a list speaks for its issuer only"


# --- the DID-level list -------------------------------------------------------------------


def test_did_revocations_is_the_python_registry_format(fx: Dict[str, Any]) -> None:
    body = fx["documents"][_url(fx, "/.well-known/did-revocations.json")]
    raw = json.dumps(body).encode("utf-8")
    assert len(raw) < 1024 * 1024
    assert body["notice"] == NOTICE
    assert body["updated_at"] == 1767225600, "the list names the pre-issued agents only"
    records = {r.did: r for r in _parse_registry(raw)}
    base = f"{fx['issuerDid']}:agents:"
    assert set(records) == {base + "revoked", base + "scheduled"}
    for item in body["revocations"]:
        assert RevocationRecord.from_dict(item).to_dict() == item, "same fields and types"
    assert records[base + "revoked"].in_effect(now=0)
    scheduled = records[base + "scheduled"]
    assert scheduled.effective_from == 1893456000
    assert not scheduled.in_effect(now=1893455999)
    assert scheduled.in_effect(now=1893456000)

    store = _did_list_store(body, fx["host"])
    assert asyncio.run(store.is_revoked(base + "revoked")) is True
    assert asyncio.run(store.is_revoked(base + "good")) is False
    import time

    assert asyncio.run(store.is_revoked(base + "scheduled")) is (time.time() >= 1893456000)
    assert asyncio.run(store.is_revoked("did:web:elsewhere.example:agents:revoked")) is False


# --- live credential and live agent -------------------------------------------------------


def test_minted_credential_verifies_then_reads_revoked(fx: Dict[str, Any]) -> None:
    live = fx["live"]
    credential = live["minted"]["credential"]
    url = live["minted"]["statusListCredential"]
    assert credential["credentialStatus"]["statusListCredential"] == url
    assert credential["credentialStatus"]["statusListIndex"] == live["minted"]["statusListIndex"]
    # Valid 72 hours from minting, starting 5 minutes back for clock skew.
    window = _time(credential["validUntil"]) - _time(credential["validFrom"])
    assert window == timedelta(hours=72, minutes=5)
    assert live["revoked"]["revoked"] is True

    before = _verify(fx, credential, {url: live["listBefore"]})
    assert before.valid, before.reason
    after = _verify(fx, credential, {url: live["listAfter"]})
    assert not after.valid
    assert after.reason == "revoked"
    for lst in (live["listBefore"], live["listAfter"]):
        assert lst["id"] == url
        assert _time(lst["validUntil"]) - _time(lst["validFrom"]) == timedelta(hours=24, minutes=5)


def test_index_names_the_test_registry(fx: Dict[str, Any]) -> None:
    index = fx["documents"][_url(fx, "/index.json")]
    assert index["testRegistry"] is True
    assert index["notice"] == NOTICE
    assert index["issuer"]["publicKeyMultibase"] == fx["keys"]["issuer"]
    assert index["trustByDomain"] is False
    assert "vouch-protocol.com subdomains" in index["trustNote"]
    assert index["statusLists"]["fixed"]["revokedIndexes"] == ["1", "3"]
    assert fx["live"]["minted"]["notice"] == NOTICE
    # Credentials only: there is no self-service agent registration.
    assert [a["url"] for a in index["api"]] == [
        _url(fx, "/api/credentials"),
        _url(fx, "/api/credentials/revoke"),
    ]
    assert set(index["agents"]) == {"good", "revoked", "scheduled"}


# --- the example and the live check -------------------------------------------------------


def test_example_runs_offline() -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run(
        [sys.executable, str(EXAMPLE), "--offline"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=ROOT,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Every answer was the expected one." in out.stdout
    assert "BAD" not in out.stdout


def test_offline_stand_in_matches_the_worker_shapes(fx: Dict[str, Any]) -> None:
    stand_in = example.OfflineRegistry()
    assert (
        stand_in._did_document("issuer")["verificationMethod"][0]["publicKeyMultibase"]
        == fx["keys"]["issuer"]
    )
    worker_index = fx["documents"][_url(fx, "/index.json")]
    stand_in_index = stand_in.get("/index.json")
    assert [s["expect"] for s in stand_in_index["samples"]] == [
        s["expect"] for s in worker_index["samples"]
    ]
    worker_list = fx["documents"][_url(fx, "/.well-known/did-revocations.json")]
    assert [
        (r["did"], r["effective_from"])
        for r in stand_in.get("/.well-known/did-revocations.json")["revocations"]
    ] == [(r["did"], r["effective_from"]) for r in worker_list["revocations"]]


def test_live_check_waits_for_a_pinned_key(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    check = _load(CHECK_SCRIPT, "revocation_registry_check")
    placeholder = tmp_path / "expected-key.json"
    placeholder.write_text(
        json.dumps(
            {
                "host": "revocation.vouch-protocol.com",
                "issuerDid": "did:web:revocation.vouch-protocol.com",
                "publicKeyMultibase": "PIN_AFTER_FIRST_DEPLOY",
            }
        )
    )
    monkeypatch.setattr(check, "EXPECTED", placeholder)

    def no_network(self: Any, path: str) -> Any:
        raise AssertionError("the check must not fetch before a key is pinned")

    monkeypatch.setattr(example.LiveRegistry, "get", no_network)
    monkeypatch.setattr(check, "load_example", lambda: example)
    assert check.main([]) == 0
    assert "not pinned yet" in capsys.readouterr().out


def test_live_check_compares_the_served_key_with_the_pin() -> None:
    check = _load(CHECK_SCRIPT, "revocation_registry_check")
    stand_in = example.OfflineRegistry()
    pinned = {
        "host": stand_in.host,
        "issuerDid": stand_in.did,
        "publicKeyMultibase": stand_in._multikey("issuer"),
    }
    assert check.pinned_checks(stand_in, pinned) == []
    other = dict(pinned, publicKeyMultibase=stand_in._multikey("good"))
    problems = check.pinned_checks(stand_in, other)
    assert any("not the pinned key" in p for p in problems)


# --- the example and the live check against a misbehaving host ------------------------------


class _Host(http.server.BaseHTTPRequestHandler):
    """A local stand-in for a host that redirects, fails, or answers non-JSON."""

    seen: List[str] = []

    def log_message(self, *args: Any) -> None:  # quiet
        pass

    def _answer(self) -> None:
        type(self).seen.append(self.path)
        if self.path.startswith("/moved"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
            self.end_headers()
        elif self.path.startswith("/busy"):
            body = b'{"error": "this week\'s test list is full; try again next week\\u0007"}'
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"<html>not json</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer


@pytest.fixture
def local_host() -> Iterator[Tuple[str, List[str]]]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Host)
    _Host.seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", _Host.seen
    finally:
        server.shutdown()
        server.server_close()


def _live_registry(base: str) -> Any:
    registry = example.LiveRegistry("127.0.0.1")
    registry.base = base
    return registry


def test_example_refuses_redirects(local_host: Tuple[str, List[str]]) -> None:
    base, seen = local_host
    with pytest.raises(example.RegistryError) as err:
        _live_registry(base).get("/moved")
    message = str(err.value)
    assert "redirect (302 to http://127.0.0.1:9/elsewhere)" in message
    assert "--offline" in message
    assert seen == ["/moved"], "the redirect was not followed"


def test_example_names_http_errors_plainly(local_host: Tuple[str, List[str]]) -> None:
    base, _ = local_host
    with pytest.raises(example.RegistryError) as err:
        _live_registry(base).post("/busy", {})
    message = str(err.value)
    assert message.startswith(f"{base}/busy answered 503: this week's test list is full")
    assert "\x07" not in message, "control characters from the host are dropped"
    assert message.endswith("04_revocation_registry.py --offline")
    with pytest.raises(example.RegistryError, match="did not answer with JSON"):
        _live_registry(base).get("/index.json")


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_example_without_network_says_so_in_one_line() -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    out = subprocess.run(
        [sys.executable, str(EXAMPLE), "--host", f"127.0.0.1:{_closed_port()}"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=ROOT,
    )
    assert out.returncode == 2
    assert "Traceback" not in out.stderr
    assert "Could not reach https://127.0.0.1:" in out.stderr
    assert "--offline" in out.stderr


def test_example_turns_an_unreadable_did_list_into_a_plain_error(monkeypatch: Any) -> None:
    async def unavailable(self: Any, did: str) -> bool:
        from vouch.status.registry import RevocationUnavailable

        raise RevocationUnavailable("revocation list could not be fetched")

    monkeypatch.setattr(HTTPRevocationStore, "is_revoked", unavailable)
    with pytest.raises(example.RegistryError, match="DID-level revocation list"):
        asyncio.run(_live_registry("https://revocation.example").did_revoked("did:web:x.example"))


def test_live_check_fails_with_one_line_when_the_host_misbehaves(
    tmp_path: Path, monkeypatch: Any, capsys: Any, local_host: Tuple[str, List[str]]
) -> None:
    base, seen = local_host
    check = _load(CHECK_SCRIPT, "revocation_registry_check")
    pinned = tmp_path / "expected-key.json"
    pinned.write_text(
        json.dumps(
            {
                "host": "revocation.vouch-protocol.com",
                "issuerDid": "did:web:revocation.vouch-protocol.com",
                "publicKeyMultibase": "z6MkPinnedForThisTest",
            }
        )
    )
    monkeypatch.setattr(check, "EXPECTED", pinned)
    original = example.LiveRegistry.__init__

    def at_local_host(self: Any, host: str = example.LIVE_HOST) -> None:
        original(self, host)
        self.base = base + "/moved"

    monkeypatch.setattr(example.LiveRegistry, "__init__", at_local_host)
    monkeypatch.setattr(check, "load_example", lambda: example)
    assert check.main([]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Checking https://revocation.vouch-protocol.com")
    assert "::error::" in out and "redirect" in out and "Traceback" not in out
    assert len(seen) == 1
