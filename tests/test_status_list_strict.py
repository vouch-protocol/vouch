"""Strict BitstringStatusList profile, the full status check, and the guarded fetcher."""

import copy
import gzip
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from vouch.crypto import data_integrity
from vouch.net import ssrf
from vouch.status import list as sl_mod
from vouch.status.list import (
    MAX_DECODED_BITSTRING_BYTES,
    STATUS_NONE,
    STATUS_OK,
    STATUS_REVOKED,
    STATUS_UNAVAILABLE,
    FilesystemStatusListStore,
    StatusList,
    StatusListError,
    build_status_list_credential,
    build_status_list_entry,
    check_credential_status,
    decode_bitstring,
    evaluate_freshness,
    verify_status,
)
from vouch.net.fetch import StatusListFetcher, StatusListFetchError
from vouch.timefmt import ProtocolTimeError
from vouch.did.key import did_key_from_ed25519_public

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent
        / "test-vectors"
        / "bitstring-status-list"
        / "strict-profile.json"
    ).read_text(encoding="utf-8")
)
VECTOR_NOW = datetime(2026, 1, 15, tzinfo=timezone.utc)
URL = "https://issuer.example/status/1"


# ---------------------------------------------------------------------------
# Shared vector
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTOR["profile_cases"], ids=lambda c: c["name"])
def test_profile_vector(case):
    if "error" in case["expected"]:
        with pytest.raises(StatusListError):
            verify_status(
                credential_status=case["credentialStatus"],
                status_list_credential=case["statusListCredential"],
            )
    else:
        got = verify_status(
            credential_status=case["credentialStatus"],
            status_list_credential=case["statusListCredential"],
        )
        assert got is case["expected"]["bit"]


@pytest.mark.parametrize("case", VECTOR["credential_cases"], ids=lambda c: c["name"])
def test_credential_vector(case):
    lists = case["statusLists"]

    def fetch(url):
        if url not in lists:
            raise StatusListFetchError("not found")
        return copy.deepcopy(lists[url])

    result = check_credential_status(
        case["credential"], fetch, None, VECTOR_NOW, clock_skew_seconds=0
    )
    assert result.reason == case["expected"]
    assert result.ok is (case["expected"] in (STATUS_OK, STATUS_NONE))


# ---------------------------------------------------------------------------
# Decompression limits
# ---------------------------------------------------------------------------


def _b64u(raw):
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_large_bomb_is_refused_without_inflating_it():
    import zlib

    co = zlib.compressobj(9, zlib.DEFLATED, 31)
    chunk = b"\x00" * (1 << 20)
    bomb = b"".join(co.compress(chunk) for _ in range(256)) + co.flush()  # 256 MiB
    started = time.perf_counter()
    with pytest.raises(StatusListError, match="larger than|exceeds"):
        decode_bitstring("u" + _b64u(bomb))
    assert time.perf_counter() - started < 5


def test_status_list_decode_uses_the_same_limits():
    big = gzip.compress(b"\x00" * (MAX_DECODED_BITSTRING_BYTES + 1), mtime=0)
    with pytest.raises(StatusListError):
        StatusList.decode("u" + _b64u(big), status_list_id=URL)
    exact = gzip.compress(b"\x00" * MAX_DECODED_BITSTRING_BYTES, mtime=0)
    lst = StatusList.decode("u" + _b64u(exact), status_list_id=URL)
    assert lst.length == MAX_DECODED_BITSTRING_BYTES * 8


def test_decode_errors_are_status_list_errors():
    for bad in (None, 5, [], {}, "", "u", "u!!!!", "x" + "A" * 8):
        with pytest.raises(StatusListError):
            decode_bitstring(bad)


def test_status_list_decode_round_trip_keeps_bits():
    lst = StatusList(status_list_id=URL)
    for i in (0, 9, 131071):
        lst.revoke(i)
    back = StatusList.decode(lst.encode(), status_list_id=URL)
    assert [back.get_status(i) for i in (0, 1, 9, 131071)] == [True, False, True, True]
    back.set_status(1)  # the decoded list stays writable
    assert back.get_status(1)


def test_get_status_refuses_non_integer_index():
    lst = StatusList(status_list_id=URL)
    for bad in ("7", 7.0, True, None):
        with pytest.raises(StatusListError):
            lst.get_status(bad)  # type: ignore[arg-type]


def test_entry_builder_refuses_non_integer_index():
    for bad in ("7", 7.5, True):
        with pytest.raises(StatusListError):
            build_status_list_entry(status_list_credential=URL, status_list_index=bad)


def test_state_dict_next_index_must_be_an_integer():
    state = StatusList(status_list_id=URL).to_state_dict()
    state["next_index"] = "5"
    with pytest.raises(StatusListError):
        StatusList.from_state_dict(state)


# ---------------------------------------------------------------------------
# check_credential_status
# ---------------------------------------------------------------------------

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUB = KEY.public_key()
PUB_RAW = PUB.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
DID_KEY = did_key_from_ed25519_public(PUB_RAW)
DID_WEB = "did:web:issuer.example"
NOW = datetime(2026, 1, 15, tzinfo=timezone.utc)


def _signed_list(issuer, vm, bits=(7,), key=KEY, **extra):
    lst = StatusList(status_list_id=URL)
    for b in bits:
        lst.revoke(b)
    doc = build_status_list_credential(
        issuer_did=issuer, status_list=lst, valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc)
    )
    doc.update(extra)
    signed = dict(doc)
    signed["proof"] = data_integrity.build_proof(
        doc, key, vm, created=datetime(2026, 1, 1, tzinfo=timezone.utc)
    )
    return signed


def _cred(issuer, index):
    return {
        "issuer": issuer,
        "credentialStatus": build_status_list_entry(
            status_list_credential=URL, status_list_index=index
        ),
    }


def test_did_web_issuer_uses_the_resolver_with_the_named_method():
    vm = DID_WEB + "#key-1"
    lst = _signed_list(DID_WEB, vm)
    asked = []

    def resolver(issuer, method):
        asked.append((issuer, method))
        return PUB

    result = check_credential_status(_cred(DID_WEB, 7), lambda u: lst, resolver, NOW)
    assert result.reason == STATUS_REVOKED
    assert asked == [(DID_WEB, vm)]
    assert check_credential_status(_cred(DID_WEB, 5), lambda u: lst, resolver, NOW).ok


@pytest.mark.parametrize(
    "key_form",
    [
        lambda: PUB_RAW,
        lambda: (
            "z"
            + __import__("vouch.crypto.multikey", fromlist=["x"]).encode_ed25519_public(PUB_RAW)[1:]
        ),
        lambda: {"kty": "OKP", "crv": "Ed25519", "x": _b64u(PUB_RAW)},
    ],
    ids=["raw", "multikey", "jwk-dict"],
)
def test_resolver_may_return_several_key_forms(key_form):
    lst = _signed_list(DID_WEB, DID_WEB + "#key-1")
    result = check_credential_status(_cred(DID_WEB, 7), lambda u: lst, lambda i, m: key_form(), NOW)
    assert result.reason == STATUS_REVOKED


def test_resolver_that_finds_no_key_fails_closed():
    lst = _signed_list(DID_WEB, DID_WEB + "#key-1")
    for resolver in (lambda i, m: None, lambda i, m: b"short", lambda i, m: 1 / 0):
        result = check_credential_status(_cred(DID_WEB, 5), lambda u: lst, resolver, NOW)
        assert result.reason == STATUS_UNAVAILABLE


def test_did_web_without_a_resolvable_document_fails_closed(monkeypatch):
    from vouch.did import web as did_web

    def boom(did, **kw):
        raise ssrf.FetchError("no")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", boom)
    lst = _signed_list(DID_WEB, DID_WEB + "#key-1")
    result = check_credential_status(_cred(DID_WEB, 5), lambda u: lst, None, NOW)
    assert result.reason == STATUS_UNAVAILABLE
    assert "no key" in result.detail


def test_wrong_key_fails_closed():
    other = Ed25519PrivateKey.generate().public_key()
    lst = _signed_list(DID_WEB, DID_WEB + "#key-1")
    result = check_credential_status(_cred(DID_WEB, 5), lambda u: lst, lambda i, m: other, NOW)
    assert result.reason == STATUS_UNAVAILABLE


def test_fetch_error_text_is_never_echoed():
    def fetch(url):
        raise RuntimeError("<html>secret internal body</html>")

    result = check_credential_status(_cred(DID_KEY, 5), fetch, None, NOW)
    assert result.reason == STATUS_UNAVAILABLE
    assert "secret" not in result.detail


def test_failures_are_not_cached_between_calls():
    lst = _signed_list(DID_KEY, DID_KEY + "#" + DID_KEY[8:])
    calls = {"n": 0}

    def flaky(url):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("down")
        return lst

    assert check_credential_status(_cred(DID_KEY, 7), flaky, None, NOW).reason == STATUS_UNAVAILABLE
    assert check_credential_status(_cred(DID_KEY, 7), flaky, None, NOW).reason == STATUS_REVOKED


def test_same_list_is_fetched_once_per_check():
    lst = _signed_list(DID_KEY, DID_KEY + "#" + DID_KEY[8:])
    calls = []
    cred = _cred(DID_KEY, 5)
    cred["credentialStatus"] = [cred["credentialStatus"], dict(cred["credentialStatus"])]
    cred["credentialStatus"][1]["statusListIndex"] = "6"
    result = check_credential_status(cred, lambda u: calls.append(u) or lst, None, NOW)
    assert result.ok and calls == [URL]


def test_naive_now_and_bad_skew_are_caller_errors():
    cred = _cred(DID_KEY, 5)
    with pytest.raises(ProtocolTimeError):
        check_credential_status(cred, lambda u: {}, None, datetime(2026, 1, 15))
    for skew in (-1, 121, True):
        with pytest.raises(ProtocolTimeError):
            check_credential_status(cred, lambda u: {}, None, NOW, clock_skew_seconds=skew)


def test_window_skew_applies_to_the_list():
    lst = _signed_list(
        DID_KEY,
        DID_KEY + "#" + DID_KEY[8:],
        validFrom="2026-01-01T00:00:00Z",
        validUntil="2026-01-15T00:00:00Z",
    )
    later = NOW + timedelta(seconds=30)
    assert check_credential_status(_cred(DID_KEY, 5), lambda u: lst, None, later).ok
    beyond = NOW + timedelta(seconds=31)
    assert not check_credential_status(_cred(DID_KEY, 5), lambda u: lst, None, beyond).ok


def test_proof_set_with_both_keys_verifies():
    from vouch.crypto import data_integrity_hybrid as hybrid

    ml_pub, ml_priv = hybrid.generate_mldsa44_keypair()
    lst = StatusList(status_list_id=URL)
    lst.revoke(7)
    doc = build_status_list_credential(issuer_did=DID_WEB, status_list=lst, valid_from=NOW)
    signed = hybrid.sign_dual(
        doc,
        ed25519_private_key=KEY,
        ed25519_verification_method=DID_WEB + "#ed",
        mldsa44_secret_key=ml_priv,
        mldsa44_verification_method=DID_WEB + "#ml",
        created=NOW,
    )
    keys = {DID_WEB + "#ed": PUB, DID_WEB + "#ml": ml_pub}
    result = check_credential_status(
        _cred(DID_WEB, 7), lambda u: signed, lambda i, m: keys.get(m), NOW
    )
    assert result.reason == STATUS_REVOKED
    # Every proof on a list must verify with a key of the issuer: without the
    # ML-DSA key the list cannot be checked, whatever is required.
    result = check_credential_status(
        _cred(DID_WEB, 7),
        lambda u: signed,
        lambda i, m: PUB if m.endswith("#ed") else None,
        NOW,
    )
    assert result.reason == STATUS_UNAVAILABLE


# ---------------------------------------------------------------------------
# Fetcher: vouch.net.ssrf, no redirects, cache rules, copies
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {}

    def getheader(self, name, default=None):
        return self._headers.get(name, default)

    def read(self, n=None):
        n = len(self._body) if n is None else n
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk


def _install_net(monkeypatch, routes, dns=None):
    seen = []

    def lookup(url, timeout):
        import urllib.parse

        host = urllib.parse.urlparse(url).hostname
        ips = (dns or {}).get(host, ["93.184.216.34"])
        for ip in ips:
            if not ssrf._ip_is_public(ip):
                raise ssrf.SSRFError(f"{host} is not public")
        return ips

    class Conn:
        def __init__(self, host, port, ip, timeout):
            self.host = host

        def request(self, method, path, headers=None):
            self.key = f"https://{self.host}{path}"
            seen.append(self.key)

        def getresponse(self):
            return routes[self.key]()

        def close(self):
            pass

    monkeypatch.setattr(ssrf, "_lookup_within", lookup)
    monkeypatch.setattr(ssrf, "_PinnedHTTPSConnection", Conn)
    return seen


def _list_body(valid_until=None):
    lst = StatusList(status_list_id=URL)
    doc = build_status_list_credential(issuer_did=DID_KEY, status_list=lst)
    if valid_until is not None:
        doc["validUntil"] = valid_until
    return json.dumps(doc).encode()


def test_default_transport_goes_through_ssrf(monkeypatch):
    seen = _install_net(monkeypatch, {URL: lambda: _Resp(200, _list_body())})
    got = StatusListFetcher().get(URL)
    assert got["id"] == URL
    assert seen == [URL]


def test_redirect_is_an_error_and_never_followed(monkeypatch):
    seen = _install_net(
        monkeypatch,
        {URL: lambda: _Resp(302, headers={"Location": "https://elsewhere.example/list"})},
    )
    with pytest.raises(StatusListFetchError):
        StatusListFetcher().get(URL)
    assert seen == [URL]


def test_private_address_is_refused(monkeypatch):
    seen = _install_net(monkeypatch, {}, dns={"issuer.example": ["10.0.0.5"]})
    with pytest.raises(StatusListFetchError):
        StatusListFetcher().get(URL)
    assert seen == []


def test_non_200_is_an_error_without_the_body(monkeypatch):
    _install_net(monkeypatch, {URL: lambda: _Resp(500, b"internal secret")})
    with pytest.raises(StatusListFetchError) as exc:
        StatusListFetcher().get(URL)
    assert "secret" not in str(exc.value)


def _fetcher(handler, **kw):
    return StatusListFetcher(transport=lambda url, t, m: handler(url), **kw)


def test_deeply_nested_json_is_refused():
    body = b'{"a":' + b"[" * 600 + b"]" * 600 + b"}"
    with pytest.raises(StatusListFetchError, match="nested"):
        _fetcher(lambda u: body).get(URL)


def test_non_object_json_is_refused():
    for body in (b"[]", b"7", b"null", b"\xff\xfe"):
        with pytest.raises(StatusListFetchError):
            _fetcher(lambda u, b=body: b).get(URL)


def test_returned_lists_are_copies():
    fetcher = _fetcher(lambda u: _list_body())
    first = fetcher.get(URL)
    first["credentialSubject"]["encodedList"] = "tampered"
    second = fetcher.get(URL)
    assert second["credentialSubject"]["encodedList"] != "tampered"


def test_cache_never_outlives_valid_until():
    calls = []
    soon = (datetime.now(timezone.utc) + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fetcher = _fetcher(lambda u: calls.append(u) or _list_body(valid_until=soon))
    fetcher.get(URL)
    time.sleep(1.1)
    fetcher.get(URL)
    assert len(calls) == 2


def test_expired_or_unreadable_valid_until_is_not_cached():
    for until in ("2001-01-01T00:00:00Z", "not a time", 5):
        calls = []
        fetcher = _fetcher(lambda u, v=until, c=calls: c.append(u) or _list_body(valid_until=v))
        fetcher.get(URL)
        fetcher.get(URL)
        assert len(calls) == 2


def test_failures_are_not_cached():
    calls = {"n": 0}

    def handler(url):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ssrf.FetchError("down")
        return _list_body()

    fetcher = _fetcher(handler)
    with pytest.raises(StatusListFetchError):
        fetcher.get(URL)
    assert fetcher.get(URL)["id"] == URL


def test_cache_is_bounded():
    fetcher = _fetcher(lambda u: _list_body(), max_cache_entries=3)
    for i in range(10):
        fetcher.get(f"{URL}/{i}")
    assert len(fetcher._cache) == 3


# ---------------------------------------------------------------------------
# Freshness and builders: strict time
# ---------------------------------------------------------------------------


def _snapshot(valid_from, valid_until=None):
    snap = {"validFrom": valid_from}
    if valid_until:
        snap["validUntil"] = valid_until
    return snap


def test_freshness_refuses_naive_now():
    with pytest.raises(ProtocolTimeError):
        evaluate_freshness(tier="critical", snapshot=None, now=datetime(2026, 1, 1))


def test_freshness_treats_future_snapshot_as_absent():
    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    verdict = evaluate_freshness(
        tier="critical", snapshot=_snapshot("2026-01-02T00:00:00Z"), now=now
    )
    assert not verdict.allow
    assert verdict.staleness is None


def test_freshness_reads_fractional_and_offset_times():
    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    verdict = evaluate_freshness(
        tier="critical", snapshot=_snapshot("2026-01-01T16:30:00.5+05:00"), now=now
    )
    assert verdict.allow


def test_freshness_refuses_loose_time_formats():
    now = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    for bad in ("2026-01-01 11:00:00Z", "2026-01-01T11:00:00", "2026-01-01T11:00:00z"):
        verdict = evaluate_freshness(tier="critical", snapshot=_snapshot(bad), now=now)
        assert not verdict.allow


def test_build_list_credential_refuses_naive_valid_from():
    with pytest.raises(ProtocolTimeError):
        build_status_list_credential(
            issuer_did=DID_KEY,
            status_list=StatusList(status_list_id=URL),
            valid_from=datetime(2026, 1, 1),
        )


# ---------------------------------------------------------------------------
# FilesystemStatusListStore.save
# ---------------------------------------------------------------------------


def test_save_flushes_to_disk_before_rename(tmp_path, monkeypatch):
    import os

    events = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: events.append("fsync") or real_fsync(fd))
    monkeypatch.setattr(os, "replace", lambda a, b: events.append("replace") or real_replace(a, b))
    FilesystemStatusListStore(str(tmp_path / "s.json")).save(StatusList(status_list_id=URL))
    assert events[:2] == ["fsync", "replace"]
    assert events.count("fsync") >= 1


def test_save_failure_leaves_old_state_and_no_temp_file(tmp_path, monkeypatch):
    path = tmp_path / "s.json"
    store = FilesystemStatusListStore(str(path))
    lst = StatusList(status_list_id=URL)
    store.save(lst)
    before = path.read_text()

    def broken(obj, fh, **kw):
        fh.write('{"partial": ')
        raise OSError("disk full")

    monkeypatch.setattr(json, "dump", broken)
    lst.revoke(3)
    with pytest.raises(OSError):
        store.save(lst)
    assert path.read_text() == before
    assert [p.name for p in tmp_path.iterdir()] == ["s.json"]


def test_module_exports_the_new_helpers():
    for name in ("check_credential_status", "decode_bitstring", "StatusCheckResult"):
        assert name in sl_mod.__all__


# ---------------------------------------------------------------------------
# Round 2: only verified lists are cached; proof times; null bounds
# ---------------------------------------------------------------------------


def test_fetcher_caches_only_what_passes_validation():
    calls = []
    fetcher = _fetcher(lambda u: calls.append(u) or _list_body())
    fetcher.get(URL, validate=lambda lst: False)
    fetcher.get(URL, validate=lambda lst: False)
    assert len(calls) == 2
    fetcher.get(URL, validate=lambda lst: 1 / 0)  # a failing check is "do not cache"
    assert len(calls) == 3 and URL not in fetcher._cache
    fetcher.get(URL, validate=lambda lst: True)
    fetcher.get(URL, validate=lambda lst: True)
    assert len(calls) == 4


def test_default_path_caches_only_a_verified_list(monkeypatch):
    from vouch.net import fetch as slf

    now = datetime.now(timezone.utc).replace(microsecond=0)
    lst = StatusList(status_list_id=URL)
    lst.revoke(7)
    doc = build_status_list_credential(issuer_did=DID_KEY, status_list=lst, valid_from=now)
    good = dict(doc)
    good["proof"] = data_integrity.build_proof(doc, KEY, DID_KEY + "#" + DID_KEY[8:], created=now)
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["encodedList"] = StatusList(status_list_id=URL).encode()
    served = {"body": tampered, "calls": 0}

    def transport(url, timeout, max_bytes):
        served["calls"] += 1
        return json.dumps(served["body"]).encode()

    fetcher = StatusListFetcher(transport=transport)
    monkeypatch.setattr(slf, "_default_instance", fetcher)
    assert check_credential_status(_cred(DID_KEY, 7), now=now).reason == STATUS_UNAVAILABLE
    assert URL not in fetcher._cache
    served["body"] = good
    assert check_credential_status(_cred(DID_KEY, 7), now=now).reason == STATUS_REVOKED
    assert check_credential_status(_cred(DID_KEY, 7), now=now).reason == STATUS_REVOKED
    assert served["calls"] == 2  # the verified list came from the cache the second time


def test_status_list_with_null_bounds_refuses():
    for field in ("validFrom", "validUntil"):
        lst = _signed_list(DID_KEY, DID_KEY + "#" + DID_KEY[8:], **{field: None})
        result = check_credential_status(_cred(DID_KEY, 5), lambda u, lst=lst: lst, None, NOW)
        assert result.reason == STATUS_UNAVAILABLE


def test_status_size_other_than_one_refuses():
    entry = build_status_list_entry(status_list_credential=URL, status_list_index=7)
    lst = build_status_list_credential(issuer_did=DID_KEY, status_list=StatusList(URL))
    assert (
        verify_status(credential_status=dict(entry, statusSize=1), status_list_credential=lst)
        is False
    )
    assert (
        verify_status(credential_status=dict(entry, statusSize=1.0), status_list_credential=lst)
        is False
    )
    for size in (2, 0, "1", None, True, 1.5):
        with pytest.raises(StatusListError):
            verify_status(
                credential_status=dict(entry, statusSize=size), status_list_credential=lst
            )


# ---------------------------------------------------------------------------
# The verifier's cache validator: only lists that pass are cached
# ---------------------------------------------------------------------------


def _verifier_validator(allowed, now=datetime(2026, 1, 10, tzinfo=timezone.utc)):
    from vouch.verifier import _KeySource, _status_list_passes

    source = _KeySource()
    return lambda lst: _status_list_passes(lst, source, allowed, now, 30)


def test_cache_validator_accepts_a_good_list_and_refuses_bad_ones():
    vm = DID_KEY + "#" + DID_KEY[len("did:key:") :]
    good = _signed_list(DID_KEY, vm)
    passes = _verifier_validator([DID_KEY])
    assert passes(good) is True
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["statusPurpose"] = "suspension"
    assert passes(tampered) is False  # the signature no longer verifies
    assert _verifier_validator(["did:key:someone-else"])(good) is False  # not the issuer
    assert passes({"not": "a list"}) is False
    assert passes(_signed_list(DID_KEY, vm, validUntil="2026-01-05T00:00:00Z")) is False


def test_a_list_that_fails_the_validator_is_fetched_again():
    vm = DID_KEY + "#" + DID_KEY[len("did:key:") :]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    doc = build_status_list_credential(
        issuer_did=DID_KEY, status_list=StatusList(status_list_id=URL), valid_from=now
    )
    signed = dict(doc, proof=data_integrity.build_proof(doc, KEY, vm, created=now))
    good = json.dumps(signed).encode()
    bad_doc = copy.deepcopy(signed)
    bad_doc["credentialSubject"]["statusPurpose"] = "suspension"
    bad = json.dumps(bad_doc).encode()
    for body, expected_calls in ((good, 1), (bad, 2)):
        calls = []
        fetcher = _fetcher(lambda u, b=body, c=calls: c.append(u) or b)
        validate = _verifier_validator([DID_KEY], now=now)
        fetcher.get(URL, validate=validate)
        fetcher.get(URL, validate=validate)
        assert len(calls) == expected_calls


# ---------------------------------------------------------------------------
# A document of a great many small values
# ---------------------------------------------------------------------------


def test_a_fetched_document_holds_so_many_values_and_no_more():
    """A million of them is a few MB to send, and gigabytes to read. A DID
    document may hold more than a list: it may name many keys."""
    from vouch.did import web as did_web
    from vouch.net.ssrf import MAX_DOCUMENT_VALUES, MAX_LIST_VALUES

    def document(values):
        note = ",".join(["[]"] * values)
        return ('{"id": "did:web:a.example", "note": [%s]}' % note).encode()

    few, many = document(MAX_LIST_VALUES // 2 - 10), document(MAX_LIST_VALUES // 2 + 10)
    assert _fetcher(lambda url: few).get(URL)["id"] == "did:web:a.example"
    with pytest.raises(StatusListFetchError, match="too many values"):
        _fetcher(lambda url: many).get(URL)
    assert did_web._parse_document(many)["id"] == "did:web:a.example"
    with pytest.raises(ValueError, match="too many values"):
        did_web._parse_document(document(MAX_DOCUMENT_VALUES // 2 + 10))
    # A long text is one value.
    assert len(_fetcher(lambda url: b'{"x": "%s"}' % (b"a" * 4_000_000)).get(URL)["x"]) == 4_000_000


@pytest.mark.parametrize("declared", [131072.0, True, "131072", None])
def test_saved_state_length_must_be_a_whole_number(declared):
    """A saved list whose length is 131072.0, true or text is refused, as in every SDK."""
    state = StatusList(status_list_id="https://issuer.example/status/1").to_state_dict()
    assert StatusList.from_state_dict(state).length == 131072
    state["length"] = declared
    with pytest.raises(StatusListError, match="length mismatch: state declares"):
        StatusList.from_state_dict(state)
