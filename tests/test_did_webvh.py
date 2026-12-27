"""did:webvh v1.0 resolution (vouch.did.webvh): the DID, the log, the fetch.

Adversarial by default: every refusal, every limit, pre-rotation, rotation
signed by the previous keys, logs chained to the "{SCID}" placeholder,
truncation and forks, and the version queries. The shared vectors are run by
tests/test_did_webvh_vectors.py; this file checks the rules directly and the
reference values that come from the spec and the did:webvh test suite.
"""

from __future__ import annotations

import asyncio
import copy
import functools
import hashlib
import http.client
import importlib.util
import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vouch.crypto import data_integrity, jcs, multikey
from vouch.did import webvh as did_webvh
from vouch.net import ssrf
from vouch.did.webvh import DIDWebVHError, WebvhLimits, verify_did_webvh_log

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / "test-vectors" / "did-webvh"
_spec = importlib.util.spec_from_file_location("did_webvh_generate", FOLDER / "generate.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

NOW = gen.NOW
S = gen.S
at = gen.at
mk = gen.mk


def _refused(code, text, did, log, entry=None, **options):
    with pytest.raises(DIDWebVHError) as caught:
        verify_did_webvh_log(did, log, now=NOW, **options)
    assert (caught.value.code, str(caught.value), caught.value.entry) == (code, text, entry)
    return caught.value


def _ok(did, log, **options):
    return verify_did_webvh_log(did, log, now=NOW, **options)


def _suite(name):
    return (FOLDER / "suite" / (name.replace("/", "--") + ".jsonl")).read_bytes()


def _lines(log_bytes):
    return [json.loads(line) for line in log_bytes.decode().split("\n") if line]


def _serialize(entries):
    return "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries).encode()


# =============================================================================
# The DID
# =============================================================================


@pytest.mark.parametrize(
    "did, host, port, path, url",
    [
        (
            f"did:webvh:{S}:example.com",
            "example.com",
            None,
            (),
            "https://example.com/.well-known/did.jsonl",
        ),
        (
            f"did:webvh:{S}:issuer.example.com",
            "issuer.example.com",
            None,
            (),
            "https://issuer.example.com/.well-known/did.jsonl",
        ),
        (
            f"did:webvh:{S}:example.com:dids:issuer",
            "example.com",
            None,
            ("dids", "issuer"),
            "https://example.com/dids/issuer/did.jsonl",
        ),
        (
            f"did:webvh:{S}:example.com%3A3000:dids:issuer",
            "example.com",
            3000,
            ("dids", "issuer"),
            "https://example.com:3000/dids/issuer/did.jsonl",
        ),
        (
            f"did:webvh:{S}:example.com%3a3000",
            "example.com",
            3000,
            (),
            "https://example.com:3000/.well-known/did.jsonl",
        ),
        (
            f"did:webvh:{S}:xn--jp-cd2fp15c.xn--fsq.jp:%e7%94%a8%e6%88%b7",
            "xn--jp-cd2fp15c.xn--fsq.jp",
            None,
            ("用户",),
            "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl",
        ),
        (
            f"did:webvh:{S}:example.com:%41b%2Dc%5Fd%2Ee:a%7eb",
            "example.com",
            None,
            ("Ab-c_d.e", "a~b"),
            "https://example.com/Ab-c_d.e/a~b/did.jsonl",
        ),
        (
            f"did:webvh:{S}:EXAMPLE.COM",
            "example.com",
            None,
            (),
            "https://example.com/.well-known/did.jsonl",
        ),
        (
            f"did:webvh:{S}:ex%61mple.com",
            "example.com",
            None,
            (),
            "https://example.com/.well-known/did.jsonl",
        ),
    ],
)
def test_a_did_splits_into_its_parts_and_its_log_url(did, host, port, path, url):
    parsed = did_webvh.parse_did_webvh(did)
    assert (parsed.did, parsed.scid, parsed.host, parsed.port, parsed.path) == (
        did,
        S,
        host,
        port,
        path,
    )
    assert did_webvh.did_webvh_to_url(did) == url


def test_path_segments_are_encoded_again_with_uppercase_hex():
    did = f"did:webvh:{S}:example.com:a%20b:a%3fb%23c"
    assert did_webvh.parse_did_webvh(did).path == ("a b", "a?b#c")
    assert did_webvh.did_webvh_to_url(did) == "https://example.com/a%20b/a%3Fb%23c/did.jsonl"


@pytest.mark.parametrize(
    "did, text",
    [
        ("did:web:example.com", "not a did:webvh DID"),
        (f"DID:WEBVH:{S}:example.com", "not a did:webvh DID"),
        ("did:webvh:{SCID}:example.com", "the SCID is not 46 base58btc characters"),
        (f"did:webvh:{S[:-1]}l:example.com", "the SCID is not 46 base58btc characters"),
        (f"did:webvh:{S}", "a did:webvh DID needs a domain after the SCID"),
        (f"did:webvh:{S}:example", "a did:webvh domain needs at least two labels"),
        (f"did:webvh:{S}:localhost", "a did:webvh domain needs at least two labels"),
        (f"did:webvh:{S}:app.localhost", "localhost is not a did:webvh domain"),
        (f"did:webvh:{S}:127.0.0.1", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:127%2E0%2E0%2E1", "a did:webvh domain needs at least two labels"),
        (f"did:webvh:{S}:127.0%2E0%2E1", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:127.1", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:0x7f.1", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:a.0X7F", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:127.0.0.1%3a8080", "the domain is an IP address, not a domain name"),
        (f"did:webvh:{S}:[::1]", "the domain holds a character a did:webvh domain cannot"),
        (f"did:webvh:{S}:example.com%3A0", "the port must be 1 to 65535, with no leading zero"),
        (f"did:webvh:{S}:example.com%3A080", "the port must be 1 to 65535, with no leading zero"),
        (f"did:webvh:{S}:example.com%3A65536", "the port must be 1 to 65535, with no leading zero"),
        (f"did:webvh:{S}:example.com%3A", "a percent-encoded colon may only come before the port"),
        (f"did:webvh:{S}:exa%3Ample.com", "a percent-encoded colon may only come before the port"),
        (f"did:webvh:{S}:example.com%3A1%3a2", "the domain has more than one port separator"),
        (f"did:webvh:{S}:example.com.", "a did:webvh domain label is empty"),
        (f"did:webvh:{S}:a%2E.example.com", "a did:webvh domain label is empty"),
        (
            f"did:webvh:{S}:{'a' * 64}.example.com",
            "a domain label must be 1 to 63 letters, digits or hyphens, not starting or ending with a hyphen",
        ),
        (
            f"did:webvh:{S}:bücher.example.com",
            "the domain holds a character a did:webvh domain cannot",
        ),
        (f"did:webvh:{S}:b%FFcher.example.com", "the domain does not decode to UTF-8 text"),
        (f"did:webvh:{S}:example.com::x", "a did:webvh path segment is empty"),
        (f"did:webvh:{S}:example.com:..:admin", "a did:webvh path segment is . or .."),
        (f"did:webvh:{S}:example.com:%2e%2E", "a did:webvh path segment is . or .."),
        (
            f"did:webvh:{S}:example.com:a%2Fb",
            "a did:webvh path segment holds /, \\ or a control character",
        ),
        (
            f"did:webvh:{S}:example.com:a%5cb",
            "a did:webvh path segment holds /, \\ or a control character",
        ),
        (
            f"did:webvh:{S}:example.com:a%00",
            "a did:webvh path segment holds /, \\ or a control character",
        ),
        (
            f"did:webvh:{S}:example.com:%E3%80%80a",
            "a did:webvh path segment begins or ends with whitespace",
        ),
        (
            f"did:webvh:{S}:example.com:%C3",
            "a did:webvh path segment does not decode to UTF-8 text",
        ),
        (f"did:webvh:{S}:example.com:a~b", "a did:webvh path segment holds a character it cannot"),
        (f"did:webvh:{S}:127.0.0.1#x", "the domain is an IP address, not a domain name"),
    ],
)
def test_a_malformed_did_is_invalid(did, text):
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.parse_did_webvh(did)
    assert (caught.value.code, str(caught.value), caught.value.entry) == ("invalidDid", text, None)
    with pytest.raises(DIDWebVHError):
        did_webvh.did_webvh_to_url(did)


@pytest.mark.parametrize(
    "did, text",
    [
        (
            f"did:webvh:{S}:b%C3%BCcher.example.com",
            "internationalized domains must be written in their A-label (xn--) form",
        ),
        (
            f"did:webvh:{S}:example.com/whois",
            "did:webvh DID URLs (a path, query or fragment) are not supported",
        ),
        (
            f"did:webvh:{S}:example.com?versionId=1",
            "did:webvh DID URLs (a path, query or fragment) are not supported",
        ),
        (
            f"did:webvh:{S}:example.com#key-1",
            "did:webvh DID URLs (a path, query or fragment) are not supported",
        ),
    ],
)
def test_u_labels_and_did_urls_are_unsupported(did, text):
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.parse_did_webvh(did)
    assert (caught.value.code, str(caught.value)) == ("unsupported", text)


def test_a_did_that_is_not_text_is_invalid():
    for value in (None, 7, b"did:webvh:x"):
        with pytest.raises(DIDWebVHError, match="not a did:webvh DID"):
            did_webvh.parse_did_webvh(value)


def test_the_prefixes_keep_their_colons():
    assert did_webvh.is_did_webvh(f"did:webvh:{S}:example.com")
    assert not did_webvh.is_did_webvh("did:web:example.com")
    assert not did_webvh.is_did_webvh("did:webvhx:example.com")
    assert not f"did:webvh:{S}:example.com".startswith("did:web:")


def test_the_error_is_a_value_error_with_a_stable_code():
    error = DIDWebVHError("invalidDid", "a text", 3)
    assert isinstance(error, ValueError)
    assert (error.code, error.text, error.entry, str(error)) == (
        "invalidDid",
        "a text",
        3,
        "a text",
    )


# =============================================================================
# Reference values from the spec and the did:webvh test suite
# =============================================================================


def test_the_spec_entry_hash_example():
    # specification.md, "Generate Entry Hash": the example entry and its hash,
    # both copied from the spec text.
    example = (
        '{"versionId": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE", "versionTime": '
        '"2025-04-01T17:39:50Z", "parameters": {"witness": {"threshold": 2, "witnesses": '
        '[{"id": "did:key:z6Mkkc51mg2vpQzKWAbWQZupeGYhowaBjYkmvcKMTqteqHB4", "weight": 1}, '
        '{"id": "did:key:z6MkuDdJdKLCgwZuQuEi9xG6LVgJJ9Tebr74CXPYPSumqgJs", "weight": 1}, '
        '{"id": "did:key:z6MkoSWmQyp4fTk4ZQy4KUsss9dFX51XfEUzKKKj1J1JUsrF", "weight": 1}]}, '
        '"updateKeys": ["z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr"], "nextKeyHashes": '
        '["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"], "method": "did:webvh:0.5", '
        '"scid": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE"}, "state": {"@context": '
        '["https://www.w3.org/ns/did/v1"], "id": '
        '"did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:domain.example"}}'
    )
    assert (
        did_webvh._jcs_hash(json.loads(example)) == "QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ"
    )


def test_the_creation_steps_reproduce_the_suite_basic_create_log_byte_for_byte():
    """The suite's basic-create/python entry, rebuilt from its own content
    with seed 1: the same SCID, entry hash and proofValue."""
    entry = _lines(_suite("basic-create/python"))[0]
    scid = entry["parameters"]["scid"]
    assert mk(1) == entry["parameters"]["updateKeys"][0]
    body = {k: v for k, v in entry.items() if k != "proof"}
    prelim = json.loads(json.dumps(body).replace(scid, "{SCID}"))
    prelim["versionId"] = "{SCID}"
    assert gen.multihash(prelim) == scid
    chained = dict(body, versionId=scid)
    assert entry["versionId"] == "1-" + gen.multihash(chained)
    proof = entry["proof"][0]
    rebuilt = gen.make_proof(body, 1, created=proof["created"])
    assert rebuilt["proofValue"] == proof["proofValue"]
    assert rebuilt == proof


def test_pre_rotation_hashes_match_the_suite():
    entries = _lines(_suite("pre-rotation-consume/python"))
    assert [e["parameters"]["nextKeyHashes"] for e in entries] == [
        [gen.key_hash(2)],
        [gen.key_hash(3)],
        [gen.key_hash(4)],
    ]
    assert [e["parameters"]["updateKeys"] for e in entries] == [[mk(1)], [mk(2)], [mk(3)]]


def test_the_suite_logs_resolve_to_their_states():
    for name in (
        "basic-update/rust",
        "key-rotation/python",
        "pre-rotation-consume/dart",
        "multi-update/java",
    ):
        log = _suite(name)
        entries = _lines(log)
        result = _ok(entries[0]["state"]["id"], log)
        assert result.document.raw == entries[-1]["state"]
        assert result.version_number == len(entries)


# =============================================================================
# The log: accepted logs and what a resolution holds
# =============================================================================


def test_a_log_resolves_to_its_latest_state_with_metadata():
    log = gen.multi()
    result = _ok(log.did, log.bytes())
    assert result.document.id == log.did
    assert result.document.raw == log.entries[2]["state"]
    assert result.version_number == 3
    assert result.latest_version_id == log.entries[2]["versionId"]
    assert result.metadata == {
        "versionId": log.entries[2]["versionId"],
        "versionTime": at(2),
        "created": at(0),
        "updated": at(2),
        "scid": log.scid,
        "portable": False,
        "deactivated": False,
        "ttl": "3600",
        "witness": {},
        "watchers": [],
    }
    assert result.document.assertion_method == [log.did + "#key-1"]


def test_the_resolution_is_a_copy():
    log = gen.basic()
    raw = log.bytes()
    first = _ok(log.did, raw)
    first.document.raw["id"] = "changed"
    first.metadata["watchers"].append("x")
    again = _ok(log.did, raw)
    assert again.document.raw["id"] == log.did and again.metadata["watchers"] == []


def test_now_defaults_to_the_current_time():
    log = gen.basic()
    assert verify_did_webvh_log(log.did, log.bytes()).version_number == 1


def test_a_naive_now_is_refused():
    log = gen.basic()
    with pytest.raises(ValueError, match="timezone-aware"):
        verify_did_webvh_log(log.did, log.bytes(), now=datetime(2026, 11, 30))


def test_the_bytes_may_be_any_bytes_like_object():
    log = gen.basic()
    assert _ok(log.did, bytearray(log.bytes())).version_number == 1
    assert _ok(log.did, memoryview(log.bytes())).version_number == 1
    with pytest.raises(TypeError):
        _ok(log.did, log.text())


# =============================================================================
# Bytes and JSON
# =============================================================================


def test_byte_level_refusals():
    log = gen.multi()
    text = log.text()
    lines = log.lines()
    did = log.did
    _refused("invalidDid", "the DID log is empty", did, b"")
    _refused("invalidDid", "the DID log has a blank line", did, b"\n", entry=1)
    _refused(
        "invalidDid",
        "the DID log starts with a byte order mark",
        did,
        b"\xef\xbb\xbf" + text.encode(),
    )
    _refused("invalidDid", "the DID log is not UTF-8 text", did, text.encode() + b"\xc0\xaf\n")
    _refused("invalidDid", "the DID log is not UTF-8 text", did, text.encode() + b"\xed\xa0\x80\n")
    _refused(
        "invalidDid",
        "the DID log uses CRLF line endings",
        did,
        text.replace("\n", "\r\n").encode(),
        entry=1,
    )
    blank = (lines[0] + "\n\n" + lines[1] + "\n").encode()
    _refused("invalidDid", "the DID log has a blank line", did, blank, entry=2)
    _refused("invalidDid", "the DID log has a blank line", did, (text + "\n").encode(), entry=4)
    _refused(
        "invalidDid",
        "a DID log line is not one JSON object",
        did,
        (lines[0] + " \n").encode(),
        entry=1,
    )
    _refused("invalidDid", "a DID log line is not one JSON object", did, b"7\n", entry=1)
    assert _ok(did, text[:-1].encode()).version_number == 3  # no final newline


def test_json_level_refusals():
    log = gen.basic()
    line = log.lines()[0]
    did = log.did

    def one(text):
        return (text + "\n").encode()

    _refused(
        "invalidDid",
        "a DID log line repeats a member name",
        did,
        one('{"proof":[],' + line[1:]),
        entry=1,
    )
    repeated = line.replace('"authentication":', '"authentication":[],"authentication":', 1)
    _refused("invalidDid", "a DID log line repeats a member name", did, one(repeated), entry=1)
    for value in ('"\\ud800"', '"\\udfff"', '"a\\ud83d"', '"\\ude00b"'):
        bad = line.replace('"authentication":', f'"note":{value},"authentication":', 1)
        _refused(
            "invalidDid",
            "a DID log line holds text that is not valid Unicode",
            did,
            one(bad),
            entry=1,
        )
    key = line.replace('"authentication":', '"\\ud800":1,"authentication":', 1)
    _refused(
        "invalidDid", "a DID log line holds text that is not valid Unicode", did, one(key), entry=1
    )
    number_text = (
        "a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"
    )
    for value in (
        "9007199254740992",
        "-9007199254740992",
        "1e16",
        "1e400",
        "123456789012345678901234567890",
    ):
        bad = line.replace('"authentication":', f'"n":{value},"authentication":', 1)
        _refused("invalidDid", number_text, did, one(bad), entry=1)
    for value in ("NaN", "Infinity", "-Infinity", "01", "1.", "+1", "'x'"):
        bad = line.replace('"authentication":', f'"n":{value},"authentication":', 1)
        _refused("invalidDid", "a DID log line is not valid JSON", did, one(bad), entry=1)
    _refused("invalidDid", "a DID log line is not valid JSON", did, one(line[:-2] + "}"), entry=1)
    _refused("invalidDid", "a DID log line is not valid JSON", did, one(line + " {}"), entry=1)


def test_nesting_is_limited_to_64_levels_counted_on_the_raw_line():
    template = gen.TEMPLATE
    inner = json.loads("[" * 62 + "]" * 62)
    ok = gen.Log().create(
        [1], at(0), gen.genesis([1]), gen.document(template, extra={"deep": inner})
    )
    assert _ok(ok.did, ok.bytes()).version_number == 1
    deeper = ok.lines()[0].replace('"deep":', '"deep":[', 1).replace("]]]", "]]]]", 1)
    _refused(
        "invalidDid",
        "a DID log line is nested too deeply",
        ok.did,
        (deeper + "\n").encode(),
        entry=1,
    )
    # Brackets inside strings are not nesting.
    text = gen.Log().create(
        [1], at(0), gen.genesis([1]), gen.document(template, extra={"t": "[" * 500})
    )
    assert _ok(text.did, text.bytes()).version_number == 1


def test_entry_shape_refusals():
    log = gen.basic()
    did = log.did
    entry = log.entries[0]

    def with_change(change):
        changed = copy.deepcopy(entry)
        change(changed)
        return _serialize([changed])

    _refused(
        "invalidDid",
        "a DID log entry has a member did:webvh does not define",
        did,
        with_change(lambda e: e.__setitem__("@context", [])),
        entry=1,
    )
    _refused(
        "invalidDid",
        "a DID log entry is missing a member",
        did,
        with_change(lambda e: e.pop("parameters")),
        entry=1,
    )
    for member, value in (
        ("versionId", 1),
        ("versionTime", None),
        ("parameters", []),
        ("state", "x"),
    ):
        _refused(
            "invalidDid",
            "a DID log entry member has the wrong type",
            did,
            with_change(lambda e, m=member, v=value: e.__setitem__(m, v)),
            entry=1,
        )
    for value in ({}, [], "x", None):
        _refused(
            "invalidDid",
            "a DID log entry's proof is not a non-empty list",
            did,
            with_change(lambda e, v=value: e.__setitem__("proof", v)),
            entry=1,
        )
    _refused(
        "invalidDid",
        "a DID log entry's proof is not a JSON object",
        did,
        with_change(lambda e: e.__setitem__("proof", [e["proof"][0], 1])),
        entry=1,
    )


def test_every_line_is_read_before_any_entry_is_verified():
    log = gen.multi()
    lines = log.lines()
    broken_first = copy.deepcopy(log.entries[0])
    broken_first["state"]["service"] = []  # the SCID no longer matches
    text = (
        json.dumps(broken_first, separators=(",", ":"))
        + "\n"
        + lines[1]
        + "\n"
        + lines[2][:-1]
        + "\n"
    )
    _refused("invalidDid", "a DID log line is not one JSON object", log.did, text.encode(), entry=3)


# =============================================================================
# Limits
# =============================================================================


def test_the_default_byte_limit_is_one_mebibyte_and_checked_first():
    log = gen.basic()
    _refused(
        "tooLarge", "the DID log is larger than the limit", log.did, b"\xff" * (1024 * 1024 + 1)
    )
    assert len(b"\xff" * (1024 * 1024)) == WebvhLimits().max_bytes
    _refused("invalidDid", "the DID log is not UTF-8 text", log.did, b"\xff" * (1024 * 1024))


def test_the_byte_limit_may_be_raised_to_five_mebibytes():
    log = gen.basic()
    big = WebvhLimits(max_bytes=5 * 1024 * 1024)
    assert _ok(log.did, log.bytes(), limits=big).version_number == 1
    with pytest.raises(ValueError, match="5 MiB"):
        WebvhLimits(max_bytes=5 * 1024 * 1024 + 1)


@pytest.mark.parametrize(
    "field",
    [
        "max_bytes",
        "max_entries",
        "max_line_bytes",
        "max_proofs",
        "max_update_keys",
        "max_next_key_hashes",
    ],
)
@pytest.mark.parametrize("value", [0, -1, True, 1.0, "4", None])
def test_limits_must_be_positive_whole_numbers(field, value):
    with pytest.raises(ValueError):
        WebvhLimits(**{field: value})


def test_limits_must_be_a_limits_object():
    log = gen.basic()
    with pytest.raises(TypeError):
        _ok(log.did, log.bytes(), limits={"max_bytes": 10})


def test_entries_are_counted_before_any_line_is_read():
    did = gen.basic().did
    _refused("tooLarge", "the DID log has more entries than the limit", did, b"{}\n" * 1001)
    # 1000 lines pass the count and fail on the first line instead.
    _refused("invalidDid", "a DID log entry is missing a member", did, b"{}\n" * 1000, entry=1)


def test_a_line_may_be_128_kib():
    did = gen.basic().did
    line = b"{" + b" " * (128 * 1024 - 2) + b"}\n"
    _refused("invalidDid", "a DID log entry is missing a member", did, line, entry=1)
    longer = b"{" + b" " * (128 * 1024 - 1) + b"}\n"
    _refused("tooLarge", "a DID log line is longer than the limit", did, longer, entry=1)


def test_at_most_four_proofs_each_by_an_authorized_key():
    log = gen.Log().create([1, 2, 3, 4], at(0), gen.genesis([1, 2, 3, 4]))
    assert _ok(log.did, log.bytes()).version_number == 1
    log = gen.Log().create([1, 2, 3, 4, 5], at(0), gen.genesis([1, 2, 3, 4, 5]))
    _refused(
        "tooLarge", "a DID log entry has more proofs than the limit", log.did, log.bytes(), entry=1
    )
    two = gen.Log().create([1, 2], at(0), gen.genesis([1, 2]))
    _refused(
        "tooLarge",
        "a DID log entry has more proofs than the limit",
        two.did,
        two.bytes(),
        entry=1,
        limits=WebvhLimits(max_proofs=1),
    )


def test_at_most_32_update_keys_and_32_next_key_hashes():
    keys = list(range(1, 34))
    log = gen.Log().create([1], at(0), gen.genesis(keys))
    _refused("tooLarge", "updateKeys holds more keys than the limit", log.did, log.bytes(), entry=1)
    hashes = [gen.key_hash(s) for s in range(2, 35)]
    log = gen.Log().create([1], at(0), gen.genesis([1], nextKeyHashes=hashes))
    _refused(
        "tooLarge", "nextKeyHashes holds more hashes than the limit", log.did, log.bytes(), entry=1
    )


@pytest.mark.parametrize(
    "field, most",
    [
        ("max_entries", 1000),
        ("max_proofs", 4),
        ("max_update_keys", 32),
        ("max_next_key_hashes", 32),
    ],
)
def test_the_count_limits_may_be_lowered_but_never_raised(field, most):
    assert getattr(WebvhLimits(**{field: most}), field) == most
    assert getattr(WebvhLimits(**{field: 1}), field) == 1
    with pytest.raises(ValueError, match=f"{field} may be at most {most}"):
        WebvhLimits(**{field: most + 1})
    assert getattr(WebvhLimits(), field) == most


# =============================================================================
# versionId and versionTime
# =============================================================================


def test_version_numbers_are_canonical_and_consecutive():
    log = gen.basic()
    log.update([1], at(1), {})
    did = log.did
    entry_hash = log.entries[1]["versionId"].split("-", 1)[1]
    for bad, text in (
        ("02-" + entry_hash, "a versionId number must be written without leading zeros"),
        ("+2-" + entry_hash, "a versionId number must be written without leading zeros"),
        ("٢-" + entry_hash, "a versionId number must be written without leading zeros"),
        ("2--" + entry_hash, "a versionId must be its number, one dash and the entry hash"),
        ("2" + entry_hash, "a versionId must be its number, one dash and the entry hash"),
        ("3-" + entry_hash, "the versionId numbers must run 1, 2, 3 and so on"),
        ("1-" + entry_hash, "the versionId numbers must run 1, 2, 3 and so on"),
        ("2000000000-" + entry_hash, "the versionId numbers must run 1, 2, 3 and so on"),
        ("2-" + entry_hash[:-1], "the entry hash is not a SHA-256 multihash"),
        ("2-1" + entry_hash, "the entry hash is not a SHA-256 multihash"),
        ("2-z" + entry_hash[1:], "the entry hash is not a SHA-256 multihash"),
    ):
        entries = copy.deepcopy(log.entries)
        entries[1]["versionId"] = bad
        _refused("invalidDid", text, did, _serialize(entries), entry=2)


def test_an_entry_hash_of_another_algorithm_is_refused():
    log = gen.basic()

    def sha512_hash(entry):
        digest = hashlib.sha512(jcs.canonicalize(entry)).digest()
        entry["versionId"] = "1-" + multikey._b58encode(b"\x13\x40" + digest)

    log = gen.Log().create([1], at(0), gen.genesis([1]), before_sign=sha512_hash)
    _refused(
        "invalidDid", "the entry hash is not a SHA-256 multihash", log.did, log.bytes(), entry=1
    )


@pytest.mark.parametrize(
    "value, text",
    [
        ("2026-01-02T00:00:00", "a versionTime is not a valid time"),
        ("2026-01-02 00:00:00Z", "a versionTime is not a valid time"),
        ("2026-01-02T00:00:00z", "a versionTime is not a valid time"),
        ("2026-01-02T00:00:60Z", "a versionTime is not a valid time"),
        ("2026-01-02T00:00:00Z\n", "a versionTime is not a valid time"),
        ("2026-01-02T01:00:00+01:00", "a versionTime must be in UTC (Z or +00:00)"),
        ("2026-01-02T00:00:00-00:00", "a versionTime must be in UTC (Z or +00:00)"),
        ("2026-01-01T00:00:00Z", "each versionTime must be later than the one before"),
        ("2026-01-01T00:00:00+00:00", "each versionTime must be later than the one before"),
        ("2025-12-31T23:59:59.999999999Z", "each versionTime must be later than the one before"),
        ("2026-11-30T00:05:01Z", "a versionTime is more than five minutes in the future"),
        ("2026-11-30T00:05:00.000000001Z", "a versionTime is more than five minutes in the future"),
    ],
)
def test_version_time_rules(value, text):
    log = gen.basic()
    log.update([1], value, {})
    _refused("invalidDid", text, log.did, log.bytes(), entry=2)


def test_version_times_compare_at_full_precision():
    log = gen.Log().create([1], "2026-01-01T00:00:00.000000001Z", gen.genesis([1]))
    log.update([1], "2026-01-01T00:00:00.000000002Z", {})
    log.update([1], "2026-11-30T00:05:00Z", {})
    assert _ok(log.did, log.bytes()).version_number == 3


def test_the_first_entry_may_not_be_in_the_future_either():
    log = gen.Log().create([1], "2026-11-30T00:05:01Z", gen.genesis([1]))
    _refused(
        "invalidDid",
        "a versionTime is more than five minutes in the future",
        log.did,
        log.bytes(),
        entry=1,
    )


# =============================================================================
# Parameters
# =============================================================================


def test_unknown_and_null_parameters_are_refused_before_the_rest():
    log = gen.basic()
    log.update([1], at(1), {"colour": None, "ttl": None})
    _refused(
        "invalidDid",
        "the parameters hold a member did:webvh v1.0 does not define",
        log.did,
        log.bytes(),
        entry=2,
    )
    for name in (
        "updateKeys",
        "nextKeyHashes",
        "witness",
        "watchers",
        "portable",
        "deactivated",
        "ttl",
        "method",
    ):
        log = gen.basic()
        log.update([1], at(1), {name: None})
        _refused("invalidDid", "a did:webvh parameter is null", log.did, log.bytes(), entry=2)


def test_the_first_entry_must_set_method_scid_and_update_keys():
    for missing in ("method", "scid", "updateKeys"):
        params = gen.genesis([1])
        del params[missing]
        log = gen.Log().create([1], at(0), params)
        _refused(
            "invalidDid", f"the first entry does not set {missing}", log.did, log.bytes(), entry=1
        )


@pytest.mark.parametrize(
    "value, code, text",
    [
        ("did:webvh:0.5", "unsupported", "only did:webvh:1.0 logs are supported"),
        ("did:webvh:2.0", "unsupported", "only did:webvh:1.0 logs are supported"),
        ("did:webvh:99.0", "unsupported", "only did:webvh:1.0 logs are supported"),
        ("did:webvh:1.0-rc1", "invalidDid", "method is not a did:webvh method version"),
        ("did:webvh:01.0", "invalidDid", "method is not a did:webvh method version"),
        ("did:webvh:1", "invalidDid", "method is not a did:webvh method version"),
        ("didwebvh:1.0", "invalidDid", "method is not a did:webvh method version"),
        ("DID:WEBVH:1.0", "invalidDid", "method is not a did:webvh method version"),
        (1.0, "invalidDid", "method is not a did:webvh method version"),
    ],
)
def test_only_method_1_0_is_accepted(value, code, text):
    log = gen.Log().create([1], at(0), gen.genesis([1], method=value))
    _refused(code, text, log.did, log.bytes(), entry=1)


def test_a_later_entry_may_repeat_method_but_not_lower_or_raise_it():
    log = gen.basic()
    log.update([1], at(1), {"method": "did:webvh:1.0"})
    assert _ok(log.did, log.bytes()).version_number == 2
    for value, code, text in (
        ("did:webvh:0.5", "invalidDid", "a did:webvh log cannot move to a lower method version"),
        ("did:webvh:0.9", "invalidDid", "a did:webvh log cannot move to a lower method version"),
        ("did:webvh:1.1", "unsupported", "only did:webvh:1.0 logs are supported"),
    ):
        log = gen.basic()
        log.update([1], at(1), {"method": value})
        _refused(code, text, log.did, log.bytes(), entry=2)


def test_scid_and_portable_true_belong_to_the_first_entry_only():
    log = gen.basic()
    log.update([1], at(1), {"scid": log.scid})
    _refused("invalidDid", "only the first entry may set scid", log.did, log.bytes(), entry=2)
    log = gen.basic(portable=True)
    log.update([1], at(1), {"portable": True})
    _refused(
        "invalidDid", "only the first entry may set portable to true", log.did, log.bytes(), entry=2
    )
    log = gen.basic(portable=True)
    log.update([1], at(1), {"portable": False})
    result = _ok(log.did, log.bytes())
    assert result.metadata["portable"] is False
    assert _ok(log.did, log.bytes(), version_number=1).metadata["portable"] is False


def test_a_scid_that_is_not_a_scid_is_refused_before_any_replacement():
    for value in ("", "x", 7, gen.S + "1"):
        log = gen.Log().create([1], at(0), gen.genesis([1], scid=value))
        _refused("invalidDid", "scid is not 46 base58btc characters", log.did, log.bytes(), entry=1)


@pytest.mark.parametrize(
    "keys, text",
    [
        ("z6Mk", "updateKeys must be a list of Multikey strings"),
        ([1], "updateKeys must be a list of Multikey strings"),
        (["z6Mk"], "an updateKeys entry is not an Ed25519 Multikey"),
        (["did:key:" + gen.mk(1)], "an updateKeys entry is not an Ed25519 Multikey"),
        (["z" + gen.mk(1)], "an updateKeys entry is not an Ed25519 Multikey"),
    ],
)
def test_update_keys_are_strict_ed25519_multikeys(keys, text):
    log = gen.Log().create([1], at(0), gen.genesis([1], updateKeys=keys))
    _refused("invalidDid", text, log.did, log.bytes(), entry=1)


def test_mldsa44_and_weak_update_keys_are_refused():
    from vouch.crypto.ed25519_check import small_order_encodings

    weak = multikey._b58encode(multikey.ED25519_PUB_PREFIX + sorted(small_order_encodings())[0])
    for key in (gen.mldsa44_multikey(), "z" + weak):
        log = gen.Log().create([1], at(0), gen.genesis([1], updateKeys=[gen.mk(1), key]))
        _refused(
            "invalidDid",
            "an updateKeys entry is not an Ed25519 Multikey",
            log.did,
            log.bytes(),
            entry=1,
        )


def test_parameter_values_are_checked():
    cases = [
        ({"updateKeys": [mk(1), mk(1)]}, "updateKeys lists a key twice"),
        ({"nextKeyHashes": "h"}, "nextKeyHashes must be a list of strings"),
        ({"nextKeyHashes": ["h", "h"]}, "nextKeyHashes lists a hash twice"),
        ({"witness": []}, "witness must be a JSON object"),
        ({"watchers": [1]}, "watchers must be a list of strings"),
        ({"watchers": ["https://w/", "https://w/"]}, "watchers lists a URL twice"),
        ({"portable": 1}, "portable must be true or false"),
        ({"deactivated": 0}, "deactivated must be true or false"),
        ({"ttl": -1}, "ttl must be a whole number of seconds from 0 to 2^31"),
        ({"ttl": 2**31 + 1}, "ttl must be a whole number of seconds from 0 to 2^31"),
        ({"ttl": 0.5}, "ttl must be a whole number of seconds from 0 to 2^31"),
        ({"ttl": "60"}, "ttl must be a whole number of seconds from 0 to 2^31"),
        ({"ttl": False}, "ttl must be a whole number of seconds from 0 to 2^31"),
    ]
    for extra, text in cases:
        log = gen.Log().create([1], at(0), gen.genesis([1], **extra))
        _refused("invalidDid", text, log.did, log.bytes(), entry=1)


def test_ttl_is_reported_as_text_and_any_whole_number_form_counts():
    for value, shown in ((0, "0"), (60.0, "60"), (2**31, "2147483648")):
        log = gen.basic(ttl=value)
        assert _ok(log.did, log.bytes()).metadata["ttl"] == shown


def test_witnesses_are_unsupported_even_when_malformed():
    for witness in (
        {"threshold": 1, "witnesses": [{"id": "did:key:" + mk(10)}]},
        {"threshold": 0, "witnesses": []},
        {"anything": True},
    ):
        log = gen.Log().create([1], at(0), gen.genesis([1], witness=witness))
        _refused(
            "unsupported", "did:webvh witnesses are not supported", log.did, log.bytes(), entry=1
        )
    log = gen.basic()
    log.update(
        [1], at(1), {"witness": {"threshold": 1, "witnesses": [{"id": "did:key:" + mk(10)}]}}
    )
    _refused("unsupported", "did:webvh witnesses are not supported", log.did, log.bytes(), entry=2)


def test_watchers_are_reported_and_never_contacted(monkeypatch):
    def no_fetch(*args, **kwargs):
        raise AssertionError("nothing may be fetched")

    monkeypatch.setattr(ssrf, "_fetch", no_fetch)
    log = gen.basic(watchers=["https://watcher.example.org/"])
    log.update([1], at(1), {"watchers": ["https://other.example.org/"]})
    assert _ok(log.did, log.bytes()).metadata["watchers"] == ["https://other.example.org/"]


# =============================================================================
# Authorized keys, rotation and pre-rotation
# =============================================================================


def test_a_rotation_is_signed_by_the_keys_before_it():
    log = gen.basic()
    log.update([1], at(1), {"updateKeys": [mk(2)]})
    log.update([2], at(2), {})
    assert _ok(log.did, log.bytes()).version_number == 3

    signed_by_new = gen.basic()
    signed_by_new.update([2], at(1), {"updateKeys": [mk(2)]})
    _refused(
        "invalidDid",
        "a log entry proof is not made by an authorized update key",
        signed_by_new.did,
        signed_by_new.bytes(),
        entry=2,
    )

    old_key_after = gen.basic()
    old_key_after.update([1], at(1), {"updateKeys": [mk(2)]})
    old_key_after.update([1], at(2), {})
    _refused(
        "invalidDid",
        "a log entry proof is not made by an authorized update key",
        old_key_after.did,
        old_key_after.bytes(),
        entry=3,
    )


def test_an_update_key_in_the_state_is_not_needed_and_not_used():
    log = gen.basic()
    assert log.entries[0]["parameters"]["updateKeys"] == [mk(1)]
    assert mk(1) not in json.dumps(log.entries[0]["state"])
    assert _ok(log.did, log.bytes()).version_number == 1


def test_pre_rotation_signs_each_entry_with_its_own_committed_keys():
    log = gen.pre_rotated()
    assert _ok(log.did, log.bytes()).version_number == 3


def test_pre_rotation_refusals():
    def start():
        return gen.Log().create([1], at(0), gen.genesis([1], nextKeyHashes=[gen.key_hash(2)]))

    log = start().update([1], at(1), {"nextKeyHashes": [gen.key_hash(3)]})
    _refused(
        "invalidDid",
        "under pre-rotation every entry must set updateKeys",
        log.did,
        log.bytes(),
        entry=2,
    )
    log = start().update([1], at(1), {"updateKeys": [mk(1)], "nextKeyHashes": [gen.key_hash(3)]})
    _refused(
        "invalidDid",
        "an updateKeys key is not committed in the previous nextKeyHashes",
        log.did,
        log.bytes(),
        entry=2,
    )
    log = start().update([2], at(1), {"updateKeys": [mk(2), mk(1)], "nextKeyHashes": []})
    _refused(
        "invalidDid",
        "an updateKeys key is not committed in the previous nextKeyHashes",
        log.did,
        log.bytes(),
        entry=2,
    )
    log = start().update([2], at(1), {"updateKeys": [mk(2)]})
    _refused(
        "invalidDid",
        "under pre-rotation every entry must set nextKeyHashes",
        log.did,
        log.bytes(),
        entry=2,
    )
    log = start().update([1], at(1), {"updateKeys": [mk(2)], "nextKeyHashes": [gen.key_hash(3)]})
    _refused(
        "invalidDid",
        "a log entry proof is not made by an authorized update key",
        log.did,
        log.bytes(),
        entry=2,
    )


def test_a_key_committed_two_entries_back_does_not_count():
    log = gen.Log().create(
        [1], at(0), gen.genesis([1], nextKeyHashes=[gen.key_hash(2), gen.key_hash(3)])
    )
    log.update([2], at(1), {"updateKeys": [mk(2)], "nextKeyHashes": [gen.key_hash(4)]})
    log.update([3], at(2), {"updateKeys": [mk(3)], "nextKeyHashes": [gen.key_hash(5)]})
    _refused(
        "invalidDid",
        "an updateKeys key is not committed in the previous nextKeyHashes",
        log.did,
        log.bytes(),
        entry=3,
    )


def test_pre_rotation_can_be_switched_on_and_off_and_extra_hashes_are_ignored():
    log = gen.basic()
    log.update([1], at(1), {"nextKeyHashes": [gen.key_hash(2), "not a key hash at all"]})
    log.update([2], at(2), {"updateKeys": [mk(2)], "nextKeyHashes": []})
    log.update([2], at(3), {})
    log.update([2], at(4), {"updateKeys": [mk(3)]})
    log.update([3], at(5), {})
    assert _ok(log.did, log.bytes()).version_number == 6


def test_the_hash_of_every_key_is_checked_with_the_utf8_multikey_text():
    expected = multikey._b58encode(b"\x12\x20" + hashlib.sha256(mk(2).encode("utf-8")).digest())
    assert did_webvh._key_hash(mk(2)) == expected == gen.key_hash(2)


# =============================================================================
# SCID, entry hash, chaining
# =============================================================================


def test_scid_refusals():
    def changed(entry):
        entry["state"]["service"] = []

    log = gen.Log().create([1], at(0), gen.genesis([1]), before_hash=changed)
    _refused(
        "invalidDid", "the SCID is not the hash of the first entry", log.did, log.bytes(), entry=1
    )

    def placeholder(entry):
        entry["parameters"]["watchers"] = ["https://w.example.org/{SCID}"]

    log = gen.Log().create([1], at(0), gen.genesis([1]), before_hash=placeholder)
    _refused(
        "invalidDid", "the first entry holds the literal {SCID}", log.did, log.bytes(), entry=1
    )

    log = gen.Log().create(
        [1], at(0), gen.genesis([1]), gen.document(gen.TEMPLATE, extra={"{SCID}": 1})
    )
    _refused(
        "invalidDid",
        "the first entry uses the SCID in a member name",
        log.did,
        log.bytes(),
        entry=1,
    )


def test_the_scid_is_replaced_in_escaped_spellings_too():
    log = gen.basic()
    line = log.lines()[0]
    escaped = line.replace(log.did, log.did.replace("Qm", "Q\\u006d", 1), 1)
    assert escaped != line
    assert _ok(log.did, (escaped + "\n").encode()).version_number == 1


def test_a_later_entry_may_hold_the_literal_placeholder():
    log = gen.basic()
    state = copy.deepcopy(log.entries[0]["state"])
    state["note"] = "{SCID}"
    log.update([1], at(1), {}, state)
    assert _ok(log.did, log.bytes()).document.raw["note"] == "{SCID}"


def test_entry_hashes_chain_every_entry_to_the_one_before():
    log = gen.multi()
    entries = copy.deepcopy(log.entries)
    entries[1], entries[2] = entries[2], entries[1]
    _refused(
        "invalidDid",
        "the versionId numbers must run 1, 2, 3 and so on",
        log.did,
        _serialize(entries),
        entry=2,
    )
    spliced = gen.multi()
    other = gen.basic("example.org")
    other.update([1], at(1), {})
    entries = copy.deepcopy(spliced.entries)
    entries[1] = copy.deepcopy(other.entries[1])
    _refused(
        "invalidDid",
        "the entry hash does not match the entry",
        spliced.did,
        _serialize(entries),
        entry=2,
    )


def test_logs_chained_to_the_placeholder_are_refused():
    log = gen.Log().create([1], at(0), gen.genesis([1]), predecessor="{SCID}")
    _refused("invalidDid", "the entry hash does not match the entry", log.did, log.bytes(), entry=1)
    log = gen.basic()
    log.update([1], at(1), {}, predecessor="{SCID}")
    log.update([1], at(2), {}, predecessor="{SCID}")
    _refused("invalidDid", "the entry hash does not match the entry", log.did, log.bytes(), entry=2)


# =============================================================================
# Proofs
# =============================================================================


def _proof_log(**fields):
    return gen.Log().create(
        [1], at(0), gen.genesis([1]), proofs=lambda e: [gen.make_proof(e, 1, **fields)]
    )


@pytest.mark.parametrize(
    "fields, text",
    [
        ({"cryptosuite": "eddsa-rdfc-2022"}, "a log entry proof must use eddsa-jcs-2022"),
        ({"cryptosuite": "mldsa44-jcs-2024"}, "a log entry proof must use eddsa-jcs-2022"),
        ({"cryptosuite": "EDDSA-JCS-2022"}, "a log entry proof must use eddsa-jcs-2022"),
        ({"cryptosuite": None}, "a log entry proof is missing a member"),
        ({"type": "Ed25519Signature2020"}, "a log entry proof is not a DataIntegrityProof"),
        (
            {"proofPurpose": "authentication"},
            "a log entry proof's proofPurpose must be assertionMethod",
        ),
        ({"proofPurpose": None}, "a log entry proof is missing a member"),
        ({"challenge": "x"}, "a log entry proof has a member it may not have"),
        ({"id": "urn:x"}, "a log entry proof has a member it may not have"),
        ({"created": "2026-01-01"}, "a log entry proof's created is not a valid time"),
        (
            {"vm": f"did:key:{gen.mk(1)}#{gen.mk(2)}"},
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
        ),
        (
            {"vm": f"did:key:{gen.mk(1)}"},
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
        ),
        (
            {"vm": f"did:key:{gen.mk(1)}#"},
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
        ),
        (
            {"vm": f"did:key:{gen.mk(1)}#{gen.mk(1)}#x"},
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
        ),
        ({"vm": gen.mk(1)}, "a log entry proof's verificationMethod must be did:key:<key>#<key>"),
        ({"vm": "did:key:z6Mk#z6Mk"}, "a log entry proof's key is not an Ed25519 Multikey"),
        (
            {"vm": "did:key:" + gen.mldsa44_multikey() + "#" + gen.mldsa44_multikey()},
            "a log entry proof's key is not an Ed25519 Multikey",
        ),
        (
            {"vm": gen.did_key_vm(2), "sign_with": 2},
            "a log entry proof is not made by an authorized update key",
        ),
        ({"sign_with": 2}, "a log entry proof does not verify"),
    ],
)
def test_proof_refusals(fields, text):
    log = _proof_log(**fields)
    _refused("invalidDid", text, log.did, log.bytes(), entry=1)


def test_a_proof_without_created_is_accepted():
    log = _proof_log(created=None)
    assert "created" not in log.entries[0]["proof"][0]
    assert _ok(log.did, log.bytes()).version_number == 1


def test_proof_values_are_strict_ed25519_signatures():
    from vouch.crypto.ed25519_check import L

    log = gen.basic()
    good = data_integrity.decode_proof_value(log.entries[0]["proof"][0]["proofValue"])
    s = int.from_bytes(good[32:], "little")
    malleable = good[:32] + (s + L).to_bytes(32, "little")
    for value in ("z" + multikey._b58encode(malleable), "u" + "A" * 86, "z111", 7):
        entries = copy.deepcopy(log.entries)
        entries[0]["proof"][0]["proofValue"] = value
        _refused(
            "invalidDid",
            "a log entry proof's proofValue is not an Ed25519 signature",
            log.did,
            _serialize(entries),
            entry=1,
        )


def test_the_older_signing_input_that_verify_proof_accepts_is_refused():
    """data_integrity.verify_proof still accepts the pre-alignment digest; a
    log proof must be over hash_data only."""
    log = gen.basic()
    body = {k: v for k, v in log.entries[0].items() if k != "proof"}
    unsigned = {k: v for k, v in log.entries[0]["proof"][0].items() if k != "proofValue"}
    signature = gen.private_key(1).sign(data_integrity.legacy_proof_digest(body, unsigned))
    legacy = dict(unsigned, proofValue="z" + multikey._b58encode(signature))
    entry = dict(body, proof=[legacy])
    public = gen.private_key(1).public_key()
    assert data_integrity.verify_proof(dict(body, proof=legacy), public) is True
    _refused(
        "invalidDid", "a log entry proof does not verify", log.did, _serialize([entry]), entry=1
    )


def test_every_proof_must_verify():
    log = gen.Log().create([1, 2], at(0), gen.genesis([1, 2]))
    assert _ok(log.did, log.bytes()).version_number == 1
    entries = copy.deepcopy(log.entries)
    entries[0]["proof"][1]["created"] = at(0, 5)
    _refused(
        "invalidDid", "a log entry proof does not verify", log.did, _serialize(entries), entry=1
    )


def test_a_proof_by_a_key_that_left_update_keys_is_refused():
    log = gen.Log().create([1, 2], at(0), gen.genesis([1, 2]))
    log.update([1], at(1), {"updateKeys": [mk(1)]})
    log.update([2], at(2), {})
    _refused(
        "invalidDid",
        "a log entry proof is not made by an authorized update key",
        log.did,
        log.bytes(),
        entry=3,
    )


# =============================================================================
# The state's id
# =============================================================================


def test_state_id_rules():
    def updated(change, portable=False):
        log = gen.basic(portable=True) if portable else gen.basic()
        state = copy.deepcopy(log.entries[0]["state"])
        change(state)
        log.update([1], at(1), {}, state)
        return log

    for change, text in (
        (lambda s: s.pop("id"), "the state has no id"),
        (lambda s: s.__setitem__("id", ["x"]), "the state has no id"),
        (
            lambda s: s.__setitem__("id", "did:web:example.com"),
            "the state id is not a bare did:webvh DID",
        ),
        (
            lambda s: s.__setitem__("id", s["id"] + "?versionId=1"),
            "the state id is not a bare did:webvh DID",
        ),
        (
            lambda s: s.__setitem__("id", s["id"].replace("example.com", "127.0.0.1")),
            "the state id is not a bare did:webvh DID",
        ),
        (
            lambda s: s.__setitem__("id", s["id"].replace(s["id"].split(":")[2], gen.S)),
            "the state id's SCID is not the DID's SCID",
        ),
        (
            lambda s: s.__setitem__("id", s["id"].replace("example.com", "example.org")),
            "the state id changed, but the DID is not portable",
        ),
    ):
        log = updated(change)
        _refused("invalidDid", text, log.did, log.bytes(), entry=2)
    moved = updated(
        lambda s: s.__setitem__("id", s["id"].replace("example.com", "example.org")), portable=True
    )
    _refused(
        "unsupported",
        "did:webvh DIDs that move (portability) are not supported",
        moved.did,
        moved.bytes(),
        entry=2,
    )


def test_the_did_must_be_some_entry_state_id_exactly():
    log = gen.basic()
    for did in (
        log.did.replace("example.com", "example.net"),
        log.did.replace("example.com", "EXAMPLE.COM"),
        log.did.replace("example.com", "ex%61mple.com"),
        log.did + ":path",
    ):
        _refused("invalidDid", "no entry's state id is the DID being resolved", did, log.bytes())
    other_scid = gen.basic("example.org").scid
    _refused(
        "invalidDid",
        "the log's scid is not the DID's SCID",
        log.did.replace(log.scid, other_scid),
        log.bytes(),
        entry=1,
    )


def test_a_log_for_a_did_url_is_refused_before_it_is_read():
    log = gen.basic()
    _refused(
        "unsupported",
        "did:webvh DID URLs (a path, query or fragment) are not supported",
        log.did + "#key-1",
        b"",
    )


# =============================================================================
# Deactivation, freezing, truncation and forks
# =============================================================================


def test_a_deactivated_did_has_no_document():
    log = gen.deactivated()
    _refused("deactivated", "the DID is deactivated", log.did, log.bytes())
    _refused("deactivated", "the DID is deactivated", log.did, log.bytes(), version_number=2)
    earlier = _ok(log.did, log.bytes(), version_number=1)
    assert earlier.document.raw == log.entries[0]["state"]
    assert earlier.metadata["deactivated"] is True
    assert earlier.metadata["versionId"] == log.entries[0]["versionId"]
    assert earlier.metadata["updated"] == at(1)


def test_deactivation_keeps_the_keys_and_still_has_no_document():
    log = gen.basic()
    log.update([1], at(1), {"deactivated": True})
    _refused("deactivated", "the DID is deactivated", log.did, log.bytes())


def test_nothing_may_follow_a_deactivation_or_an_emptied_update_keys():
    log = gen.deactivated()
    log.update([1], at(2), {"deactivated": False})
    _refused(
        "invalidDid",
        "the DID log has an entry after the DID was deactivated",
        log.did,
        log.bytes(),
        entry=3,
    )
    log = gen.basic()
    log.update([1], at(1), {"updateKeys": []})
    assert _ok(log.did, log.bytes()).version_number == 2
    log.update([1], at(2), {"updateKeys": [mk(1)]})
    _refused(
        "invalidDid",
        "the DID log has an entry after updateKeys was emptied",
        log.did,
        log.bytes(),
        entry=3,
    )


def test_emptied_update_keys_under_pre_rotation_still_hands_over_to_the_committed_key():
    log = gen.basic()
    log.update([1], at(1), {"updateKeys": [], "nextKeyHashes": [gen.key_hash(2)]})
    log.update([2], at(2), {"updateKeys": [mk(2)], "nextKeyHashes": []})
    assert _ok(log.did, log.bytes()).version_number == 3


def test_a_truncated_log_verifies_and_gives_the_older_state():
    log = gen.multi()
    result = _ok(log.did, log.truncated(2))
    assert result.version_number == 2 and result.latest_version_id == log.entries[1]["versionId"]


def test_a_version_seen_before_must_still_be_in_the_log():
    log = gen.multi()
    seen = log.entries[2]["versionId"]
    assert _ok(log.did, log.bytes(), seen_version_id=seen).version_number == 3
    assert (
        _ok(log.did, log.bytes(), seen_version_id=log.entries[0]["versionId"]).version_number == 3
    )
    _refused(
        "invalidDid",
        "the DID log is older than a version seen before",
        log.did,
        log.truncated(2),
        seen_version_id=seen,
    )
    fork = copy.deepcopy(log)
    fork.entries.pop()
    fork.update([1], at(2, 1), {})
    _refused(
        "invalidDid",
        "the DID log does not include a version seen before",
        fork.did,
        fork.bytes(),
        seen_version_id=seen,
    )
    with pytest.raises(ValueError, match="not a did:webvh versionId"):
        _ok(log.did, log.bytes(), seen_version_id="3")
    with pytest.raises(TypeError):
        _ok(log.did, log.bytes(), seen_version_id=3)


def test_a_bad_log_is_refused_whatever_the_query():
    log = gen.multi()
    entries = copy.deepcopy(log.entries)
    entries[2]["proof"][0]["created"] = at(2, 1)
    broken = _serialize(entries)
    _refused(
        "invalidDid",
        "a log entry proof does not verify",
        log.did,
        broken,
        entry=3,
        version_number=1,
    )


def test_the_version_record_keeps_the_highest_version():
    record = did_webvh.MemoryVersionRecord(max_dids=2)
    assert record.get("a") is None
    record.put("a", "2-x")
    record.put("a", "1-y")
    assert record.get("a") == "2-x"
    record.put("a", "3-z")
    record.put("b", "1-b")
    record.put("c", "1-c")
    assert record.get("a") is None and record.get("c") == "1-c"
    with pytest.raises(ValueError):
        record.put("a", "x")
    with pytest.raises(ValueError):
        did_webvh.MemoryVersionRecord(max_dids=0)


# =============================================================================
# Version queries
# =============================================================================


def test_version_queries():
    log = gen.multi()
    raw = log.bytes()
    ids = [e["versionId"] for e in log.entries]
    assert _ok(log.did, raw, version_id=ids[0]).version_number == 1
    assert _ok(log.did, raw, version_number=2).document.raw == log.entries[1]["state"]
    assert _ok(log.did, raw, version_time=at(0)).version_number == 1
    assert _ok(log.did, raw, version_time=at(1, -1)).version_number == 1
    assert _ok(log.did, raw, version_time=at(2)).version_number == 3
    assert _ok(log.did, raw, version_time=NOW).version_number == 3
    assert (
        _ok(
            log.did,
            raw,
            version_time=datetime(
                2026, 1, 2, 5, 30, tzinfo=timezone(timedelta(hours=5, minutes=30))
            ),
        ).version_number
        == 2
    )
    selected = _ok(log.did, raw, version_number=1)
    assert selected.metadata["versionId"] == ids[0] and selected.metadata["updated"] == at(2)
    assert selected.latest_version_id == ids[2]
    _refused("notFound", "no entry has that versionId", log.did, raw, version_id=ids[0][:-1])
    _refused("notFound", "no entry has that versionId", log.did, raw, version_id="1")
    _refused("notFound", "no entry has that version number", log.did, raw, version_number=0)
    _refused("notFound", "no entry has that version number", log.did, raw, version_number=-1)
    _refused("notFound", "no entry has that version number", log.did, raw, version_number=4)
    _refused("notFound", "the DID did not exist at that time", log.did, raw, version_time=at(0, -1))
    _refused(
        "invalidDid",
        "the versionTime query is not a valid time",
        log.did,
        raw,
        version_time="2026-01-01",
    )


def test_query_arguments_are_checked():
    log = gen.multi()
    raw = log.bytes()
    with pytest.raises(ValueError, match="at most one"):
        _ok(log.did, raw, version_number=1, version_id=log.entries[0]["versionId"])
    for bad in (
        {"version_number": True},
        {"version_number": "1"},
        {"version_id": 1},
        {"version_time": 5},
    ):
        with pytest.raises(TypeError):
            _ok(log.did, raw, **bad)
    with pytest.raises(ValueError, match="timezone-aware"):
        _ok(log.did, raw, version_time=datetime(2026, 1, 2))


# =============================================================================
# Fetching
# =============================================================================


def _serve(monkeypatch, body, seen=None):
    def fetch(url, **kwargs):
        if seen is not None:
            seen.append((url, kwargs))
        if isinstance(body, BaseException):
            raise body
        return body

    monkeypatch.setattr(ssrf, "_fetch", fetch)


def test_resolve_fetches_the_log_once_without_redirects(monkeypatch):
    log = gen.basic("example.com%3A8443:dids:issuer")
    seen = []
    _serve(monkeypatch, log.bytes(), seen)
    result = did_webvh.resolve_did_webvh_sync(log.did, timeout=7.0, now=NOW)
    assert result.document.id == log.did
    assert len(seen) == 1
    url, kwargs = seen[0]
    assert url == "https://example.com:8443/dids/issuer/did.jsonl"
    assert kwargs["max_redirects"] == 0
    assert kwargs["max_bytes"] == 1024 * 1024
    assert kwargs["deadline"] == 7.0
    assert kwargs["verify"] is True
    assert "text/jsonl" in kwargs["accept"]
    did_webvh.resolve_did_webvh_sync(log.did, now=NOW, limits=WebvhLimits(max_bytes=4096))
    assert seen[1][1]["max_bytes"] == 4096


def test_a_bad_did_is_refused_before_anything_is_fetched(monkeypatch):
    seen = []
    _serve(monkeypatch, b"", seen)
    for did in (
        f"did:webvh:{S}:127.0.0.1",
        f"did:webvh:{S}:localhost",
        f"did:webvh:{S}:example.com#x",
    ):
        with pytest.raises(DIDWebVHError):
            did_webvh.resolve_did_webvh_sync(did)
    assert seen == []


@pytest.mark.parametrize(
    "error, code, text",
    [
        (
            ssrf.FetchError("HTTP 404 from https://example.com/.well-known/did.jsonl"),
            "notFound",
            "the DID log was not found",
        ),
        (
            ssrf.FetchError("HTTP 410 from https://example.com/.well-known/did.jsonl"),
            "notFound",
            "the DID log was not found",
        ),
        (
            ssrf.FetchError("HTTP 500 from https://example.com/.well-known/did.jsonl"),
            "fetchFailed",
            "the DID log could not be fetched",
        ),
        (
            ssrf.FetchError("HTTP 302 from https://x: redirects are not followed"),
            "fetchFailed",
            "the DID log could not be fetched",
        ),
        (
            ssrf.FetchError("the document is larger than 1048576 bytes"),
            "tooLarge",
            "the DID log is larger than the limit",
        ),
        (
            ssrf.FetchError("took longer than 10 s fetching https://x"),
            "timeout",
            "fetching the DID log took too long",
        ),
        (
            ssrf.SSRFError("host example.com resolves to non-public address 10.0.0.1"),
            "fetchFailed",
            "the DID log host does not resolve to a public address",
        ),
        (
            ssrf.SSRFError("cannot resolve host: example.com"),
            "fetchFailed",
            "the DID log host does not resolve to a public address",
        ),
    ],
)
def test_fetch_failures_have_codes(monkeypatch, error, code, text):
    _serve(monkeypatch, error)
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(f"did:webvh:{S}:example.com")
    assert (caught.value.code, str(caught.value)) == (code, text)
    assert caught.value.__cause__ is error


def test_the_version_record_refuses_a_rollback(monkeypatch):
    log = gen.multi()
    record = did_webvh.MemoryVersionRecord()
    _serve(monkeypatch, log.bytes())
    did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=record)
    assert record.get(log.did) == log.entries[2]["versionId"]
    _serve(monkeypatch, log.truncated(2))
    with pytest.raises(DIDWebVHError, match="older than a version seen before"):
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=record)
    assert record.get(log.did) == log.entries[2]["versionId"]


def test_a_rollback_past_a_deactivation_is_refused(monkeypatch):
    """A log that ends in a deactivation is refused, but its last version is
    still recorded: the log from before the deactivation is refused after."""
    log = gen.deactivated()
    record = did_webvh.MemoryVersionRecord()
    _serve(monkeypatch, log.bytes())
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=record)
    assert caught.value.code == "deactivated"
    assert caught.value.latest_version_id == log.entries[-1]["versionId"]
    assert record.get(log.did) == log.entries[-1]["versionId"]
    _serve(monkeypatch, log.truncated(1))
    with pytest.raises(DIDWebVHError, match="older than a version seen before"):
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=record)
    # Other refusals carry no version.
    assert DIDWebVHError("notFound", "x").latest_version_id is None


def test_a_record_that_moved_on_meanwhile_is_not_moved_back(monkeypatch):
    """Two verifiers share a record: this one read version 1, the other put
    version 3 before this one finished with a version 2 log. Version 3 stays."""
    log = gen.multi()
    first, later = log.entries[0]["versionId"], log.entries[2]["versionId"]

    class Shared:
        def __init__(self):
            self.reads = 0
            self.puts = []

        def get(self, did):
            self.reads += 1
            return first if self.reads == 1 else later

        def put(self, did, version_id):
            self.puts.append(version_id)

    shared = Shared()
    _serve(monkeypatch, log.truncated(2))
    result = did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=shared)
    assert result.latest_version_id == log.entries[1]["versionId"]
    assert shared.puts == []


def test_resolve_has_one_deadline_for_fetching_and_verifying(monkeypatch):
    log = gen.basic()
    _serve(monkeypatch, log.bytes())
    clock = iter([0.0])
    monkeypatch.setattr(did_webvh.time, "monotonic", lambda: next(clock, 11.0))
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(log.did, timeout=10.0, now=NOW)
    assert (caught.value.code, str(caught.value)) == ("timeout", "resolving the DID took too long")


def test_the_deadline_is_checked_around_the_log_check(monkeypatch):
    """A long log cannot run past the deadline: the clock is read before the
    core checks the log and again once it answers, and a log whose check
    ended late is refused."""
    log = gen.multi()
    _serve(monkeypatch, log.bytes())
    # The start, then the check before verifying in time, the one after late.
    clock = iter([0.0, 1.0])
    monkeypatch.setattr(did_webvh.time, "monotonic", lambda: next(clock, 11.0))
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(log.did, timeout=10.0, now=NOW)
    assert (caught.value.code, str(caught.value)) == ("timeout", "resolving the DID took too long")
    # Offline verification has no deadline.
    assert _ok(log.did, log.bytes()).version_number == 3


def test_the_timeout_must_be_a_positive_number(monkeypatch):
    log = gen.basic()
    _serve(monkeypatch, log.bytes())
    for bad in (0, -1, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="timeout"):
            did_webvh.resolve_did_webvh_sync(log.did, timeout=bad, now=NOW)
    for bad in ("10", None, True):
        with pytest.raises(TypeError, match="timeout"):
            did_webvh.resolve_did_webvh_sync(log.did, timeout=bad, now=NOW)


def test_the_log_is_checked_in_the_core(monkeypatch):
    """Every hash and proof of the log is checked by the Rust core: Python
    canonicalizes no log entry while a log with four proofs verifies."""
    from vouch.crypto import jcs

    log = gen.Log().create([1, 2, 3, 4], at(0), gen.genesis([1, 2, 3, 4]))
    entry = log.entries[0]
    calls = []
    real = jcs.canonicalize

    def counting(value):
        if isinstance(value, dict) and value.get("state") is not None:
            calls.append(value.get("versionId"))
        return real(value)

    monkeypatch.setattr(jcs, "canonicalize", counting)
    assert _ok(log.did, log.bytes()).version_number == 1
    assert entry["versionId"].startswith("1-")
    assert calls == []


def test_async_resolve(monkeypatch):
    import concurrent.futures

    from vouch.did import web as did_web

    log = gen.basic()
    _serve(monkeypatch, log.bytes())
    # A pool of the test's own, so no worker thread outlives it.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    monkeypatch.setattr(did_web, "_fetch_pool", lambda: pool)
    try:
        result = asyncio.run(did_webvh.resolve_did_webvh(log.did, now=NOW))
    finally:
        pool.shutdown(wait=True)
    assert result.document.id == log.did


class _LocalServer:
    """Answers one request on a local port with fixed bytes."""

    def __init__(self, answer, drip=0.0):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.answer = answer
        self.drip = drip
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        import time as _time

        conn, _ = self.listener.accept()
        try:
            conn.recv(4096)
            if self.drip:
                for byte in self.answer:
                    conn.sendall(bytes([byte]))
                    _time.sleep(self.drip)
            else:
                conn.sendall(self.answer)
        except OSError:
            pass
        finally:
            conn.close()
            self.listener.close()


def _through_real_fetch(monkeypatch, server):
    """Run the real vouch.net.ssrf fetch against a local plain-HTTP server, so the
    codes are checked against the fetch's own error texts."""

    class Local(ssrf._StrictAnswers, http.client.HTTPConnection):
        def __init__(self, host, port, ip, timeout):
            super().__init__("127.0.0.1", server.port, timeout=timeout)

        def connect(self):
            super().connect()
            self._watch(self.sock)

    real = ssrf._fetch
    monkeypatch.setattr(
        ssrf,
        "_fetch",
        functools.partial(real, lookup=lambda url, timeout: ["127.0.0.1"], connection=Local),
    )


@pytest.mark.parametrize(
    "answer, code",
    [
        (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "notFound"),
        (
            b"HTTP/1.1 301 Moved\r\nLocation: https://example.org/\r\nContent-Length: 0\r\n\r\n",
            "fetchFailed",
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n", "tooLarge"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1388\r\n"
            + b"x" * 5000
            + b"\r\n0\r\n\r\n",
            "tooLarge",
        ),
        # A log must say where it ends.
        (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * 100, "fetchFailed"),
    ],
)
def test_the_real_fetch_errors_map_to_codes(monkeypatch, answer, code):
    _through_real_fetch(monkeypatch, _LocalServer(answer))
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(
            f"did:webvh:{S}:example.com", timeout=3.0, limits=WebvhLimits(max_bytes=4096)
        )
    assert caught.value.code == code


def test_a_slow_server_is_a_timeout(monkeypatch):
    _through_real_fetch(
        monkeypatch,
        _LocalServer(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"x" * 100, drip=0.05),
    )
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(f"did:webvh:{S}:example.com", timeout=0.5)
    assert caught.value.code == "timeout"


def test_the_real_fetch_returns_a_log_that_verifies(monkeypatch):
    log = gen.basic()
    body = log.bytes()
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/jsonl\r\nContent-Length: %d\r\n\r\n" % len(body)
    _through_real_fetch(monkeypatch, _LocalServer(head + body))
    assert did_webvh.resolve_did_webvh_sync(log.did, timeout=3.0, now=NOW).version_number == 1


# =============================================================================
# A fetcher of the caller's own
# =============================================================================


def _no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the built-in fetch ran")

    monkeypatch.setattr(ssrf, "_fetch", refuse)


def test_a_fetcher_hands_over_the_log(monkeypatch):
    _no_network(monkeypatch)
    log = gen.basic("example.com%3A8443:dids:issuer")
    asked = []

    def fetch(url):
        asked.append(url)
        return log.bytes()

    result = did_webvh.resolve_did_webvh_sync(log.did, now=NOW, fetch=fetch)
    assert result.document.id == log.did
    assert asked == ["https://example.com:8443/dids/issuer/did.jsonl"]
    # bytearray and memoryview are bytes too.
    for kind in (bytearray, memoryview):
        body = kind(log.bytes())
        assert did_webvh.resolve_did_webvh_sync(log.did, now=NOW, fetch=lambda url, b=body: b)


def test_a_fetcher_answer_is_held_to_the_byte_limit(monkeypatch):
    _no_network(monkeypatch)
    log = gen.basic()
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(
            log.did, now=NOW, fetch=lambda url: log.bytes(), limits=WebvhLimits(max_bytes=100)
        )
    assert (caught.value.code, str(caught.value)) == (
        "tooLarge",
        "the DID log is larger than the limit",
    )


def test_a_fetcher_answer_is_held_to_the_deadline(monkeypatch):
    _no_network(monkeypatch)
    log = gen.basic()
    clock = iter([0.0, 0.0])
    monkeypatch.setattr(did_webvh.time, "monotonic", lambda: next(clock, 11.0))
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(
            log.did, now=NOW, timeout=10.0, fetch=lambda url: log.bytes()
        )
    assert (caught.value.code, str(caught.value)) == (
        "timeout",
        "fetching the DID log took too long",
    )


def test_fetcher_failures_have_codes(monkeypatch):
    _no_network(monkeypatch)
    did = gen.basic().did
    gone = DIDWebVHError("notFound", "the DID log was not found")

    def not_found(url):
        raise gone

    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(did, now=NOW, fetch=not_found)
    assert caught.value is gone
    broken = OSError("connection reset")

    def failing(url):
        raise broken

    for fetch, cause in (
        (failing, broken),
        (lambda url: "text, not bytes", None),
        (lambda url: None, None),
    ):
        with pytest.raises(DIDWebVHError) as caught:
            did_webvh.resolve_did_webvh_sync(did, now=NOW, fetch=fetch)
        assert (caught.value.code, str(caught.value)) == (
            "fetchFailed",
            "the DID log could not be fetched",
        )
        assert caught.value.__cause__ is cause


def test_an_async_fetcher_belongs_to_the_async_resolver(monkeypatch):
    _no_network(monkeypatch)
    log = gen.basic()

    async def fetch(url):
        return log.bytes()

    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, fetch=fetch)
    assert caught.value.code == "fetchFailed"
    with pytest.raises(TypeError, match="fetch"):
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, fetch="https://example.com/")


def test_a_fetched_log_is_checked_as_fully_as_any_other(monkeypatch):
    _no_network(monkeypatch)
    log = gen.multi()
    record = did_webvh.MemoryVersionRecord()
    did_webvh.resolve_did_webvh_sync(log.did, now=NOW, record=record, fetch=lambda u: log.bytes())
    with pytest.raises(DIDWebVHError, match="older than a version seen before"):
        did_webvh.resolve_did_webvh_sync(
            log.did, now=NOW, record=record, fetch=lambda u: log.truncated(2)
        )
    other = gen.basic("example.org")
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.resolve_did_webvh_sync(log.did, now=NOW, fetch=lambda u: other.bytes())
    assert caught.value.code == "invalidDid"


def _in_own_pool(monkeypatch, coro):
    import concurrent.futures

    from vouch.did import web as did_web

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    monkeypatch.setattr(did_web, "_fetch_pool", lambda: pool)
    try:
        return asyncio.run(coro)
    finally:
        pool.shutdown(wait=True)


def test_the_async_resolver_takes_plain_and_async_fetchers(monkeypatch):
    _no_network(monkeypatch)
    log = gen.multi()
    record = did_webvh.MemoryVersionRecord()

    async def fetch(url):
        await asyncio.sleep(0)
        return log.bytes()

    result = _in_own_pool(
        monkeypatch, did_webvh.resolve_did_webvh(log.did, now=NOW, fetch=fetch, record=record)
    )
    assert result.version_number == 3
    assert record.get(log.did) == log.entries[2]["versionId"]
    with pytest.raises(DIDWebVHError, match="older than a version seen before"):
        _in_own_pool(
            monkeypatch,
            did_webvh.resolve_did_webvh(
                log.did, now=NOW, fetch=lambda url: log.truncated(1), record=record
            ),
        )


def test_the_async_resolver_stops_waiting_at_the_deadline(monkeypatch):
    _no_network(monkeypatch)
    log = gen.basic()

    async def slow(url):
        await asyncio.sleep(5)
        return log.bytes()

    async def failing(url):
        raise OSError("no route")

    with pytest.raises(DIDWebVHError) as caught:
        _in_own_pool(monkeypatch, did_webvh.resolve_did_webvh(log.did, timeout=0.2, fetch=slow))
    assert (caught.value.code, str(caught.value)) == (
        "timeout",
        "fetching the DID log took too long",
    )
    with pytest.raises(DIDWebVHError) as caught:
        _in_own_pool(monkeypatch, did_webvh.resolve_did_webvh(log.did, fetch=failing))
    assert caught.value.code == "fetchFailed"


# =============================================================================
# The record of the highest version seen
# =============================================================================


def test_the_record_forgets_the_did_used_least_recently():
    record = did_webvh.MemoryVersionRecord(max_dids=2)
    record.put("did:a", "1-x")
    record.put("did:b", "1-x")
    assert record.get("did:a") == "1-x"  # a is now the most recently used
    record.put("did:c", "1-x")
    assert (record.get("did:a"), record.get("did:b"), record.get("did:c")) == ("1-x", None, "1-x")


def test_a_pinned_did_is_never_forgotten():
    record = did_webvh.MemoryVersionRecord(max_dids=1)
    record.put("did:root", "2-x")
    record.pin("did:root")
    record.pin("did:later")
    for n in range(50):
        record.put(f"did:other{n}", "1-x")
    assert record.get("did:root") == "2-x"
    assert record.get("did:later") is None
    record.put("did:later", "3-x")
    record.put("did:later", "2-y")  # a lower version is ignored
    for n in range(50):
        record.put(f"did:more{n}", "1-x")
    assert record.get("did:later") == "3-x"
    assert record.get("did:more49") == "1-x" and record.get("did:more48") is None
    with pytest.raises(TypeError):
        record.pin(None)


def test_the_record_keeps_the_highest_version():
    record = did_webvh.MemoryVersionRecord()
    record.put("did:a", "3-x")
    record.put("did:a", "2-y")
    assert record.get("did:a") == "3-x"
    record.put("did:a", "4-z")
    assert record.get("did:a") == "4-z"
    with pytest.raises(ValueError):
        record.put("did:a", "not-a-version")


def test_the_default_record_is_large():
    assert did_webvh.MemoryVersionRecord()._max == 65536
    assert isinstance(did_webvh.DEFAULT_RECORD, did_webvh.MemoryVersionRecord)
    for bad in (0, -1, True, 1.5, "10"):
        with pytest.raises(ValueError):
            did_webvh.MemoryVersionRecord(max_dids=bad)


# =============================================================================
# Creating a DID
# =============================================================================

T0 = gen.T0


def _seed_key(seed=gen.ASSERTION_SEED):
    return gen.private_key(seed)


def test_create_log_makes_a_did_and_a_log_that_verifies():
    did, log = did_webvh.create_log(_seed_key(), "example.com", now=T0)
    assert did_webvh.parse_did_webvh(did).host == "example.com"
    assert log.endswith(b"\n") and log.count(b"\n") == 1
    entry = json.loads(log)
    scid = did_webvh.parse_did_webvh(did).scid
    assert list(entry) == ["versionId", "versionTime", "parameters", "state", "proof"]
    assert entry["versionTime"] == "2026-01-01T00:00:00Z"
    assert entry["parameters"] == {
        "method": "did:webvh:1.0",
        "scid": scid,
        "updateKeys": [mk(100)],
        "portable": False,
    }
    state = entry["state"]
    assert state["id"] == did
    assert state["verificationMethod"] == [
        {"id": did + "#key-1", "type": "Multikey", "controller": did, "publicKeyMultibase": mk(100)}
    ]
    assert state["assertionMethod"] == [did + "#key-1"]
    assert state["authentication"] == [did + "#key-1"]
    (proof,) = entry["proof"]
    assert proof["verificationMethod"] == gen.did_key_vm(100)
    assert proof["created"] == entry["versionTime"]
    result = verify_did_webvh_log(did, log, now=NOW)
    assert result.version_number == 1 and result.metadata["portable"] is False
    raw = result.document.assertion_key(did, did + "#key-1", "Ed25519")
    assert multikey.encode_ed25519_public(raw) == mk(100)


def test_create_log_matches_the_creation_steps_done_by_text_replacement():
    """The generator builds a log the way the spec describes it, replacing the
    {SCID} placeholder in the JSON text. Same key, time and domain: the same
    bytes."""
    built = gen.Log().create([100], at(0), gen.genesis([100], portable=False))
    did, log = did_webvh.create_log(_seed_key(), "example.com", now=T0)
    assert (did, log) == (built.did, built.bytes())


def test_create_log_is_the_same_for_every_form_of_the_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vouch import Signer
    from vouch.keys import KeyPair

    jwk_text = json.dumps(
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64_url(raw_public(100)),
            "d": base64_url((100).to_bytes(32, "big")),
        }
    )
    expected = did_webvh.create_log(_seed_key(), "example.com", now=T0)
    signer = Signer(private_key=jwk_text, did="did:web:ignored.example.com")
    backend = Signer.from_backend(
        did="did:key:" + mk(100), public_key=mk(100), sign=_seed_key().sign
    )
    keypair = KeyPair(private_key_jwk=jwk_text, public_key_jwk="{}")
    for key in (signer, backend, keypair, jwk_text):
        assert did_webvh.create_log(key, "example.com", now=T0) == expected
    other = did_webvh.create_log(Ed25519PrivateKey.generate(), "example.com", now=T0)
    assert other[0] != expected[0]


def base64_url(raw):
    import base64

    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def raw_public(seed):
    from vouch.crypto.ed25519_check import raw_public_key

    return raw_public_key(gen.private_key(seed).public_key())


def test_create_log_takes_a_port_and_a_path():
    for domain, path, url in (
        ("example.com:8443", None, "https://example.com:8443/.well-known/did.jsonl"),
        ("Example.COM", ["dids", "issuer"], "https://example.com/dids/issuer/did.jsonl"),
        ("example.com", "/dids/issuer/", "https://example.com/dids/issuer/did.jsonl"),
        ("example.com", "users/ana maria", "https://example.com/users/ana%20maria/did.jsonl"),
        ("example.com", ["a~b", "用户"], "https://example.com/a~b/%E7%94%A8%E6%88%B7/did.jsonl"),
        ("example.com", "", "https://example.com/.well-known/did.jsonl"),
    ):
        did, log = did_webvh.create_log(_seed_key(), domain, path, now=T0)
        assert did_webvh.did_webvh_to_url(did) == url
        assert verify_did_webvh_log(did, log, now=NOW).document.id == did
    did, _ = did_webvh.create_log(_seed_key(), "example.com:8443", ["dids"], now=T0)
    assert did.endswith(":example.com%3A8443:dids")


@pytest.mark.parametrize(
    "domain, path, code",
    [
        ("localhost", None, "invalidDid"),
        ("app.localhost", None, "invalidDid"),
        ("127.0.0.1", None, "invalidDid"),
        ("example", None, "invalidDid"),
        ("example.com:0", None, "invalidDid"),
        ("example.com:99999", None, "invalidDid"),
        ("https://example.com", None, "invalidDid"),
        ("example.com/dids", None, "invalidDid"),
        ("bücher.example.com", None, "invalidDid"),
        ("b%C3%BCcher.example.com", None, "unsupported"),
        ("", None, "invalidDid"),
        ("example.com", "a//b", "invalidDid"),
        ("example.com", ["..", "admin"], "invalidDid"),
        ("example.com", [" padded"], "invalidDid"),
    ],
)
def test_create_log_refuses_what_a_did_webvh_did_cannot_hold(domain, path, code):
    with pytest.raises(DIDWebVHError) as caught:
        did_webvh.create_log(_seed_key(), domain, path, now=T0)
    assert caught.value.code == code


def test_create_log_refuses_bad_arguments():
    for key in (None, 42, b"\x00" * 32, '{"kty": "OKP", "crv": "Ed25519"}', "not json"):
        with pytest.raises((TypeError, ValueError)):
            did_webvh.create_log(key, "example.com", now=T0)
    with pytest.raises(TypeError):
        did_webvh.create_log(_seed_key(), None)
    with pytest.raises(TypeError):
        did_webvh.create_log(_seed_key(), "example.com", [1])
    with pytest.raises(ValueError, match="timezone-aware"):
        did_webvh.create_log(_seed_key(), "example.com", now=datetime(2026, 1, 1))

    from vouch import Signer

    broken = Signer.from_backend(
        did="did:web:example.com", public_key=mk(100), sign=lambda data: b"short"
    )
    with pytest.raises(ValueError, match="no Ed25519 signature"):
        did_webvh.create_log(broken, "example.com", now=T0)


def test_create_log_uses_whole_seconds_of_the_current_time():
    before = datetime.now(timezone.utc).replace(microsecond=0)
    did, log = did_webvh.create_log(_seed_key(), "example.com")
    after = datetime.now(timezone.utc)
    moment = datetime.strptime(json.loads(log)["versionTime"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    assert before <= moment <= after
    stamped = datetime(2026, 3, 4, 5, 6, 7, 890000, tzinfo=timezone(timedelta(hours=5)))
    _, log = did_webvh.create_log(_seed_key(), "example.com", now=stamped)
    assert json.loads(log)["versionTime"] == "2026-03-04T00:06:07Z"


def test_create_log_writes_a_four_digit_year():
    """Year 1 is written 0001, as every port writes it, and the log verifies."""
    did, log = did_webvh.create_log(
        _seed_key(), "example.com", now=datetime(1, 1, 1, tzinfo=timezone.utc)
    )
    assert json.loads(log)["versionTime"] == "0001-01-01T00:00:00Z"
    assert did_webvh.verify_did_webvh_log(did, log).version_number == 1


@pytest.mark.parametrize("value", [2**53, 2**63, 10**30])
def test_a_limit_past_what_every_port_can_hold_is_refused(value):
    with pytest.raises(ValueError, match="positive whole number"):
        did_webvh.WebvhLimits(max_line_bytes=value)


def test_the_line_limit_may_be_raised_up_to_the_log_size():
    limits = did_webvh.WebvhLimits(max_line_bytes=did_webvh.HARD_MAX_BYTES)
    assert limits.max_line_bytes == did_webvh.HARD_MAX_BYTES
