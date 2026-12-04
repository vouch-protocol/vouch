"""Python runs the shared did:webvh vectors (test-vectors/did-webvh).

The same file is what the TypeScript, Go and Rust ports run: every DID must
split into the same parts and URL, every log must resolve to the same
document and metadata or fail with the same code, text and entry, and
creating a DID from the same key, domain, path and time must give the same
DID and log bytes.
"""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

from vouch.did import webvh as did_webvh
from vouch import timefmt

FOLDER = Path(__file__).resolve().parent.parent / "test-vectors" / "did-webvh"
VECTOR = json.loads((FOLDER / "vector.json").read_text(encoding="utf-8"))
LIMITS = {
    "maxBytes": "max_bytes",
    "maxEntries": "max_entries",
    "maxLineBytes": "max_line_bytes",
    "maxProofs": "max_proofs",
    "maxUpdateKeys": "max_update_keys",
    "maxNextKeyHashes": "max_next_key_hashes",
}


def test_vector_file_matches_generator():
    spec = importlib.util.spec_from_file_location("did_webvh_generate", FOLDER / "generate.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.render() == (FOLDER / "vector.json").read_text(encoding="utf-8")
    assert gen.example_log() == (FOLDER / "example.jsonl").read_bytes()


def test_the_defaults_are_the_module_defaults():
    limits = did_webvh.WebvhLimits()
    defaults = VECTOR["defaults"]
    for name, field in LIMITS.items():
        assert defaults[name] == getattr(limits, field)
    assert defaults["maxDepth"] == did_webvh.MAX_LOG_DEPTH
    assert defaults["maxFutureSeconds"] == did_webvh.MAX_FUTURE_SECONDS


def test_every_suite_log_is_used_and_unchanged():
    used = {c["source"] for c in VECTOR["logs"] if c["source"] != "vouch"}
    files = {p.name for p in (FOLDER / "suite").glob("*.jsonl")}
    assert len(used) == len(files) == 26
    for c in VECTOR["logs"]:
        if c["source"] == "vouch":
            continue
        name = c["source"].split(" vectors/", 1)[1][: -len("/did.jsonl")].replace("/", "--")
        assert (FOLDER / "suite" / (name + ".jsonl")).read_bytes() == c["log"].encode("utf-8")


@pytest.mark.parametrize("case", VECTOR["parse"], ids=lambda c: c["name"])
def test_parse_vector(case):
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(did_webvh.DIDWebVHError) as caught:
            did_webvh.parse_did_webvh(case["did"])
        assert {"code": caught.value.code, "text": str(caught.value)} == expected["error"]
        with pytest.raises(did_webvh.DIDWebVHError):
            did_webvh.did_webvh_to_url(case["did"])
        return
    parsed = did_webvh.parse_did_webvh(case["did"])
    assert parsed.did == case["did"]
    assert {
        "scid": parsed.scid,
        "host": parsed.host,
        "port": parsed.port,
        "path": list(parsed.path),
        "url": did_webvh.did_webvh_to_url(case["did"]),
    } == expected


@pytest.mark.parametrize("case", VECTOR["logs"], ids=lambda c: c["name"])
def test_log_vector(case):
    log = case["log"].encode("utf-8") if "log" in case else base64.b64decode(case["log_b64"])
    options = case["options"]
    limits = None
    if "limits" in options:
        limits = did_webvh.WebvhLimits(**{LIMITS[k]: v for k, v in options["limits"].items()})
    call = dict(
        now=timefmt.parse_protocol_time(case["now"]),
        version_id=options.get("versionId"),
        version_time=options.get("versionTime"),
        version_number=options.get("versionNumber"),
        seen_version_id=options.get("seenVersionId"),
        limits=limits,
    )
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(did_webvh.DIDWebVHError) as caught:
            did_webvh.verify_did_webvh_log(case["did"], log, **call)
        error = caught.value
        assert {"code": error.code, "text": str(error), "entry": error.entry} == expected["error"]
        assert error.code == case["intent"]
        return
    result = did_webvh.verify_did_webvh_log(case["did"], log, **call)
    assert case["intent"] == "ok"
    assert result.document.raw == expected["document"]
    assert result.document.id == case["did"]
    assert result.metadata == expected["metadata"]
    assert result.version_number == expected["versionNumber"]
    assert result.latest_version_id == expected["latestVersionId"]


@pytest.mark.parametrize("case", VECTOR["create"], ids=lambda c: c["name"])
def test_create_vector(case):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(case["seed"].to_bytes(32, "big"))
    did, log = did_webvh.create_log(
        key, case["domain"], case["path"], timefmt.parse_protocol_time(case["now"])
    )
    expected = case["expected"]
    assert did == expected["did"]
    assert log == expected["log"].encode("utf-8")
    assert did_webvh.did_webvh_to_url(did) == expected["url"]
    state = did_webvh.verify_did_webvh_log(did, log).document
    assert state.raw["assertionMethod"] == [did + "#key-1"]


def test_the_example_log_lists_an_assertion_key():
    example = VECTOR["create"][0]
    log = (FOLDER / "example.jsonl").read_bytes()
    assert log == example["expected"]["log"].encode("utf-8")
    did = example["expected"]["did"]
    result = did_webvh.verify_did_webvh_log(did, log)
    raw = result.document.assertion_key(did, did + "#key-1", "Ed25519")
    from vouch.crypto import multikey

    assert (
        multikey.encode_ed25519_public(raw)
        == result.document.raw["verificationMethod"][0]["publicKeyMultibase"]
    )
