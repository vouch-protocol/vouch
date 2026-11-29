"""Documents a hostile domain can publish must never crash a fetch, `vouch grade`
or the verifiers: they are refused or graded as not checking out."""

import asyncio
import json
import types
from datetime import datetime, timezone

import pytest

from vouch import did_web, grade, ssrf
from vouch.multikey import encode_ed25519_public
from vouch.verifier import Verifier, _coerce_ed25519_public_key

DID = "did:web:x.test"
KEY = encode_ed25519_public(b"\x01" * 32)
DOC = {
    "id": DID,
    "verificationMethod": [
        {"id": DID + "#key-1", "type": "Multikey", "controller": DID, "publicKeyMultibase": KEY}
    ],
    "assertionMethod": [DID + "#key-1"],
}
PROOF = {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "proofPurpose": "assertionMethod",
    "verificationMethod": DID + "#key-1",
    "proofValue": "z" + "1" * 80,
}
NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


def nested(depth):
    return "[" * depth + "]" * depth


def deep_list(depth):
    """A list nested `depth` deep, built without the JSON parser (which cannot
    read 3,000 levels on every Python version)."""
    value = []
    for _ in range(depth - 1):
        value = [value]
    return value


def inspect(card):
    def fetch(url):
        if url.endswith("/.well-known/did.json"):
            return DOC
        if url.endswith("agent.json"):
            return card
        return None

    return grade.inspect_domain("x.test", fetch=fetch, now=NOW)


# ---------------------------------------------------------------------------
# ssrf.fetch_json
# ---------------------------------------------------------------------------


def _serve(monkeypatch, body):
    monkeypatch.setattr(ssrf, "fetch_bytes", lambda url, **kwargs: body)


def test_a_document_nested_too_deeply_is_a_fetch_error(monkeypatch):
    _serve(monkeypatch, nested(100_000).encode())
    with pytest.raises(ssrf.FetchError, match="nested more than 512"):
        ssrf.fetch_json("https://x.test/.well-known/did.json")


def test_the_depth_limit_is_generous_for_documents(monkeypatch):
    _serve(monkeypatch, nested(ssrf.MAX_JSON_DEPTH).encode())
    assert isinstance(ssrf.fetch_json("https://x.test/doc"), list)
    _serve(monkeypatch, nested(ssrf.MAX_JSON_DEPTH + 1).encode())
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://x.test/doc")
    # Brackets inside strings are not nesting.
    _serve(monkeypatch, json.dumps({"text": "[" * 5000}).encode())
    assert ssrf.fetch_json("https://x.test/doc") == {"text": "[" * 5000}


def test_a_parser_recursion_error_is_a_fetch_error(monkeypatch):
    monkeypatch.setattr(ssrf, "MAX_JSON_DEPTH", 10**7)  # let it reach the parser
    _serve(monkeypatch, nested(100_000).encode())
    with pytest.raises(ssrf.FetchError, match="did not return JSON"):
        ssrf.fetch_json("https://x.test/doc")


def test_grade_domain_survives_a_nested_did_document(monkeypatch):
    _serve(monkeypatch, nested(100_000).encode())
    result = grade.grade_domain("x.test")
    assert result.grade == "F"


# ---------------------------------------------------------------------------
# vouch.grade
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00", "0001-01-01T00:30:00+00:59"],
)
def test_a_time_out_of_range_is_unreadable_not_a_crash(value):
    assert grade._parse_time(value) is None


@pytest.mark.parametrize("member", ["validFrom", "validUntil"])
def test_a_credential_with_a_time_out_of_range_is_graded(member):
    value = "0001-01-01T00:00:00+01:00" if member == "validFrom" else "9999-12-31T23:59:59-01:00"
    cred = {"issuer": DID, "proof": dict(PROOF), "credentialSubject": {}, member: value}
    signals, _ = inspect({"vouchCredential": cred})
    assert signals["card_identity"] != "verified"
    assert "unreadable" in signals["reasons"]["card_identity"]


def test_a_credential_too_deep_to_check_does_not_verify():
    cred = {
        "issuer": DID,
        "proof": dict(PROOF),
        "credentialSubject": {},
        "extra": deep_list(3000),
    }
    signals, _ = inspect({"vouchCredential": cred})
    assert signals["card_identity"] != "verified"


def test_a_card_too_deep_to_read_is_graded():
    signals, _ = inspect({"x": deep_list(3000)})
    assert signals["card_identity"] != "verified"


# ---------------------------------------------------------------------------
# vouch.verifier and vouch.async_verifier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["[1]", "5", '"x"', "null", "true", nested(100_000)])
def test_json_text_that_is_not_a_jwk_is_no_key(text):
    assert _coerce_ed25519_public_key(text) is None


def _jwk_document(did):
    from vouch import Signer, generate_identity

    identity = generate_identity()
    public = json.loads(Signer(private_key=identity.private_key_jwk, did=did).get_public_key_jwk())
    return public, did_web.DIDDocument.from_json(
        {
            "id": did,
            "verificationMethod": [
                {"id": did + "#k", "type": "Multikey", "controller": did, "publicKeyJwk": []},
                {
                    "id": did + "#key-1",
                    "type": "JsonWebKey2020",
                    "controller": did,
                    "publicKeyJwk": public,
                },
            ],
        }
    )


def test_the_verifier_resolves_did_web_through_did_web(monkeypatch):
    public, document = _jwk_document(DID)
    asked = []

    def resolve(did, timeout=10.0, verify_ssl=True):
        asked.append(did)
        return document

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)
    key = Verifier()._resolve_did_web(DID)
    assert json.loads(key.export_public())["x"] == public["x"]
    assert asked == [DID]


def test_the_async_verifier_resolves_did_web_through_did_web(monkeypatch):
    from vouch.async_verifier import AsyncVerifier

    public, document = _jwk_document(DID)

    async def resolve(did, timeout=10.0, verify_ssl=True):
        return document

    monkeypatch.setattr(did_web, "resolve_did_web", resolve)

    async def main():
        return await AsyncVerifier()._resolve_did_web(DID)

    assert json.loads(asyncio.run(main()))["x"] == public["x"]


@pytest.fixture
def rebinding_dns(monkeypatch):
    """The first DNS answer is public, any later one is 127.0.0.1. Connections
    record the address they were pinned to, then fail."""
    answers = iter([["93.184.215.14"]] + [["127.0.0.1"]] * 5)
    seen = types.SimpleNamespace(lookups=[], pinned=[])

    def lookup(host, port):
        seen.lookups.append(host)
        return next(answers)

    def connect(self):
        seen.pinned.append(self._pinned_ip)
        raise OSError("stop here")

    monkeypatch.setattr(ssrf, "_resolved_ips", lookup)
    monkeypatch.setattr(ssrf._PinnedHTTPSConnection, "connect", connect)
    return seen


def test_the_verifiers_fetch_only_from_a_checked_address(rebinding_dns):
    from vouch.async_verifier import AsyncVerifier

    assert Verifier()._resolve_did_web("did:web:agent.attacker.example") is None
    assert rebinding_dns.lookups == ["agent.attacker.example"]
    assert rebinding_dns.pinned == ["93.184.215.14"]

    async def main():
        return await AsyncVerifier()._resolve_did_web("did:web:agent.attacker.example")

    # A new fetch is a new lookup: this one answers 127.0.0.1, which is refused
    # before any connection is made.
    assert asyncio.run(main()) is None
    assert rebinding_dns.lookups == ["agent.attacker.example"] * 2
    assert rebinding_dns.pinned == ["93.184.215.14"]


def test_the_verifiers_never_fetch_from_a_private_address():
    assert Verifier()._resolve_did_web("did:web:localhost") is None
    assert Verifier()._resolve_did_web("did:web:127.0.0.1%3A8443") is None
