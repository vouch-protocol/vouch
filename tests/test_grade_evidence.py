"""Identity and evidence checks of the grader and the guarded fetcher behind them."""

import base64
import gzip
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch.profiles.reputation import grade as g
from vouch.crypto.multikey import _b58encode as _b58
from vouch.net import ssrf

VECTOR = json.loads(
    (Path(__file__).resolve().parent.parent / "test-vectors" / "grade" / "vector.json").read_text()
)
NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)


def _case(name):
    return next(c for c in VECTOR["cases"] if c["name"] == name)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_shared_vector(case):
    # fetchedAs names what the fetch refused, by where it was.
    markers = {"TOO_LARGE": g.TOO_LARGE, "TOO_MANY_VALUES": g.TOO_MANY_VALUES}
    marked = {where: markers[what] for where, what in case.get("fetchedAs", {}).items()}
    document = marked.get("didDocument", case["didDocument"])
    if "didDocumentBody" in case:
        document = g.parse_json(case["didDocumentBody"].encode("utf-8"))
    cards = [marked.get(f"card {i}", c) for i, c in enumerate(case["cards"])]

    def fetch(url):
        return marked[url] if url in marked else case["documents"].get(url)

    got = g.did_signals(case["did"], document, cards, fetch, NOW)
    assert got == case["expected"]
    assert g.score_signals(got) == case["scored"]


@pytest.mark.parametrize("body,over", VECTOR["valueCounts"])
def test_shared_value_counts(body, over):
    from vouch.net import ssrf

    assert ssrf._too_many_values(body.encode(), g.MAX_VALUES) is over


@pytest.mark.parametrize(
    "case", VECTOR["declaredCases"], ids=[c["name"] for c in VECTOR["declaredCases"]]
)
def test_shared_declared_vector(case):
    asked = []

    def fetch(did):
        asked.append(did)
        return case["documents"].get(did)

    signals, reason = g.declared_did_signals(case["domain"], case["did"], case["cards"], fetch, NOW)
    assert {"signals": signals, "reason": reason} == case["expected"]
    # A did:web on another host is never fetched, and a did:key never is.
    host = case["did"].split(":")[2] if case["did"].startswith("did:web:") else None
    assert asked == ([case["did"]] if host == case["domain"] else [])


def test_vector_is_reproducible():
    """Every key in the vector comes from a fixed seed, so regenerating it
    writes the same file."""
    import contextlib
    import io
    import runpy

    path = Path(__file__).resolve().parent.parent / "test-vectors" / "grade" / "generate.py"
    module = runpy.run_path(str(path))
    written = {}

    class Capture:
        def __init__(self, *_):
            pass

        def with_name(self, _name):
            return self

        def write_text(self, text):
            written["text"] = text

    module["main"].__globals__["Path"] = Capture
    with contextlib.redirect_stdout(io.StringIO()):
        module["main"]()
    on_disk = (path.parent / "vector.json").read_text()
    assert written["text"] == on_disk


def test_reasons_never_print_hostile_text():
    for name in (
        "method-id-with-escape-codes",
        "method-id-with-lone-surrogate",
        "mldsa-id-with-escape-codes",
        "mldsa-id-with-lone-surrogate",
        "status-list-signed-by-id-with-escape-codes",
        "status-list-signed-by-id-with-lone-surrogate",
        "status-list-endpoint-unprintable",
        "service-type-unprintable",
        "status-list-issuer-unprintable",
        "card-bound-to-unprintable-target",
    ):
        case = _case(name)
        document = json.loads(json.dumps(case["didDocument"]))
        got = g.did_signals(case["did"], document, case["cards"], case["documents"].get, NOW)
        report = g.grade_signals(got, domain="grade.example")
        for text in list(got["reasons"].values()) + report.fixes:
            text.encode("ascii")  # no escape code, no lone surrogate
            assert all(0x20 <= ord(ch) < 0x7F for ch in text), (name, text)


def test_the_grade_command_prints_a_hostile_method_id_safely(monkeypatch, capsys):
    from types import SimpleNamespace

    from vouch import cli

    case = _case("method-id-with-lone-surrogate")
    monkeypatch.setattr(
        g,
        "grade_domain",
        lambda domain, timeout=5: g.grade_signals(
            g.did_signals(case["did"], case["didDocument"], [], {}.get, NOW), domain=domain
        ),
    )
    args = SimpleNamespace(domain="grade.example", timeout=5, badge=None, json=False)
    assert cli._grade(args) == 0
    out = capsys.readouterr().out
    out.encode("ascii")
    assert "verification method with an unprintable id holds a private key" in out


@pytest.mark.parametrize("bits", [255, 1])
def test_ed25519_point_check_matches_the_curve(bits):
    """Real public keys pass; each is checked against the RFC 8032 rule."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    for _ in range(64):
        raw = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        assert g._on_edwards_curve(raw)
    # About half of all y values have no point; none is accepted.
    import hashlib

    refused = 0
    for i in range(256):
        y = int.from_bytes(hashlib.sha256(bytes([i, bits])).digest(), "big") % g.ED25519_P
        y2 = y * y % g.ED25519_P
        x2 = (y2 - 1) * pow((g.ED25519_D * y2 + 1) % g.ED25519_P, g.ED25519_P - 2, g.ED25519_P)
        square = pow(x2 % g.ED25519_P, (g.ED25519_P - 1) // 2, g.ED25519_P) in (0, 1)
        ok = g._on_edwards_curve(y.to_bytes(32, "little"))
        assert ok == square
        refused += not ok
    assert 64 < refused < 192


def _edwards_times_8_is_identity(raw: bytes) -> bool:
    """[8]P == identity, by plain point arithmetic on the decoded point."""
    p, d = g.ED25519_P, g.ED25519_D
    value = int.from_bytes(raw, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * pow(2, (p - 1) // 4, p) % p
    assert (x * x - x2) % p == 0
    if x & 1 != sign:
        x = -x % p
    point = (x, y)
    for _ in range(3):
        (x1, y1) = point
        t = d * x1 * x1 * y1 * y1 % p
        point = (
            2 * x1 * y1 * pow(1 + t, p - 2, p) % p,
            (y1 * y1 + x1 * x1) * pow(1 - t, p - 2, p) % p,
        )
    return point == (0, 1)


def test_every_small_order_ed25519_key_is_refused():
    from vouch.crypto.multikey import _b58decode

    names = [c["name"] for c in VECTOR["cases"] if "ed25519-small-order" in c["name"]]
    assert len(names) == 8
    for name in names:
        case = _case(name)
        mb = case["didDocument"]["verificationMethod"][0]["publicKeyMultibase"]
        key = _b58decode(mb[1:])[2:]
        assert _edwards_times_8_is_identity(key), name
        assert not g._on_edwards_curve(key), name
    # A real key is of large order and passes.
    real = _case("multikey-ed25519")["didDocument"]["verificationMethod"][0]
    key = _b58decode(real["publicKeyMultibase"][1:])[2:]
    assert g._on_edwards_curve(key) and not _edwards_times_8_is_identity(key)


def test_a_forged_card_proof_from_a_small_order_key_is_not_verified():
    case = _case("card-forged-with-small-order-key")
    state, why = g.card_identity_signal(case["cards"][0], case["didDocument"], case["did"], NOW)
    assert state == "declared"
    assert why.endswith("is signed by #key-1, which is not an Ed25519 key")


def test_a_time_needs_ascii_digits():
    assert g._parse_time("2036-01-01T00:00:00Z") is not None
    assert g._parse_time("\u0662\u0660\u0663\u0666-01-01T00:00:00Z") is None
    assert g._parse_time("2036-01-01T00:00:00+0\u0665:00") is None


@pytest.mark.parametrize(
    "url",
    [
        "https://user@agent.example/a2a",
        "https://user:pw@agent.example/a2a",
        "https://agent.example\\@other.example/a2a",
        "https://agent.example\\a2a",
        "https://agent.example:443/a2a",
        "https://agent.example/a 2a",
        "https://agent.example/\ta2a",
        "https://agent.example\x00/a2a",
        "https://AGENT.example/a2a",
        "http://agent.example/a2a",
        "https://agent.example.other.example/a2a",
        "https://agent.\u00e9xample/a2a",
    ],
)
def test_a_card_url_must_be_plainly_on_the_host(url):
    assert not g._url_on_host(url, "agent.example")


def test_a_card_url_on_the_host():
    assert g._url_on_host("https://agent.example/a2a", "agent.example")
    assert g._url_on_host("https://agent.example", "agent.example")


def test_non_canonical_base64url_is_refused():
    assert g._b64url_decode("AA") == b"\x00"
    assert g._b64url_decode("AB") is None
    assert g._b64url_decode("AAA") == b"\x00\x00"
    assert g._b64url_decode("AAB") is None
    assert g._b64url_decode("A") is None


def test_vector_now_matches():
    assert VECTOR["now"] == "2026-11-11T00:00:00Z"


def test_status_list_expires_with_the_clock():
    case = _case("real-mldsa44-key")
    later = datetime(2036, 1, 1, tzinfo=timezone.utc)
    ok, why = g.revocation_signal(case["didDocument"], case["did"], case["documents"].get, later)
    assert not ok
    assert why.endswith("expired 2036-01-01T00:00:00Z")


def test_status_list_not_yet_valid():
    case = _case("real-mldsa44-key")
    early = datetime(2025, 12, 31, tzinfo=timezone.utc)
    ok, why = g.revocation_signal(case["didDocument"], case["did"], case["documents"].get, early)
    assert not ok
    assert "is not valid until 2026-01-01T00:00:00Z" in why


def test_tampered_status_list_fails():
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    tampered = json.loads(json.dumps(lst))
    tampered["validUntil"] = "2099-01-01T00:00:00Z"
    ok, why = g.revocation_signal(case["didDocument"], case["did"], {url: tampered}.get, NOW)
    assert not ok
    assert "does not verify against #key-1" in why


def test_tampered_card_credential_is_declared_only():
    case = _case("real-mldsa44-key")
    card = json.loads(json.dumps(case["cards"][0]))
    card["vouchCredential"]["credentialSubject"]["intent"]["action"] = "anything"
    state, why = g.card_identity_signal(card, case["didDocument"], case["did"], NOW)
    assert state == "declared"
    assert "does not verify" in why


def test_card_credential_needs_the_did_document():
    case = _case("real-mldsa44-key")
    state, why = g.card_identity_signal(case["cards"][0], None, case["did"], NOW)
    assert state == "declared"
    assert "without a DID document" in why


def test_proof_set_requires_every_eddsa_proof():
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    good = lst["proof"]
    bad = dict(good, proofValue="z" + "1" * 86)
    for proofs in ([good, bad], [bad, good]):
        doc = dict(lst, proof=proofs)
        ok, _ = g.revocation_signal(case["didDocument"], case["did"], {url: doc}.get, NOW)
        assert not ok
    ok, _ = g.revocation_signal(
        case["didDocument"], case["did"], {url: dict(lst, proof=[good])}.get, NOW
    )
    assert ok


def test_mldsa_text_in_ids_does_not_count():
    doc = {
        "id": "did:web:x.example",
        "verificationMethod": [
            {
                "id": "did:web:x.example#ml-dsa-44",
                "type": "Multikey",
                "controller": "did:web:x.example",
                "publicKeyMultibase": "zMLDSAdilithium",
            }
        ],
        "assertionMethod": ["did:web:x.example#ml-dsa-44"],
    }
    assert g.post_quantum_signal(doc, "did:web:x.example") == (
        False,
        "no ML-DSA-44 verification method",
    )


def test_an_mldsa_key_in_base58_does_not_count():
    did = "did:web:x.example"
    vm = {
        "id": f"{did}#key-2",
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": "z" + _b58(bytes([0x90, 0x24]) + bytes(1312)),
    }
    doc = {"id": did, "verificationMethod": [vm], "assertionMethod": [vm["id"]]}
    assert g.post_quantum_signal(doc, did) == (
        False,
        "ML-DSA-44 key #key-2 is written in base58btc (z), write it in base64url (u)",
    )
    assert g.identity_signals(did, doc)["has_verification_method"] is False


def test_encoded_list_rejects_oversized_expansion():
    bomb = gzip.compress(bytes(g.STATUS_LIST_MAX_DECODED_BYTES + 1024), mtime=0)
    encoded = "u" + base64.urlsafe_b64encode(bomb).rstrip(b"=").decode()
    assert g._encoded_list_problem(encoded) == ("has an encodedList larger than 64 KB once decoded")
    whole = gzip.compress(bytes(g.STATUS_LIST_MAX_DECODED_BYTES), mtime=0)
    assert (
        g._encoded_list_problem("u" + base64.urlsafe_b64encode(whole).rstrip(b"=").decode()) == ""
    )


def test_encoded_list_rejects_bad_alphabet_and_truncation():
    ok = "u" + base64.urlsafe_b64encode(gzip.compress(bytes(16384), mtime=0)).rstrip(b"=").decode()
    bad = "has an encodedList that does not decode"
    assert g._encoded_list_problem(ok) == ""
    assert g._encoded_list_problem("z" + ok[1:]) == bad
    assert g._encoded_list_problem(ok + "!") == bad
    assert g._encoded_list_problem(ok[:-12]) == bad


def test_inspect_domain_uses_injected_fetch_and_keeps_the_score():
    case = _case("real-mldsa44-key")
    docs = {
        "https://grade.example/.well-known/did.json": case["didDocument"],
        "https://grade.example/.well-known/agent-card.json": case["cards"][0],
        **case["documents"],
    }
    report = g.grade_domain("grade.example", fetch=docs.get, now=NOW)
    assert report.score == 100 and report.grade == "A"
    assert report.signals["pq_ready"] and report.signals["has_revocation"]
    assert report.signals["card_identity"] == "verified"
    assert report.signals["has_card_identity"] is True
    assert report.fixes == []


def test_missing_did_document_explains_every_signal():
    report = g.grade_domain("grade.example", fetch={}.get, now=NOW)
    assert report.score == 0
    assert report.signals["reasons"] == {
        "has_did": "no DID document",
        "has_verification_method": "no DID document",
        "pq_ready": "no DID document",
        "has_revocation": "no DID document",
        "card_identity": "no agent card",
    }
    assert any("Found: no DID document." in f for f in report.fixes)


# ---------------------------------------------------------------------------
# The document has to be the DID's own
# ---------------------------------------------------------------------------

DID_URL = "https://grade.example/.well-known/did.json"
CARD_URL = "https://grade.example/.well-known/agent-card.json"


def _served(doc, case_name="real-mldsa44-key"):
    """What grade.example serves: `doc` as its did.json, plus the status list
    and signed card of a vector case."""
    case = _case(case_name)
    return {DID_URL: doc, CARD_URL: case["cards"][0], **case["documents"]}


def _recording(docs):
    asked = []

    def fetch(url):
        asked.append(url)
        return docs.get(url)

    return fetch, asked


def test_document_of_another_domain_earns_nothing():
    case = _case("document-of-another-domain")
    docs = {DID_URL: case["didDocument"], CARD_URL: case["cards"][0], **case["documents"]}
    fetch, asked = _recording(docs)
    report = g.grade_domain("grade.example", fetch=fetch, now=NOW)
    why = "DID document id is did:web:other.example, not did:web:grade.example"
    assert (report.score, report.grade) == (0, "F")
    assert report.breakdown == {"resolvable_did": 0, "valid_verification_method": 0}
    assert report.signals["has_did"] is False
    assert report.signals["has_verification_method"] is False
    assert report.signals["did"] is None and report.signals["method"] is None
    assert not report.signals["pq_ready"] and not report.signals["has_revocation"]
    assert report.signals["card_identity"] == "declared"
    assert report.signals["reasons"]["has_did"] == why
    assert report.signals["reasons"]["has_verification_method"] == why
    assert f"Found: {why}." in report.fixes[0]
    # Nothing the foreign document names is fetched.
    assert not any(url in case["documents"] for url in asked)


def test_own_keys_under_another_id_earn_nothing():
    # Keys, status list and card are all valid for the DID; only the id is not.
    good = _case("real-mldsa44-key")
    doc = dict(good["didDocument"], id="did:web:other.example")
    report = g.grade_domain("grade.example", fetch=_served(doc).get, now=NOW)
    assert report.score == 0
    assert not report.signals["pq_ready"] and not report.signals["has_revocation"]
    assert report.signals["card_identity"] == "declared"
    assert report.signals["has_card_identity"] is False


@pytest.mark.parametrize(
    "doc_id",
    [
        None,
        "",
        "did:web:Grade.Example",
        "DID:WEB:grade.example",
        "did:web:grade.example:agents:one",
        "did:web:grade.example/agents/one",
        "did:web:grade.example#key-1",
        "did:web:grade.example?service=x",
        "did:web:grade.example.",
        "did:web:grade.example ",
        " did:web:grade.example",
        "did:web:grade.example\n",
        "did:web:grade.example\u0000",
        "did:web:grade.exampl\u0435",
        "did:web:www.grade.example",
        "did:web:example",
        "did:key:grade.example",
        "https://grade.example",
        "grade.example",
        ["did:web:grade.example"],
        {"id": "did:web:grade.example"},
        True,
        0,
    ],
    ids=repr,
)
def test_any_other_id_is_not_this_did(doc_id):
    good = _case("real-mldsa44-key")
    doc = dict(good["didDocument"], id=doc_id)
    report = g.grade_domain("grade.example", fetch=_served(doc).get, now=NOW)
    assert report.score == 0 and report.grade == "F"
    assert report.signals["has_did"] is False
    assert report.signals["has_verification_method"] is False
    assert report.signals["did"] is None
    assert not report.signals["pq_ready"] and not report.signals["has_revocation"]
    assert report.signals["has_card_identity"] is False
    assert report.signals["reasons"]["has_did"].startswith("DID document ")


def test_document_without_an_id_member():
    good = _case("real-mldsa44-key")
    doc = {k: v for k, v in good["didDocument"].items() if k != "id"}
    report = g.grade_domain("grade.example", fetch=_served(doc).get, now=NOW)
    assert report.score == 0
    assert report.signals["reasons"]["has_did"] == "DID document has no id"


def test_reason_quotes_only_a_short_printable_id():
    did = "did:web:grade.example"
    for doc_id in ("did:web:grade.example\x1b[2J", "did:web:" + "a" * 250, "did:web:gr\u00e4de"):
        doc, why = g.resolve_document({"id": doc_id}, did)
        assert doc is None
        assert why == "DID document id is not did:web:grade.example"
    doc, why = g.resolve_document({"id": "did:web:a.example"}, did)
    assert doc is None
    assert why == "DID document id is did:web:a.example, not did:web:grade.example"


def test_each_check_refuses_another_did_document():
    good = _case("real-mldsa44-key")
    did = good["did"]
    doc = dict(good["didDocument"], id="did:web:other.example")
    why = "DID document id is did:web:other.example, not did:web:grade.example"
    fetch, asked = _recording(good["documents"])
    assert g.post_quantum_signal(doc, did) == (False, why)
    assert g.revocation_signal(doc, did, fetch, NOW) == (False, why)
    assert asked == []
    state, card_why = g.card_identity_signal(good["cards"][0], doc, did, NOW)
    assert state == "declared"
    assert card_why.endswith(f"its vouchCredential cannot be checked: {why}")
    identity = g.identity_signals(did, doc)
    assert identity["has_did"] is False and identity["has_verification_method"] is False


def test_resolved_document_without_a_key_keeps_only_the_did_points():
    doc = {"id": "did:web:grade.example", "verificationMethod": []}
    report = g.grade_domain("grade.example", fetch={DID_URL: doc}.get, now=NOW)
    assert (report.score, report.grade) == (60, "C")
    assert report.signals["did"] == "did:web:grade.example"
    assert report.signals["reasons"]["has_verification_method"] == (
        "no JWK or Multikey verification method"
    )
    assert report.fixes[0].endswith("Found: no JWK or Multikey verification method.")


@pytest.mark.parametrize("listed", [None, {}, "", "#key-1", 7, ["#key-1"], [None], [[]]])
def test_malformed_verification_method_is_not_a_did_document(listed):
    doc = {"id": "did:web:grade.example", "verificationMethod": listed}
    report = g.grade_domain("grade.example", fetch={DID_URL: doc}.get, now=NOW)
    assert report.score == 0
    assert report.signals["reasons"]["has_did"] == (
        "DID document has a malformed verificationMethod"
    )


def test_domain_case_does_not_change_the_did():
    good = _case("real-mldsa44-key")
    report = g.grade_domain("Grade.EXAMPLE", fetch=_served(good["didDocument"]).get, now=NOW)
    assert report.score == 100
    assert report.signals["did"] == "did:web:grade.example"


def test_port_escape_keeps_its_form():
    doc = {"id": "did:web:grade.example%3A8443", "verificationMethod": []}
    url = "https://grade.example:8443/.well-known/did.json"
    for typed in ("grade.example%3A8443", "Grade.Example%3a8443"):
        report = g.grade_domain(typed, fetch={url: doc}.get, now=NOW)
        assert report.signals["did"] == "did:web:grade.example%3A8443"
        assert report.score == 60


def test_cli_prints_why_there_is_no_identity(monkeypatch, capsys):
    import argparse

    from vouch import cli

    case = _case("document-of-another-domain")
    docs = {DID_URL: case["didDocument"]}
    real = g.grade_domain
    monkeypatch.setattr(
        g, "grade_domain", lambda domain, timeout=5: real(domain, fetch=docs.get, now=NOW)
    )
    args = argparse.Namespace(domain="grade.example", timeout=5, badge=None, json=False)
    assert cli.cmd_grade(args) == 0
    out = capsys.readouterr().out
    assert "Agent Trust grade for grade.example: F  (0/100)" in out
    assert (
        "identity   : no  (DID document id is did:web:other.example, not did:web:grade.example)"
        in out
    )
    assert "key        :" not in out


# ---------------------------------------------------------------------------
# Guarded fetcher
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {}

    def getheader(self, name):
        return self._headers.get(name)

    def read(self, n):
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk


class _FakeNet:
    """Stands in for DNS and the pinned connection."""

    def __init__(self, dns, routes):
        self.dns = dns
        self.routes = routes
        self.connected = []

    def install(self, monkeypatch):
        net = self

        def resolve(host, port):
            return net.dns.get(host, [host])

        class Conn:
            def __init__(self, host, port, ip, timeout):
                self.host, self.ip = host, ip

            def request(self, method, path, headers=None):
                net.connected.append((self.host, self.ip, path))
                self.key = f"https://{self.host}{path}"

            def getresponse(self):
                return net.routes[self.key]

            def close(self):
                pass

        monkeypatch.setattr(ssrf, "_resolved_ips", resolve)
        monkeypatch.setattr(ssrf, "_PinnedHTTPSConnection", Conn)


def test_fetch_json_pins_the_validated_address(monkeypatch):
    net = _FakeNet(
        {"a.example": ["93.184.216.34"]},
        {"https://a.example/x.json": _Resp(200, b'{"ok": true}')},
    )
    net.install(monkeypatch)
    assert ssrf.fetch_json("https://a.example/x.json") == {"ok": True}
    assert net.connected == [("a.example", "93.184.216.34", "/x.json")]


def test_fetch_refuses_http_and_private_hosts(monkeypatch):
    net = _FakeNet({"inside.example": ["10.0.0.7"]}, {})
    net.install(monkeypatch)
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_json("http://a.example/x.json")
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_json("https://inside.example/x.json")
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_json("https://169.254.169.254/latest/meta-data")
    assert net.connected == []


def test_redirect_to_a_private_address_is_refused(monkeypatch):
    net = _FakeNet(
        {"a.example": ["93.184.216.34"], "inside.example": ["192.168.1.5"]},
        {
            "https://a.example/x.json": _Resp(
                302, headers={"Location": "https://inside.example/secret"}
            )
        },
    )
    net.install(monkeypatch)
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_json("https://a.example/x.json")
    assert [c[0] for c in net.connected] == ["a.example"]


def test_redirect_to_http_is_refused(monkeypatch):
    net = _FakeNet(
        {"a.example": ["93.184.216.34"]},
        {"https://a.example/x.json": _Resp(301, headers={"Location": "http://a.example/x.json"})},
    )
    net.install(monkeypatch)
    with pytest.raises(ssrf.SSRFError):
        ssrf.fetch_json("https://a.example/x.json")


def test_redirects_are_followed_and_capped(monkeypatch):
    routes = {
        f"https://a.example/{i}": _Resp(302, headers={"Location": f"/{i + 1}"}) for i in range(5)
    }
    routes["https://a.example/5"] = _Resp(200, b"[1]")
    net = _FakeNet({"a.example": ["93.184.216.34"]}, routes)
    net.install(monkeypatch)
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/0", max_redirects=3)
    net.routes = {
        "https://a.example/0": _Resp(302, headers={"Location": "/1"}),
        "https://a.example/1": _Resp(200, b"[1]"),
    }
    assert ssrf.fetch_json("https://a.example/0", max_redirects=3) == [1]
    net.routes = {"https://a.example/0": _Resp(302, headers={"Location": "/1"})}
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/0", max_redirects=0)


def test_size_limit_applies_to_declared_and_actual_length(monkeypatch):
    net = _FakeNet(
        {"a.example": ["93.184.216.34"]},
        {
            "https://a.example/declared": _Resp(200, b"{}", headers={"Content-Length": "999999"}),
            "https://a.example/actual": _Resp(200, b"[" + b"0," * 600 + b"0]"),
        },
    )
    net.install(monkeypatch)
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/declared", max_bytes=1000)
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/actual", max_bytes=1000)


def test_non_200_and_non_json_are_fetch_errors(monkeypatch):
    net = _FakeNet(
        {"a.example": ["93.184.216.34"]},
        {
            "https://a.example/missing": _Resp(404),
            "https://a.example/html": _Resp(200, b"<html></html>"),
        },
    )
    net.install(monkeypatch)
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/missing")
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://a.example/html")


def test_grader_treats_unsafe_fetches_as_missing(monkeypatch):
    net = _FakeNet({"grade.example": ["127.0.0.1"]}, {})
    net.install(monkeypatch)
    report = g.grade_domain("grade.example")
    assert report.score == 0
    assert net.connected == []


def test_only_the_first_status_list_services_are_fetched():
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    doc = json.loads(json.dumps(case["didDocument"]))
    doc["service"] = [
        {
            "id": f"#s{i}",
            "type": "BitstringStatusList",
            "serviceEndpoint": f"https://n{i}.example/l",
        }
        for i in range(10)
    ] + doc["service"]
    asked = []

    def fetch(u):
        asked.append(u)
        return {url: lst}.get(u)

    ok, _ = g.revocation_signal(doc, case["did"], fetch, NOW)
    assert not ok
    assert len(asked) == g.STATUS_LIST_MAX_SERVICES


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "vm",
    [
        {
            "type": "JsonWebKey2020",
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": "AA", "d": "AA"},
        },
        {"type": "Multikey", "publicKeyMultibase": "z" + _b58(bytes([0x80, 0x26]) + bytes(32))},
        {"type": "Multikey", "publicKeyMultibase": "u" + _b64u(bytes([0x97, 0x26]) + bytes(2560))},
        {"type": "Multikey", "publicKeyMultibase": "u" + _b64u(bytes([0x9D, 0x26]) + bytes(64))},
    ],
    ids=["jwk-with-d", "ed25519-priv", "mldsa44-priv", "slhdsa128-priv"],
)
def test_a_verification_method_holding_a_private_key_never_counts(vm):
    did = "did:web:grade.example"
    doc = {"id": did, "verificationMethod": [dict(vm, id=f"{did}#key-1", controller=did)]}
    signals = g.identity_signals(did, doc)
    assert signals["has_did"] is True
    assert signals["has_verification_method"] is False
    assert signals["reasons"]["has_verification_method"] == (
        "verification method #key-1 holds a private key"
    )
    assert g.score_signals(signals)["score"] == 60


def test_a_post_quantum_key_alone_earns_the_key_points():
    for name, mb in (
        ("ML-DSA-44", "u" + _b64u(bytes([0x90, 0x24]) + bytes(1312))),
        ("SLH-DSA-SHA2-128s", "u" + _b64u(bytes([0xA0, 0x24]) + bytes(32))),
    ):
        did = "did:web:grade.example"
        doc = {
            "id": did,
            "verificationMethod": [
                {
                    "id": f"{did}#key-2",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": mb,
                }
            ],
        }
        signals = g.identity_signals(did, doc)
        assert g.score_signals(signals)["score"] == 100
        assert signals["method"] == f"did:web, {name} (Multikey)"


@pytest.mark.parametrize("typed, expected, note", VECTOR["typedDomains"])
def test_a_typed_domain_is_read_as_the_web_grader_reads_it(typed, expected, note):
    assert g.normalize_domain(typed) == expected
    assert g.read_typed(typed) == (None if expected is None else (expected, note))


def test_a_status_list_with_two_eddsa_proofs_is_refused():
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    doc = dict(lst, proof=[lst["proof"], dict(lst["proof"])])
    ok, why = g.revocation_signal(case["didDocument"], case["did"], {url: doc}.get, NOW)
    assert (ok, why) == (False, f"status list {url} has more than one eddsa-jcs-2022 proof")


@pytest.mark.parametrize(
    "typed", ["https://127.0.0.1/", "printer.local", "[::1]", "b\u00fccher.example", "a b.example"]
)
def test_the_grade_command_refuses_what_is_not_a_public_domain(typed, monkeypatch, capsys):
    from types import SimpleNamespace

    from vouch import cli

    def no_lookup(*args, **kwargs):
        raise AssertionError("looked up")

    monkeypatch.setattr(g, "grade_domain", no_lookup)
    args = SimpleNamespace(domain=typed, timeout=5, badge=None, json=False)
    assert cli._grade(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "give the agent's public domain name" in captured.err
    assert typed not in captured.err


def test_the_grade_command_grades_the_domain_in_a_url(monkeypatch, capsys):
    from types import SimpleNamespace

    from vouch import cli

    asked = []

    def fake(domain, timeout=5):
        asked.append(domain)
        return g.grade_signals(g.empty_signals(), domain=domain)

    monkeypatch.setattr(g, "grade_domain", fake)
    args = SimpleNamespace(
        domain=" HTTPS://Agent.Example.com:443/a2a ", timeout=5, badge=None, json=True
    )
    assert cli._grade(args) == 0
    assert asked == ["agent.example.com"]
    answer = json.loads(capsys.readouterr().out)
    assert answer["domain"] == "agent.example.com"
    assert answer["note"] == (
        "graded agent.example.com (the port and path are not part of this DID)"
    )
    args = SimpleNamespace(domain="agent.example.com/", timeout=5, badge=None, json=False)
    assert cli._grade(args) == 0
    assert "note" not in capsys.readouterr().out


def _with_proof_context(name, proof_context):
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    proof = dict(lst["proof"], **{"@context": proof_context})
    return g.revocation_signal(
        case["didDocument"], case["did"], {url: dict(lst, proof=proof)}.get, NOW
    )


@pytest.mark.parametrize("value", [1, 1.0, 0, -2.5, {"n": 3}, [[7]]])
def test_a_number_in_a_proofs_context_is_refused(value):
    ok, why = _with_proof_context("x", ["https://www.w3.org/ns/credentials/v2", value])
    assert not ok and why.endswith("has a proof whose @context holds a number")


def test_true_in_a_proofs_context_is_not_a_number():
    ok, why = _with_proof_context("x", ["https://www.w3.org/ns/credentials/v2", True])
    assert not ok and "holds a number" not in why


@pytest.mark.parametrize(
    "tail, reason",
    [
        ([], "has a proof that does not verify against #key-1"),
        ([1], "has a proof whose @context holds a number"),
    ],
)
def test_a_proof_context_of_130000_values_gives_the_web_graders_answer(tail, reason):
    """The same two cases as the worker's test of a wide proof @context."""
    case = _case("real-mldsa44-key")
    url, lst = next(iter(case["documents"].items()))
    proof = dict(lst["proof"], **{"@context": ["a"] * 130000 + tail})
    changed = dict(lst, proof=proof)
    assert len(json.dumps(changed, separators=(",", ":"))) < 1024 * 1024
    got = g.revocation_signal(case["didDocument"], case["did"], {url: changed}.get, NOW)
    assert got == (False, f"status list {url} {reason}")
