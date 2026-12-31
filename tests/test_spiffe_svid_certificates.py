"""Which keys and signatures a workload certificate may use: the shared cases."""

import json
import os
from datetime import datetime

import pytest

from vouch.identity import spiffe as sp

VECTORS = os.path.join(os.path.dirname(__file__), "..", "test-vectors", "spiffe")
FILES = ["peer-certificates.json", "svid-certificates.json"]


def _cases():
    for file in FILES:
        with open(os.path.join(VECTORS, file), encoding="utf-8") as handle:
            vector = json.load(handle)
        for case in vector["cases"]:
            yield pytest.param(vector, case, id=case["name"])


@pytest.mark.parametrize("vector, case", _cases())
def test_the_certificate_is_read_as_the_vector_says(vector, case):
    reader = sp.PeerCertificate(
        {d: "".join(certs).encode("ascii") for d, certs in vector["bundles"].items()}
    )
    scope = {"extensions": {"tls": {"tls_used": True, "client_cert_chain": case["chain"]}}}
    now = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    if case["spiffeId"] is not None:
        assert reader.read(scope, now=now) == case["spiffeId"]
        return
    with pytest.raises(sp.SpiffeError) as refused:
        reader.read(scope, now=now)
    assert refused.value.reason == case["reason"]
    assert refused.value.detail == case.get("detail")


@pytest.mark.parametrize("vector, case", _cases())
def test_a_bundle_check_without_a_server_refuses_the_same_ones(vector, case):
    if "detail" not in case:
        return
    roots = "".join(vector["bundles"]["example.org"]).encode("ascii")
    now = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    with pytest.raises(sp.SpiffeError) as refused:
        sp.x509_svid_facts(
            "".join(case["chain"]), bundle=roots, trust_domain="example.org", now=now
        )
    assert refused.value.detail == case["detail"]


def test_each_reason_is_told_once_whatever_its_detail(caplog):
    """A client can name a new signature type on every call: the log says the
    reason once, with the first detail, and remembers the reason alone."""
    import base64
    import logging

    with open(os.path.join(VECTORS, "svid-certificates.json"), encoding="utf-8") as handle:
        vector = json.load(handle)
    case = next(c for c in vector["cases"] if c["name"] == "a SHA-1 signature")
    reader = sp.PeerCertificate(
        {d: "".join(certs).encode("ascii") for d, certs in vector["bundles"].items()}
    )
    now = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    body = "".join(line for line in case["chain"][0].splitlines() if "-----" not in line)
    leaf = base64.b64decode(body)
    # sha1WithRSAEncryption, 1.2.840.113549.1.1.5, in the certificate and in its signature.
    oid = bytes.fromhex("06092a864886f70d010105")
    assert leaf.count(oid) == 2
    details = set()
    with caplog.at_level(logging.WARNING, logger=sp.logger.name):
        # 100 certificates, each with a signature type of its own.
        for last in range(0x10, 0x74):
            patched = leaf.replace(oid, oid[:-1] + bytes([last]))
            pem = "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % (
                base64.b64encode(patched).decode("ascii")
            )
            scope = {"extensions": {"tls": {"tls_used": True, "client_cert_chain": [pem]}}}
            with pytest.raises(sp.SpiffeError) as refused:
                reader.read(scope, now=now)
            assert refused.value.reason == "svid_untrusted"
            assert f"1.2.840.113549.1.1.{last}" in refused.value.detail
            details.add(refused.value.detail)
            assert reader.read_or_none(scope, now=now) is None
    assert len(details) == 100
    lines = [r.getMessage() for r in caplog.records if "client certificate" in r.getMessage()]
    assert len(lines) == 1
    assert "1.2.840.113549.1.1.16" in lines[0]
    assert len(reader._told) == 1
