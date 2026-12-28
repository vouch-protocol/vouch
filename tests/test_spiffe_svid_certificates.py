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
