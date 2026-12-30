"""Make peer-certificates.json: what each SDK reads from a TLS client certificate.

Every case is judged by ``vouch.identity.spiffe.PeerCertificate``, the Python
reference. The certificates use fresh keys on each run, so the file is
append-only: a case already in it keeps its certificates byte for byte, and only
a case with a new name gets new ones.

    PYTHONPATH=. python test-vectors/spiffe/peer_certificates_generate.py
    PYTHONPATH=. python test-vectors/spiffe/peer_certificates_generate.py --check
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from vouch.identity import spiffe as sp  # noqa: E402

PATH = os.path.join(os.path.dirname(__file__), "peer-certificates.json")
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
AGENT = "spiffe://example.org/ns/prod/sa/agent"
TEXT_NOW = "2026-12-01T12:00:00Z"
#: Far enough apart that a test with the real clock can use these.
LONG_START = datetime(2000, 1, 1, tzinfo=timezone.utc)
LONG_END = datetime(2099, 1, 1, tzinfo=timezone.utc)
OTHER = "spiffe://example.org/ns/prod/sa/other"


def make_key(kind):
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ec.generate_private_key(ec.SECP256R1())


def digest_for(key):
    return None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()


def name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def certificate(
    subject,
    key,
    issuer,
    issuer_key,
    *,
    uris=(),
    ca=False,
    usage="signature",
    start=NOW - timedelta(hours=1),
    end=NOW + timedelta(hours=1),
    pss=False,
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
    )
    if uris:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(u) for u in uris]),
            critical=False,
        )
    builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    if usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=usage == "signature",
                content_commitment=False,
                key_encipherment=usage == "none",
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=usage == "ca",
                crl_sign=usage == "ca",
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    options = {}
    if pss:
        options["rsa_padding"] = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    return builder.sign(issuer_key, digest_for(issuer_key), **options)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class Authority:
    def __init__(self, label, domain, kind):
        self.label = label
        self.key = make_key(kind)
        self.kind = kind
        self.cert = certificate(
            label,
            self.key,
            label,
            self.key,
            uris=(f"spiffe://{domain}",),
            ca=True,
            usage="ca",
            start=LONG_START,
            end=LONG_END,
        )

    def leaf(self, *, key=None, signer_key=None, **options):
        key = key or make_key(self.kind)
        return certificate(
            "workload", key, self.label, signer_key or self.key, **{"uris": (AGENT,), **options}
        )


def build():
    domain = Authority("example.org CA", "example.org", "ec")
    partner = Authority("partner.test CA", "partner.test", "ec")
    ecdsa = Authority("example.org EC CA", "example.org", "ec")
    rsa_root = Authority("example.org RSA CA", "example.org", "rsa")
    bundles = {
        "example.org": [pem(domain.cert), pem(ecdsa.cert), pem(rsa_root.cert)],
        "partner.test": [pem(partner.cert)],
    }
    mid_key = make_key("ec")
    mid = certificate("mid", mid_key, domain.label, domain.key, ca=True, usage="ca")
    mid_leaf = certificate("workload", make_key("ec"), "mid", mid_key, uris=(AGENT,))
    old_mid = certificate(
        "mid",
        mid_key,
        domain.label,
        domain.key,
        ca=True,
        usage="ca",
        start=NOW - timedelta(days=3),
        end=NOW - timedelta(days=2),
    )
    hour = timedelta(hours=1)
    other = make_key("ec")
    long = {"start": LONG_START, "end": LONG_END}
    cases = [
        ("a long-lived workload", [domain.leaf(**long)]),
        ("another long-lived workload", [domain.leaf(uris=(OTHER,), **long)]),
        ("a long-lived ECDSA workload", [ecdsa.leaf(**long)]),
        ("a long-lived RSA workload", [rsa_root.leaf(**long)]),
        ("an Ed25519 workload", [domain.leaf(key=make_key("ed25519"))]),
        ("an ECDSA workload", [ecdsa.leaf()]),
        ("an RSA workload", [rsa_root.leaf()]),
        ("an RSA-PSS signature", [rsa_root.leaf(pss=True)]),
        ("an intermediate", [mid_leaf, mid]),
        ("an expired intermediate", [mid_leaf, old_mid]),
        ("an intermediate that was not sent", [mid_leaf]),
        ("two SPIFFE IDs", [domain.leaf(uris=(AGENT, "spiffe://example.org/ns/prod/sa/other"))]),
        ("a SPIFFE ID and a web address", [domain.leaf(uris=(AGENT, "https://example.org/a"))]),
        ("a web address only", [domain.leaf(uris=("https://example.org/agent",))]),
        ("no subject alternative name", [domain.leaf(uris=())]),
        ("a trust domain with no path", [domain.leaf(uris=("spiffe://example.org",))]),
        ("an ID with a .. part", [domain.leaf(uris=("spiffe://example.org/a/../b",))]),
        ("a trust domain nobody accepts", [domain.leaf(uris=("spiffe://other.test/agent",))]),
        ("a partner's authority signs our ID", [partner.leaf()]),
        ("our authority signs a partner's ID", [domain.leaf(uris=("spiffe://partner.test/a",))]),
        ("expired", [domain.leaf(start=NOW - 3 * hour, end=NOW - 2 * hour)]),
        ("not valid yet", [domain.leaf(start=NOW + 2 * hour, end=NOW + 3 * hour)]),
        ("a CA certificate", [domain.leaf(ca=True, usage="ca")]),
        ("a key that may not sign", [domain.leaf(usage="none")]),
        ("no key usage", [domain.leaf(usage=None)]),
        ("self-signed", [certificate("workload", other, "workload", other, uris=(AGENT,))]),
        ("signed by another key than the CA's", [domain.leaf(signer_key=other)]),
        (
            "signed by another ECDSA key than the CA's",
            [ecdsa.leaf(signer_key=make_key("ec"))],
        ),
        (
            "signed by another RSA key than the CA's",
            [rsa_root.leaf(signer_key=make_key("rsa"))],
        ),
    ]
    return bundles, cases


def judge(bundles, chain, now):
    reader = sp.PeerCertificate(
        {domain: "".join(certs).encode("ascii") for domain, certs in bundles.items()}
    )
    scope = {"extensions": {"tls": {"tls_used": True, "client_cert_chain": chain}}}
    try:
        return {"spiffeId": reader.read(scope, now=now)}
    except sp.SpiffeError as error:
        out = {"spiffeId": None, "reason": error.reason}
        if error.detail is not None:
            out["detail"] = error.detail
        return out


def main() -> None:
    check = "--check" in sys.argv
    old = {}
    bundles = None
    if os.path.exists(PATH):
        with open(PATH, encoding="utf-8") as handle:
            current = json.load(handle)
        old = {case["name"]: case for case in current["cases"]}
        bundles = current["bundles"]
    fresh_bundles, built = build()
    names = [case_name for case_name, _ in built]
    if bundles is None or any(n not in old for n in names):
        # A new case needs authorities that signed every other one too.
        old, bundles = {}, fresh_bundles
    cases = []
    for case_name, chain in built:
        certs = old[case_name]["chain"] if case_name in old else [pem(c) for c in chain]
        case = {"name": case_name, "chain": certs, **judge(bundles, certs, NOW)}
        if case_name.startswith("signed by another"):
            case["needsSignatureCheck"] = True
        cases.append(case)
    vector = {
        "description": (
            "What a server reads from a client certificate it was shown: the SPIFFE ID, or the "
            "reason there is none. Made by peer_certificates_generate.py with "
            "vouch.identity.spiffe.PeerCertificate. needsSignatureCheck: the case is refused only "
            "by checking the signature, so a test whose host always says yes leaves it out."
        ),
        "now": TEXT_NOW,
        "bundles": bundles,
        "cases": cases,
    }
    text = json.dumps(vector, indent=2) + "\n"
    if check:
        with open(PATH, encoding="utf-8") as handle:
            if handle.read() != text:
                sys.exit("peer-certificates.json is out of date: run this script without --check")
        return
    with open(PATH, "w", encoding="utf-8") as handle:
        handle.write(text)


if __name__ == "__main__":
    main()
