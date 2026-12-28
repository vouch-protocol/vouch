"""Make p256-certificates.json: ECDSA P-256 workload certificates, good and bad.

Each case is judged by ``vouch.identity.spiffe.PeerCertificate``, the Python
reference. .NET, Java and Swift read the same answers. The SDKs differ on one
thing for now: Rust and C++ check ECDSA P-256 with SHA-256 in the core and take
no other ECDSA or RSA signature unless you give them your own check. A case
signed another way also says what those two answer (``builtIn``).

The certificates use fresh keys on each run, so the file is written once. Run it
again only to add or change cases.

    PYTHONPATH=. python test-vectors/spiffe/p256_certificates_generate.py
    PYTHONPATH=. python test-vectors/spiffe/p256_certificates_generate.py --check
"""

import json
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from peer_certificates_generate import (  # noqa: E402
    AGENT,
    LONG_END,
    LONG_START,
    NOW,
    TEXT_NOW,
    certificate,
    judge,
    pem,
)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    decode_dss_signature,
    encode_dss_signature,
)

PATH = os.path.join(os.path.dirname(__file__), "p256-certificates.json")
#: The order of the P-256 group.
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def p256():
    return ec.generate_private_key(ec.SECP256R1())


def root(label, key):
    return certificate(
        label,
        key,
        label,
        key,
        uris=("spiffe://example.org",),
        ca=True,
        usage="ca",
        start=LONG_START,
        end=LONG_END,
    )


def leaf(label, key, **options):
    return certificate("workload", p256(), label, key, **{"uris": (AGENT,), **options})


def der_of(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def pem_of(der):
    return pem(x509.load_der_x509_certificate(der))


def element(tag, body):
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def with_signature(cert, signature):
    """``cert`` with its signature bytes replaced."""
    algorithm = bytes.fromhex("300a06082a8648ce3d040302")
    body = cert.tbs_certificate_bytes + algorithm + element(0x03, b"\x00" + signature)
    return element(0x30, body)


def other_s(cert):
    """The second signature ECDSA allows over the same bytes (s and n - s)."""
    r, s = decode_dss_signature(cert.signature)
    return with_signature(cert, encode_dss_signature(r, ORDER - s))


def build():
    top_key, mid_key, p384_key = p256(), p256(), ec.generate_private_key(ec.SECP384R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    top = root("P-256 root", top_key)
    p384 = root("P-384 root", p384_key)
    rsa_top = root("RSA root", rsa_key)
    bundles = {"example.org": [pem(top), pem(p384), pem(rsa_top)]}
    mid = certificate("P-256 mid", mid_key, "P-256 root", top_key, ca=True, usage="ca")
    hour = timedelta(hours=1)

    good = leaf("P-256 mid", mid_key)
    direct = leaf("P-256 root", top_key)
    flipped = bytearray(der_of(direct))
    flipped[-1] ^= 0x01
    changed = certificate_with_serial("P-256 root", top_key)
    serial = bytes.fromhex("1122334455667788")
    assert changed.count(serial) == 1
    changed = changed.replace(serial, bytes.fromhex("1122334455667789"))

    # p384 signs with SHA-256 too: the algorithm name alone does not tell the curve.
    by_p384 = certificate("workload", p256(), "P-384 root", p384_key, uris=(AGENT,))
    by_sha384 = certificate_sha384("P-384 root", p384_key)
    by_rsa = certificate("workload", p256(), "RSA root", rsa_key, uris=(AGENT,))

    cases = [
        ("a chain through an intermediate", [pem(good), pem(mid)], None),
        ("signed by the root", [pem(direct)], None),
        ("the other S of a good signature", [pem_of(other_s(direct))], None),
        ("another P-256 key signed it", [pem(leaf("P-256 root", p256()))], None),
        ("one signature bit changed", [pem_of(bytes(flipped))], None),
        ("one signed byte changed", [pem_of(changed)], None),
        ("expired", [pem(leaf("P-256 root", top_key, start=NOW - 3 * hour, end=NOW - 2 * hour))], None),
        ("not valid yet", [pem(leaf("P-256 root", top_key, start=NOW + 2 * hour, end=NOW + 3 * hour))], None),
        ("another trust domain", [pem(leaf("P-256 root", top_key, uris=("spiffe://other.test/a",)))], None),
        ("a CA certificate as the leaf", [pem(leaf("P-256 root", top_key, ca=True, usage="ca"))], None),
        ("no URI subject alternative name", [pem(leaf("P-256 root", top_key, uris=()))], None),
        (
            "two URI subject alternative names",
            [pem(leaf("P-256 root", top_key, uris=(AGENT, "spiffe://example.org/b")))],
            None,
        ),
        ("signed with RSA", [pem(by_rsa)], "RSA (rsa-sha256)"),
        ("signed with P-384", [pem(by_p384)], "a P-384 key (ecdsa-sha256)"),
        ("signed with P-384 and SHA-384", [pem(by_sha384)], "ecdsa-sha384"),
    ]
    return bundles, cases


def certificate_with_serial(label, key):
    """A leaf whose serial number can be found in its bytes, as DER."""
    random = x509.random_serial_number
    x509.random_serial_number = lambda: 0x1122334455667788
    try:
        return der_of(leaf(label, key))
    finally:
        x509.random_serial_number = random


def certificate_sha384(label, key):
    """A leaf signed with SHA-384, as a P-384 authority usually signs."""
    builder = x509.CertificateBuilder()
    model = leaf(label, p256())
    builder = (
        builder.subject_name(model.subject)
        .issuer_name(model.issuer)
        .public_key(model.public_key())
        .serial_number(model.serial_number)
        .not_valid_before(model.not_valid_before_utc)
        .not_valid_after(model.not_valid_after_utc)
    )
    for extension in model.extensions:
        builder = builder.add_extension(extension.value, extension.critical)
    return builder.sign(key, hashes.SHA384())


def vector(bundles, built):
    cases = []
    for name, chain, named in built:
        case = {"name": name, "chain": chain, **judge(bundles, chain, NOW)}
        if named is not None:
            case["builtIn"] = {
                "languages": ["rust", "cpp"],
                "spiffeId": None,
                "reason": "svid_untrusted",
                "names": named,
            }
        cases.append(case)
    return {
        "description": (
            "ECDSA P-256 workload certificates, and what a server reads from each: the SPIFFE "
            "ID, or the reason there is none. Made by p256_certificates_generate.py with "
            "vouch.identity.spiffe.PeerCertificate. builtIn marks a case the languages differ "
            "on: the ones it lists check only ECDSA P-256 and Ed25519 by themselves, and "
            "answer this instead; names is what their refusal says the certificate is signed with."
        ),
        "now": TEXT_NOW,
        "bundles": bundles,
        "cases": cases,
    }


def main() -> None:
    if "--check" in sys.argv:
        with open(PATH, encoding="utf-8") as handle:
            current = json.load(handle)
        built = [
            (c["name"], c["chain"], c.get("builtIn", {}).get("names")) for c in current["cases"]
        ]
        if vector(current["bundles"], built) != current:
            sys.exit("p256-certificates.json does not match the Python reference")
        return
    with open(PATH, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(vector(*build()), indent=2) + "\n")


if __name__ == "__main__":
    main()
