"""Make svid-certificates.json: which keys and signatures a workload certificate may use.

Every SDK accepts ECDSA P-256 and P-384 with SHA-256 or SHA-384, RSA
(PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512,
and pure ML-DSA-44, -65 and -87 (RFC 9881), for leaf and authority certificates
alike. Anything else is refused by name.
Each case is judged by ``vouch.identity.spiffe.PeerCertificate``, the Python
reference, and every SDK reads the same answers.

The certificates use fresh keys on each run, so the file is written once. Run it
again only to add or change cases. The ML-DSA certificates are made with the
openssl command, release 3.5 or later: name it in OPENSSL when the one on your
path is older.

    PYTHONPATH=. python test-vectors/spiffe/svid_certificates_generate.py
    PYTHONPATH=. python test-vectors/spiffe/svid_certificates_generate.py --check
"""

import json
import os
import subprocess
import sys
import tempfile
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from peer_certificates_generate import (  # noqa: E402
    AGENT,
    LONG_END,
    LONG_START,
    NOW,
    TEXT_NOW,
    name,
    pem,
)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    decode_dss_signature,
    encode_dss_signature,
)

from vouch.identity import spiffe as sp  # noqa: E402

PATH = os.path.join(os.path.dirname(__file__), "svid-certificates.json")
#: The order of the P-256 group.
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def ec_key(curve=ec.SECP256R1):
    return ec.generate_private_key(curve())


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def certificate(
    subject,
    key,
    issuer,
    issuer_key,
    *,
    uris=(AGENT,),
    ca=False,
    start=NOW - timedelta(hours=1),
    end=NOW + timedelta(hours=1),
    digest=hashes.SHA256,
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
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=not ca,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=ca,
            crl_sign=ca,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    options = {}
    if pss:
        options["rsa_padding"] = padding.PSS(
            mgf=padding.MGF1(digest()), salt_length=digest.digest_size
        )
    hashed = None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else digest()
    return builder.sign(issuer_key, hashed, **options)


def root(label, key, **options):
    return certificate(
        label,
        key,
        label,
        key,
        uris=("spiffe://example.org",),
        ca=True,
        start=LONG_START,
        end=LONG_END,
        **options,
    )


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


def other_s(cert):
    """The second signature ECDSA allows over the same bytes (s and n - s)."""
    r, s = decode_dss_signature(cert.signature)
    algorithm = bytes.fromhex("300a06082a8648ce3d040302")
    signature = element(0x03, b"\x00" + encode_dss_signature(r, ORDER - s))
    return element(0x30, cert.tbs_certificate_bytes + algorithm + signature)


def flipped(cert):
    """``cert`` with one bit of its signature changed."""
    der = bytearray(der_of(cert))
    der[-1] ^= 0x01
    return pem_of(bytes(der))


def with_sha1(cert, key):
    """``cert``, an RSA signed one, signed again with SHA-1."""
    sha256_rsa = bytes.fromhex("06092a864886f70d01010b")
    sha1_rsa = bytes.fromhex("06092a864886f70d010105")
    tbs = cert.tbs_certificate_bytes
    assert tbs.count(sha256_rsa) == 1
    tbs = tbs.replace(sha256_rsa, sha1_rsa)
    signature = key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    algorithm = element(0x30, sha1_rsa + b"\x05\x00")
    return pem_of(element(0x30, tbs + algorithm + element(0x03, b"\x00" + signature)))


def openssl(*args):
    subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], check=True, capture_output=True)


class MlDsa:
    """ML-DSA certificates, made by the openssl command."""

    def __init__(self, folder):
        self.folder = folder
        self.count = 0

    def _path(self):
        self.count += 1
        return os.path.join(self.folder, str(self.count))

    def key(self, level):
        path = self._path()
        openssl("genpkey", "-algorithm", f"ML-DSA-{level}", "-out", path)
        return path

    def certificate(self, subject, key, *, signer=None, ca=False, long=False, also=""):
        """PEM. ``signer`` is (its certificate, its key); none signs itself."""
        uri = "spiffe://example.org" if ca else AGENT
        usage = "keyCertSign,cRLSign" if ca else "digitalSignature"
        usage += f",{also}" if also else ""
        config, out = self._path(), self._path()
        with open(config, "w", encoding="ascii") as handle:
            handle.write(
                "[req]\ndistinguished_name=name\nx509_extensions=ext\nprompt=no\n"
                f"[name]\nCN={subject}\n[ext]\nbasicConstraints=critical,CA:{'TRUE' if ca else 'FALSE'}\n"
                f"keyUsage=critical,{usage}\nsubjectAltName=URI:{uri}\n"
            )
        start = LONG_START if long else NOW - timedelta(hours=1)
        end = LONG_END if long else NOW + timedelta(hours=1)
        args = ["req", "-x509", "-new", "-config", config, "-key", key, "-out", out]
        args += ["-not_before", start.strftime("%Y%m%d%H%M%SZ")]
        args += ["-not_after", end.strftime("%Y%m%d%H%M%SZ")]
        if signer is not None:
            authority = self._path()
            with open(authority, "w", encoding="ascii") as handle:
                handle.write(signer[0])
            args += ["-CA", authority, "-CAkey", signer[1]]
        openssl(*args)
        with open(out, encoding="ascii") as handle:
            return handle.read()


def as_hash_ml_dsa(text):
    """``text``, an ML-DSA-44 signed certificate, named HashML-DSA-44 instead."""
    pure, hashed = bytes.fromhex("0609608648016503040311"), bytes.fromhex("0609608648016503040320")
    der = der_of(x509.load_pem_x509_certificate(text.encode("ascii")))
    # Inside what is signed and outside it. The key of this leaf is not ML-DSA.
    assert der.count(pure) == 2
    return pem_of(der.replace(pure, hashed))


def ml_dsa_cases(folder, p384_key):
    """(the ML-DSA roots, the cases)."""
    maker = MlDsa(folder)
    roots, cases = [], []
    for level in (44, 65, 87):
        label = f"ML-DSA-{level}"
        root_key, mid_key, leaf_key = maker.key(level), maker.key(level), maker.key(level)
        top = maker.certificate(f"{label} root", root_key, ca=True, long=True)
        roots.append(top)
        mid = maker.certificate(f"{label} mid", mid_key, signer=(top, root_key), ca=True)
        below = maker.certificate("workload", leaf_key, signer=(mid, mid_key))
        cert = x509.load_pem_x509_certificate(below.encode("ascii"))
        cases.append((f"an {label} chain", [below, mid]))
        cases.append((f"an {label} chain with one signature bit changed", [flipped(cert), mid]))
        other_key = maker.key(level)
        other = maker.certificate(f"{label} root", other_key, ca=True, long=True)
        wrong = maker.certificate("workload", leaf_key, signer=(other, other_key))
        cases.append((f"another {label} key signed it", [wrong]))
        if level == 44:
            top44, top44_key = top, root_key
            # RFC 9881: an ML-DSA certificate is never marked for encryption.
            for bit in ("keyEncipherment", "dataEncipherment", "keyAgreement"):
                marked = maker.certificate("workload", leaf_key, signer=(mid, mid_key), also=bit)
                cases.append((f"an ML-DSA leaf marked {bit}", [marked, mid]))
            # These two only mean something beside keyAgreement.
            for bit in ("encipherOnly", "decipherOnly"):
                both = f"keyAgreement,{bit}"
                marked = maker.certificate("workload", leaf_key, signer=(mid, mid_key), also=both)
                cases.append((f"an ML-DSA leaf marked {bit}", [marked, mid]))
            marked = maker.certificate(
                f"{label} mid",
                mid_key,
                signer=(top, root_key),
                ca=True,
                also="keyEncipherment",
            )
            cases.append(("an ML-DSA authority marked keyEncipherment", [below, marked]))

    # A key of one kind under an authority of another.
    cases.append(("an ML-DSA leaf under a P-384 authority", [ml_leaf_under(maker, p384_key)]))
    ec_leaf = os.path.join(folder, "ec.key")
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ec_leaf)
    under = maker.certificate("workload", ec_leaf, signer=(top44, top44_key))
    cases.append(("a P-256 leaf under an ML-DSA authority", [under]))
    cases.append(("a HashML-DSA signature", [as_hash_ml_dsa(under)]))
    return roots, cases


def ml_leaf_under(maker, p384_key):
    signer_key = maker._path()
    with open(signer_key, "wb") as handle:
        handle.write(
            p384_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    authority = pem(root("P-384 root", p384_key, digest=hashes.SHA384))
    return maker.certificate("workload", maker.key(65), signer=(authority, signer_key))


def build():
    hour = timedelta(hours=1)
    authorities = {
        "P-256": (ec_key(), {}),
        "P-384": (ec_key(ec.SECP384R1), {"digest": hashes.SHA384}),
        "RSA-2048": (rsa_key(2048), {}),
        "RSA-3072": (rsa_key(3072), {"digest": hashes.SHA384}),
        "RSA-PSS": (rsa_key(3072), {"pss": True}),
        "RSA-1024": (rsa_key(1024), {}),
        "P-521": (ec_key(ec.SECP521R1), {"digest": hashes.SHA512}),
        "Ed25519": (ed25519.Ed25519PrivateKey.generate(), {}),
    }
    roots = {
        label: root(f"{label} root", key, **options)
        for label, (key, options) in authorities.items()
    }
    bundles = {"example.org": [pem(c) for c in roots.values()]}

    def leaf(label, key=None, **options):
        signer, signing = authorities[label]
        return certificate(
            "workload",
            key or ec_key(),
            f"{label} root",
            signer,
            **{**signing, **options},
        )

    def chain(label, mid_key, leaf_key):
        """A leaf and an intermediate of the same kind as their root."""
        signer, signing = authorities[label]
        mid = certificate(f"{label} mid", mid_key, f"{label} root", signer, ca=True, **signing)
        below = certificate("workload", leaf_key, f"{label} mid", mid_key, **signing)
        return below, mid

    cases = []
    good = {
        "P-256": chain("P-256", ec_key(), ec_key()),
        "P-384": chain("P-384", ec_key(ec.SECP384R1), ec_key(ec.SECP384R1)),
        "RSA-2048": chain("RSA-2048", rsa_key(2048), rsa_key(2048)),
        "RSA-3072": chain("RSA-3072", rsa_key(3072), rsa_key(3072)),
        "RSA-PSS": chain("RSA-PSS", rsa_key(2048), rsa_key(2048)),
    }
    for label, (below, mid) in good.items():
        cases.append((f"a {label} chain", [pem(below), pem(mid)]))
        cases.append(
            (f"a {label} chain with one signature bit changed", [flipped(below), pem(mid)])
        )

    direct = leaf("P-256")
    cases += [
        ("the other S of a good signature", [pem_of(other_s(direct))]),
        ("P-256 signing with SHA-384", [pem(leaf("P-256", digest=hashes.SHA384))]),
        ("P-384 signing with SHA-256", [pem(leaf("P-384", digest=hashes.SHA256))]),
        ("RSA signing with SHA-512", [pem(leaf("RSA-2048", digest=hashes.SHA512))]),
        (
            "another P-256 key signed it",
            [pem(certificate("workload", ec_key(), "P-256 root", ec_key()))],
        ),
        ("expired", [pem(leaf("P-256", start=NOW - 3 * hour, end=NOW - 2 * hour))]),
        ("not valid yet", [pem(leaf("P-256", start=NOW + 2 * hour, end=NOW + 3 * hour))]),
        ("another trust domain", [pem(leaf("P-256", uris=("spiffe://other.test/a",)))]),
        ("a CA certificate as the leaf", [pem(leaf("P-256", ca=True))]),
        ("no URI subject alternative name", [pem(leaf("P-256", uris=()))]),
        (
            "two URI subject alternative names",
            [pem(leaf("P-256", uris=(AGENT, "spiffe://example.org/b")))],
        ),
        ("a leaf with a 1024-bit RSA key", [pem(leaf("P-256", key=rsa_key(1024)))]),
        ("a leaf with a P-521 key", [pem(leaf("P-256", key=ec_key(ec.SECP521R1)))]),
        (
            "a leaf with an Ed25519 key",
            [pem(leaf("P-256", key=ed25519.Ed25519PrivateKey.generate()))],
        ),
        ("signed by a 1024-bit RSA authority", [pem(leaf("RSA-1024"))]),
        ("signed by a P-521 authority", [pem(leaf("P-521", digest=hashes.SHA256))]),
        ("signed by an Ed25519 authority", [pem(leaf("Ed25519"))]),
        ("an ECDSA signature with SHA-512", [pem(leaf("P-256", digest=hashes.SHA512))]),
        ("a SHA-1 signature", [with_sha1(leaf("RSA-2048"), authorities["RSA-2048"][0])]),
    ]
    with tempfile.TemporaryDirectory() as folder:
        ml_roots, ml_cases = ml_dsa_cases(folder, authorities["P-384"][0])
    bundles["example.org"] += ml_roots
    cases += ml_cases
    return bundles, cases


def judge(bundles, chain):
    reader = sp.PeerCertificate(
        {domain: "".join(certs).encode("ascii") for domain, certs in bundles.items()}
    )
    scope = {"extensions": {"tls": {"tls_used": True, "client_cert_chain": chain}}}
    try:
        return {"spiffeId": reader.read(scope, now=NOW)}
    except sp.SpiffeError as error:
        out = {"spiffeId": None, "reason": error.reason}
        if error.detail is not None:
            out["detail"] = error.detail
        return out


def vector(bundles, built):
    return {
        "description": (
            "Workload certificates with good and refused keys and signatures, and what every SDK "
            "reads from each: the SPIFFE ID, or the reason there is none, with the plain words "
            "(detail) when an algorithm or a key is not accepted. Made by "
            "svid_certificates_generate.py with vouch.identity.spiffe.PeerCertificate."
        ),
        "now": TEXT_NOW,
        "bundles": bundles,
        "cases": [{"name": n, "chain": chain, **judge(bundles, chain)} for n, chain in built],
    }


def main() -> None:
    if "--check" in sys.argv:
        with open(PATH, encoding="utf-8") as handle:
            current = json.load(handle)
        built = [(c["name"], c["chain"]) for c in current["cases"]]
        if vector(current["bundles"], built) != current:
            sys.exit("svid-certificates.json does not match the Python reference")
        return
    with open(PATH, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(vector(*build()), indent=2) + "\n")


if __name__ == "__main__":
    main()
