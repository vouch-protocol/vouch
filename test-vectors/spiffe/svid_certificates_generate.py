"""Make svid-certificates.json: which keys and signatures a workload certificate may use.

Every SDK accepts ECDSA P-256 and P-384 with SHA-256 or SHA-384, RSA
(PKCS #1 v1.5, or PSS with MGF1 of the same hash and a salt as long as the hash)
of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512,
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

import base64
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


def children(body):
    """The DER elements one after another in ``body``, each whole."""
    out, at = [], 0
    while at < len(body):
        size, head = body[at + 1], 2
        if size & 0x80:
            count = size & 0x7F
            size, head = int.from_bytes(body[at + 2 : at + 2 + count], "big"), 2 + count
        out.append(body[at : at + head + size])
        at += head + size
    return out


def inside(der):
    """The content of one DER element."""
    return der[2 + (der[1] & 0x7F if der[1] & 0x80 else 0) :]


def resigned(cert, algorithm, sign, *, spki=None):
    """``cert`` with another signature algorithm (and key), signed again by ``sign``."""
    tbs_body = inside(cert.tbs_certificate_bytes)
    fields = children(tbs_body)
    fields[2] = algorithm  # version, serial, then the signature algorithm
    if spki is not None:
        fields[6] = spki
    tbs = element(0x30, b"".join(fields))
    der = element(0x30, tbs + algorithm + element(0x03, b"\x00" + sign(tbs)))
    # As PEM text by hand: some of these are certificates no reader takes.
    body = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


def oid(text):
    return element(0x06, bytes.fromhex(text))


HASHES = {
    "SHA-1": ("2b0e03021a", hashes.SHA1),
    "SHA-256": ("608648016503040201", hashes.SHA256),
    "SHA-384": ("608648016503040202", hashes.SHA384),
}


def pss_algorithm(hash_name, mask_name, salt, *, null=True, bare=False):
    """RSASSA-PSS with these settings, each left out when None (its default).
    ``null``: hashes carry their NULL. ``bare``: no parameters at all."""
    if bare:
        return element(0x30, oid("2a864886f70d01010a"))

    def hash_id(label):
        return element(0x30, oid(HASHES[label][0]) + (b"\x05\x00" if null else b""))

    fields = b""
    if hash_name is not None:
        fields += element(0xA0, hash_id(hash_name))
    if mask_name is not None:
        fields += element(0xA1, element(0x30, oid("2a864886f70d010108") + hash_id(mask_name)))
    if salt is not None:
        number = salt.to_bytes((salt.bit_length() + 8) // 8 or 1, "big")
        fields += element(0xA2, element(0x02, number))
    return element(0x30, oid("2a864886f70d01010a") + element(0x30, fields))


def compressed_spki(key):
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    p256 = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
    return element(0x30, p256 + element(0x03, b"\x00" + point))


def rsa_with_exponent(exponent):
    """A 2048-bit RSA key with an unusual public exponent."""
    while True:
        numbers = rsa_key(2048).private_numbers()
        p, q = numbers.p, numbers.q
        try:
            d = pow(exponent, -1, (p - 1) * (q - 1))
        except ValueError:
            continue
        public = rsa.RSAPublicNumbers(exponent, p * q)
        return rsa.RSAPrivateNumbers(
            p, q, d, d % (p - 1), d % (q - 1), rsa.rsa_crt_iqmp(p, q), public
        ).private_key()


def setting_cases():
    """RSA-PSS settings, parameters, point forms, exponents and chain sizes: (roots, cases)."""
    roots, cases = [], []
    pss_key = rsa_key(2048)
    roots.append(pem(root("RSA-PSS settings root", pss_key)))

    def pss_leaf(hash_name, mask_name, salt, **form):
        """A leaf signed with RSA-PSS as named: the hash, the mask's hash and the
        salt. One left out (None) is its default: SHA-1, SHA-1 and 20."""
        plain = certificate("workload", ec_key(), "RSA-PSS settings root", pss_key)
        message_hash = HASHES[hash_name or "SHA-1"][1]
        mask_hash = HASHES[mask_name or "SHA-1"][1]
        size = padding.PSS.MAX_LENGTH if salt == "longest" else (20 if salt is None else salt)
        written = 222 if salt == "longest" else salt

        def sign(tbs):
            scheme = padding.PSS(mgf=padding.MGF1(mask_hash()), salt_length=size)
            return pss_key.sign(tbs, scheme, message_hash())

        return [resigned(plain, pss_algorithm(hash_name, mask_name, written, **form), sign)]

    cases += [
        ("an RSA-PSS signature written out by hand", pss_leaf("SHA-256", "SHA-256", 32)),
        ("an RSA-PSS signature that names no hash (so SHA-1)", pss_leaf(None, "SHA-256", 32)),
        (
            "an RSA-PSS signature with no parameters (so SHA-1)",
            pss_leaf(None, None, None, bare=True),
        ),
        ("an RSA-PSS signature that writes out its SHA-1 default", pss_leaf("SHA-1", None, None)),
        (
            "an RSA-PSS signature with SHA-1 written without NULL",
            pss_leaf("SHA-1", None, None, null=False),
        ),
        ("an RSA-PSS signature with SHA-256 and MGF1 with SHA-1", pss_leaf("SHA-256", "SHA-1", 32)),
        (
            "an RSA-PSS signature with SHA-384 and MGF1 with SHA-256",
            pss_leaf("SHA-384", "SHA-256", 48),
        ),
        ("an RSA-PSS signature with SHA-256 and no salt", pss_leaf("SHA-256", "SHA-256", 0)),
        (
            "an RSA-PSS signature with SHA-256 and the default salt",
            pss_leaf("SHA-256", "SHA-256", None),
        ),
        (
            "an RSA-PSS signature that writes out its default salt",
            pss_leaf("SHA-256", "SHA-256", 20),
        ),
        (
            "an RSA-PSS signature with SHA-256 and the longest salt",
            pss_leaf("SHA-256", "SHA-256", "longest"),
        ),
        (
            "an RSA-PSS signature whose hashes have no NULL",
            pss_leaf("SHA-256", "SHA-256", 32, null=False),
        ),
    ]

    # ECDSA takes no parameters, and PKCS #1 v1.5 NULL or none.
    ec_root_key = ec_key()
    roots.append(pem(root("Parameters root", ec_root_key)))
    plain = certificate("workload", ec_key(), "Parameters root", ec_root_key)
    with_number = element(0x30, oid("2a8648ce3d040302") + element(0x02, b"\x01"))

    def ec_sign(tbs):
        return ec_root_key.sign(tbs, ec.ECDSA(hashes.SHA256()))

    cases.append(
        ("an ECDSA signature algorithm with parameters", [resigned(plain, with_number, ec_sign)])
    )
    rsa_root_key = rsa_key(2048)
    roots.append(pem(root("No NULL root", rsa_root_key)))
    plain = certificate("workload", ec_key(), "No NULL root", rsa_root_key)

    def rsa_sign(tbs):
        return rsa_root_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())

    bare = element(0x30, oid("2a864886f70d01010b"))
    with_number = element(0x30, oid("2a864886f70d01010b") + element(0x02, b"\x01"))
    cases += [
        ("an RSA signature algorithm without its NULL", [resigned(plain, bare, rsa_sign)]),
        ("an RSA signature algorithm with parameters", [resigned(plain, with_number, rsa_sign)]),
    ]

    # A P-256 key written in the short (compressed) form.
    ecdsa_sha256 = bytes.fromhex("300a06082a8648ce3d040302")
    leaf_key = ec_key()
    plain = certificate("workload", leaf_key, "Parameters root", ec_root_key)
    cases.append(
        (
            "a leaf with a compressed P-256 key",
            [resigned(plain, ecdsa_sha256, ec_sign, spki=compressed_spki(leaf_key))],
        )
    )
    short_key = ec_key()
    full = root("Compressed root", short_key)

    def short_sign(tbs):
        return short_key.sign(tbs, ec.ECDSA(hashes.SHA256()))

    roots.append(resigned(full, ecdsa_sha256, short_sign, spki=compressed_spki(short_key)))
    under = certificate("workload", ec_key(), "Compressed root", short_key)
    cases.append(("signed by an authority with a compressed P-256 key", [pem(under)]))

    # An RSA key whose public exponent is past what every TLS library takes.
    odd_key = rsa_with_exponent(2**40 + 1)
    roots.append(pem(root("Odd exponent root", odd_key)))
    under = certificate("workload", ec_key(), "Odd exponent root", odd_key)
    cases.append(("signed by an RSA authority with public exponent 2^40 + 1", [pem(under)]))

    # A chain may hold up to 64 certificates; those not on the path are ignored.
    mid_key = ec_key()
    mid = certificate("Parameters mid", mid_key, "Parameters root", ec_root_key, ca=True)
    below = certificate("workload", ec_key(), "Parameters mid", mid_key)
    other = pem(root("Unrelated root", ec_key()))
    cases += [
        ("a chain of ten certificates", [pem(below), pem(mid)] + [other] * 8),
        ("a chain of 64 certificates", [pem(below), pem(mid)] + [other] * 62),
        ("a chain of 65 certificates", [pem(below), pem(mid)] + [other] * 63),
    ]
    return roots, cases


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
        article = "an" if label.startswith("RSA") else "a"
        cases.append((f"{article} {label} chain", [pem(below), pem(mid)]))
        cases.append(
            (f"{article} {label} chain with one signature bit changed", [flipped(below), pem(mid)])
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
    more_roots, more_cases = setting_cases()
    bundles["example.org"] += more_roots
    cases += more_cases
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
