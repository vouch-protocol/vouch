"""Regenerate the SPIFFE vectors.

binding.json: one VouchSpiffeBinding signed by a fixed test key at a fixed
time. Ed25519 signatures are deterministic, so every language that issues the
same binding from the same inputs must produce these exact bytes.

binding-methods.json: which verificationMethod speaks for a binding's agent.
Every signature in it is a real one by the agent's key; the cases differ in the
method the proof names.

svid-chains.json: X.509-SVID chains every SDK must accept or refuse alike
when it checks them against the bundle, at the vector's fixed time. They
cover who may sign an SVID: a CA, within its path length and name
constraints. A workload's own SVID key signs nothing. The certificates use
fresh keys on each run; only the verdicts are fixed. The file is append-only:
a case already in svid-chains.json keeps its certificates byte for byte (they are
the interop contract), and only a case with a new name gets new certificates.

Run from the repository root: python3 test-vectors/spiffe/generate.py
"""

import base64
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import Signer  # noqa: E402
from vouch.did.key import did_key_from_ed25519_public  # noqa: E402
from vouch.identity.spiffe import issue_binding  # noqa: E402

SEED = bytes(range(32))  # a test key: never use it for anything else
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
SPIFFE_ID = "spiffe://example.org/ns/prod/sa/agent"
CREDENTIAL_ID = "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42"
LIFETIME = 86400


def main() -> None:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    did = did_key_from_ed25519_public(raw)
    private_jwk = jwk.JWK.from_pyca(key).export_private()
    signer = Signer(private_key=private_jwk, did=did)
    # The Ed25519 proof alone, so that every SDK makes it byte for byte: an
    # ML-DSA signature is new each time (bindings.json checks bindings with
    # both proofs).
    binding = issue_binding(
        signer,
        SPIFFE_ID,
        now=NOW,
        valid_seconds=LIFETIME,
        credential_id=CREDENTIAL_ID,
        post_quantum=False,
    )
    vector = {
        "description": "A VouchSpiffeBinding issued from these inputs; every SDK must produce it byte for byte.",
        "ed25519Seed": base64.b64encode(SEED).decode("ascii"),
        "did": did,
        "verificationMethod": signer.verification_method_id(),
        "now": "2026-12-01T12:00:00Z",
        "lifetimeSeconds": LIFETIME,
        "credentialId": CREDENTIAL_ID,
        "spiffeId": SPIFFE_ID,
        "binding": binding,
    }
    path = os.path.join(os.path.dirname(__file__), "binding.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    binding_methods(key, did)
    svid_chains()


def binding_methods(key, did) -> None:
    """Write binding-methods.json: bindings signed by the agent's own key, each
    naming another verificationMethod."""
    from vouch.crypto import data_integrity
    from vouch.crypto.multikey import encode_ed25519_public

    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    web, value = "did:web:agent.example.org", did[len("did:key:") :]
    other = "did:key:z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2"
    cases = []

    def add(name, agent, method, valid):
        binding = {
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://vouch-protocol.com/contexts/v1",
            ],
            "type": ["VerifiableCredential", "VouchSpiffeBinding"],
            "id": CREDENTIAL_ID,
            "issuer": agent,
            "validFrom": "2026-12-01T12:00:00Z",
            "validUntil": "2026-12-02T12:00:00Z",
            "credentialSubject": {
                "id": agent,
                "spiffeId": SPIFFE_ID,
                "trustDomain": "example.org",
            },
        }
        binding["proof"] = data_integrity.build_proof(binding, key, method, created=NOW)
        reason = None if valid else "binding_malformed"
        cases.append({"name": name, "binding": binding, "valid": valid, "reason": reason})

    add("a did:key by its key value", did, f"{did}#{value}", True)
    add("a did:key by #key-1", did, f"{did}#key-1", True)
    add("a did:key with another fragment", did, f"{did}#key-2", False)
    add("a did:key with no fragment", did, did, False)
    add("a did:key with an empty fragment", did, f"{did}#", False)
    add("a did:key with another key's value", did, f"{did}#{other[len('did:key:') :]}", False)
    add("another did:key", did, f"{other}#{value}", False)
    add("a did:web by #key-1", web, f"{web}#key-1", True)
    add("a did:web by another name", web, f"{web}#workload", True)
    add("another did:web", web, "did:web:other.example.org#key-1", False)
    add("a did:web with a path", web, f"{web}:users#key-1", False)
    add("a did:web in other letters", web, "did:web:Agent.example.org#key-1", False)
    vector = {
        "description": (
            "Which verificationMethod speaks for a binding's agent. Every binding is signed by "
            "the agent's own key; verify each at `now` with publicKey, and the answer is `valid` "
            "and `reason`. A did:key agent names its key by value or as #key-1; any other agent "
            "names a method of its own DID."
        ),
        "now": "2026-12-01T12:00:00Z",
        "publicKey": encode_ed25519_public(raw),
        "cases": cases,
    }
    path = os.path.join(os.path.dirname(__file__), "binding-methods.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")


def _cert(
    subject,
    issuer_name,
    public_key,
    signing_key,
    *,
    ca,
    path_length=None,
    usage=None,
    uri=None,
    permitted_uris=None,
    basic_constraints=True,
    extensions=(),
    name_constraints=None,
    name_constraints_critical=True,
    extra_sans=(),
    not_before=None,
    not_after=None,
):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, text)])

    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer_name))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - timedelta(days=30))
        .not_valid_after(not_after or NOW + timedelta(days=3650))
    )
    if basic_constraints:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length), critical=True
        )
    if usage is None:
        usage = {"key_cert_sign": True, "crl_sign": True} if ca else {"digital_signature": True}
    flags = dict(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    flags.update(usage)
    builder = builder.add_extension(x509.KeyUsage(**flags), critical=True)
    if uri:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri), *extra_sans]),
            critical=False,
        )
    if permitted_uris is not None:
        builder = builder.add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.UniformResourceIdentifier(u) for u in permitted_uris],
                excluded_subtrees=None,
            ),
            critical=True,
        )
    if name_constraints is not None:
        permitted, excluded = name_constraints
        builder = builder.add_extension(
            x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=excluded),
            critical=name_constraints_critical,
        )
    for value, critical in extensions:
        builder = builder.add_extension(value, critical=critical)
    return builder.sign(signing_key, hashes.SHA256())


def svid_chains() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def key():
        return ec.generate_private_key(ec.SECP256R1())

    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    td = "spiffe://example.org"
    root_key = key()
    root = _cert("example.org", "example.org", root_key.public_key(), root_key, ca=True)
    narrow_key = key()
    narrow_root = _cert(
        "narrow root", "narrow root", narrow_key.public_key(), narrow_key, ca=True, path_length=0
    )

    def mid(label, signing_key=root_key, issuer="example.org", **kw):
        k = key()
        return k, _cert(label, issuer, k.public_key(), signing_key, **kw)

    def leaf(label, issuer, signing_key, uri=SPIFFE_ID, **kw):
        k = key()
        return k, _cert(label, issuer, k.public_key(), signing_key, ca=False, uri=uri, **kw)

    cases = []
    path = os.path.join(os.path.dirname(__file__), "svid-chains.json")
    existing = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            existing = {c["name"]: c for c in json.load(f)["cases"]}

    def case(name, chain, bundle, accept, note, reason="svid_untrusted"):
        if name in existing:
            cases.append(existing[name])
            return
        entry = {
            "name": name,
            "note": note,
            "chain": [pem(c) for c in chain],
            "bundle": [pem(c) for c in bundle],
        }
        if accept:
            entry["spiffeId"] = accept
        else:
            entry["reason"] = reason
        cases.append(entry)

    good_mid_key, good_mid = mid("intermediate", ca=True, path_length=0)
    _, good_leaf = leaf("agent", "intermediate", good_mid_key)
    case(
        "intermediate",
        [good_leaf, good_mid],
        [root],
        SPIFFE_ID,
        "A leaf under a CA intermediate verifies.",
    )

    workload_key, workload = leaf("attacker", "example.org", root_key, uri=td + "/attacker")
    _, forged = leaf("victim", "attacker", workload_key, uri=td + "/payments")
    case(
        "workload_signs_workload",
        [forged, workload],
        [root],
        None,
        "A workload's own SVID is not a CA, so a certificate it signs is untrusted.",
    )

    nobc_key, nobc = mid("no basic constraints", ca=True, basic_constraints=False)
    _, nobc_leaf = leaf("agent", "no basic constraints", nobc_key)
    case(
        "intermediate_without_basic_constraints",
        [nobc_leaf, nobc],
        [root],
        None,
        "An intermediate must say it is a CA.",
    )

    deep_key, deep = mid("deep", signing_key=narrow_key, issuer="narrow root", ca=True)
    _, deep_leaf = leaf("agent", "deep", deep_key)
    case(
        "path_length_exceeded",
        [deep_leaf, deep],
        [narrow_root],
        None,
        "The root allows no intermediate (pathLenConstraint 0).",
    )

    other_key, other = mid("other.org only", ca=True, permitted_uris=["other.org"])
    _, other_leaf = leaf("agent", "other.org only", other_key)
    case(
        "name_constraints_not_permitted",
        [other_leaf, other],
        [root],
        None,
        "The intermediate may only sign SPIFFE IDs in other.org.",
    )

    own_key, own = mid("example.org only", ca=True, permitted_uris=["example.org"])
    _, own_leaf = leaf("agent", "example.org only", own_key)
    case(
        "name_constraints_permitted",
        [own_leaf, own],
        [root],
        SPIFFE_ID,
        "The intermediate may sign SPIFFE IDs in example.org.",
    )

    _, signing_leaf = leaf(
        "agent", "example.org", root_key, usage={"digital_signature": True, "key_cert_sign": True}
    )
    case(
        "leaf_may_sign_certificates",
        [signing_leaf],
        [root],
        None,
        "An SVID leaf may not carry keyCertSign.",
    )

    _, other_td = leaf("agent", "example.org", root_key, uri="spiffe://other.org/payments")
    case(
        "cross_trust_domain",
        [other_td],
        [root],
        None,
        "The example.org bundle cannot vouch for a SPIFFE ID in other.org.",
        reason="trust_domain_not_accepted",
    )

    _, no_sign = leaf("agent", "example.org", root_key, usage={"key_encipherment": True})
    case(
        "leaf_without_digital_signature",
        [no_sign],
        [root],
        None,
        "An SVID leaf's key must be allowed to sign (digitalSignature).",
        reason="svid_malformed",
    )

    from cryptography import x509 as _x509

    policy_key, policy_mid = mid(
        "explicit policy",
        ca=True,
        extensions=[
            (
                _x509.PolicyConstraints(require_explicit_policy=0, inhibit_policy_mapping=None),
                True,
            )
        ],
    )
    _, policy_leaf = leaf("agent", "explicit policy", policy_key)
    case(
        "critical_policy_constraints",
        [policy_leaf, policy_mid],
        [root],
        None,
        "An intermediate requires an explicit certificate policy no certificate carries.",
    )

    bare_key = key()
    bare_root = _cert(
        "no basic constraints root",
        "no basic constraints root",
        bare_key.public_key(),
        bare_key,
        ca=True,
        basic_constraints=False,
    )
    _, bare_leaf = leaf("agent", "no basic constraints root", bare_key)
    case(
        "root_without_basic_constraints",
        [bare_leaf],
        [bare_root],
        None,
        "A bundle certificate must say it is a CA, like every other signer.",
    )

    odd = (
        _x509.UnrecognizedExtension(_x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"),
        True,
    )
    odd_key, odd_mid = mid("unknown critical", ca=True, extensions=[odd])
    _, odd_leaf = leaf("agent", "unknown critical", odd_key)
    case(
        "intermediate_unknown_critical_extension",
        [odd_leaf, odd_mid],
        [root],
        None,
        "An intermediate carries a critical extension this check does not read.",
    )

    _, odd_svid = leaf("agent", "example.org", root_key, extensions=[odd])
    case(
        "leaf_unknown_critical_extension",
        [odd_svid],
        [root],
        None,
        "A leaf carries a critical extension this check does not read.",
    )

    nosign_key, nosign = mid("no key cert sign", ca=True, usage={"digital_signature": True})
    _, nosign_leaf = leaf("agent", "no key cert sign", nosign_key)
    case(
        "intermediate_without_key_cert_sign",
        [nosign_leaf, nosign],
        [root],
        None,
        "An intermediate whose key usage lacks keyCertSign cannot sign certificates.",
    )

    import ipaddress

    def nc_case(name, note, nc, extra=(), accept=False, reason="svid_untrusted", critical=True):
        nc_key, nc_mid = mid(
            name + " intermediate",
            ca=True,
            name_constraints=nc,
            name_constraints_critical=critical,
        )
        k = key()
        leaf_cert = _cert(
            "agent",
            name + " intermediate",
            k.public_key(),
            nc_key,
            ca=False,
            uri=SPIFFE_ID,
            extra_sans=list(extra),
        )
        case(name, [leaf_cert, nc_mid], [root], SPIFFE_ID if accept else None, note, reason)

    uri_name, dns_name, ip_name = (
        _x509.UniformResourceIdentifier,
        _x509.DNSName,
        _x509.IPAddress,
    )
    ten = ip_name(ipaddress.ip_network("10.0.0.0/8"))
    nc_case(
        "name_constraints_uri_trailing_dot",
        "A URI constraint written with a trailing dot never matches (Go cannot even parse it).",
        ([uri_name("example.org.")], None),
    )
    nc_case(
        "name_constraints_ip_permitted_leaf_has_ip",
        "The intermediate constrains IP addresses and the leaf carries one: refused, as the check reads no IP names.",
        ([ten], None),
        extra=[ip_name(ipaddress.ip_address("10.1.2.3"))],
    )
    nc_case(
        "name_constraints_ip_excluded_leaf_has_ip",
        "The intermediate excludes an IP range and the leaf carries an address outside it: still refused.",
        (None, [ten]),
        extra=[ip_name(ipaddress.ip_address("192.168.1.1"))],
    )
    nc_case(
        "name_constraints_ip_leaf_has_none",
        "An IP constraint on a leaf with no IP name constrains nothing.",
        ([ten], None),
        accept=True,
    )
    nc_case(
        "name_constraints_dns_leaf_trailing_dot",
        "A leaf DNS name with a trailing dot is refused when DNS names are constrained.",
        ([dns_name("example.org")], None),
        extra=[dns_name("x.example.org.")],
    )
    nc_case(
        "name_constraints_dns_leaf_in_subtree",
        "A leaf DNS name inside the permitted DNS subtree is accepted.",
        ([dns_name("example.org")], None),
        extra=[dns_name("x.example.org")],
        accept=True,
    )

    from cryptography.x509.oid import NameOID

    other_name = _x509.OtherName(_x509.ObjectIdentifier("1.3.6.1.4.1.99999.2"), b"\x0c\x01x")
    nc_case(
        "name_constraints_critical_unread_kind",
        "A critical name constraint on a kind of name the check does not read (an otherName) refuses the chain.",
        ([other_name, uri_name("example.org")], None),
    )
    directory = _x509.DirectoryName(
        _x509.Name([_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "example")])
    )
    nc_case(
        "name_constraints_noncritical_unread_kind",
        "A non-critical name constraint on a kind of name the check does not read (a directory name) is ignored.",
        ([directory, uri_name("example.org")], None),
        accept=True,
        critical=False,
    )

    # Only the path to the bundle counts: certificates the peer sent that are
    # not on it are ignored, and the intermediates may come in any order.
    stale_key = key()
    stale_ca = _cert(
        "stale unrelated CA",
        "stale unrelated CA",
        stale_key.public_key(),
        stale_key,
        ca=True,
        not_before=NOW - timedelta(days=400),
        not_after=NOW - timedelta(days=30),
    )
    case(
        "expired_extra_certificate_at_the_end",
        [good_leaf, good_mid, stale_ca],
        [root],
        SPIFFE_ID,
        "An expired CA the peer sent that is not on the path to the bundle is ignored.",
    )
    upper_key, upper = mid("upper", ca=True, path_length=1)
    lower_key, lower = mid("lower", signing_key=upper_key, issuer="upper", ca=True, path_length=0)
    _, lower_leaf = leaf("agent", "lower", lower_key)
    case(
        "intermediates_out_of_order",
        [lower_leaf, upper, lower],
        [root],
        SPIFFE_ID,
        "The intermediates may come in any order.",
    )
    old_key, old_mid = mid(
        "expired intermediate",
        ca=True,
        path_length=0,
        not_before=NOW - timedelta(days=400),
        not_after=NOW - timedelta(days=30),
    )
    _, old_leaf = leaf("agent", "expired intermediate", old_key)
    case(
        "expired_intermediate_on_the_path",
        [old_leaf, old_mid],
        [root],
        None,
        "An intermediate on the path to the bundle must be inside its window.",
    )

    vector = {
        "description": (
            "X.509-SVID chains checked against their bundle at `now`: every SDK must accept "
            "the ones with a spiffeId and refuse the ones with a reason."
        ),
        "now": "2026-12-01T12:00:00Z",
        "trustDomain": "example.org",
        "cases": cases,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
