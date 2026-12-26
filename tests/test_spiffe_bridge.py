"""The SPIFFE bridge: SPIFFE IDs, X.509-SVIDs and JWT-SVIDs, the signed
binding between a SPIFFE ID and an agent DID, and the guard option that
accepts a credential only from the workload its issuer is bound to.

Adversarial by default: wrong SPIFFE ID, expired SVID, a binding signed by
another key, a trust domain mismatch, tampering, replay from another
workload. SVIDs are generated per test, and the Workload API tests run
against a fake Workload API speaking the real gRPC protocol.
"""

from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest
from _guard_kit import TARGET, guard, identity
from _spiffe_kit import NOW, Authority, der

from vouch.guard import Call
from vouch.identity import spiffe as sp

PEER = "spiffe://example.org/ns/prod/sa/agent"
OTHER_PEER = "spiffe://example.org/ns/prod/sa/intruder"


def binding(signer, spiffe_id=PEER, **kw):
    kw.setdefault("now", NOW)
    return sp.issue_binding(signer, spiffe_id, **kw)


# ---------------------------------------------------------------------------
# SPIFFE IDs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "spiffe://example.org",
        "spiffe://example.org/ns/prod/sa/agent",
        "spiffe://a-b_c.d/x.y-z_1",
    ],
)
def test_well_formed_spiffe_ids_parse(value):
    parsed = sp.parse_spiffe_id(value)
    assert str(parsed) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "spiffe:/example.org/x",
        "SPIFFE://example.org/x",
        "https://example.org/x",
        "spiffe://Example.org/x",
        "spiffe://example.org/x/",
        "spiffe://example.org//x",
        "spiffe://example.org/./x",
        "spiffe://example.org/../x",
        "spiffe://example.org:8443/x",
        "spiffe://user@example.org/x",
        "spiffe://example.org/x?q=1",
        "spiffe://example.org/x#f",
        "spiffe://example.org/x y",
        "spiffe:///x",
        "spiffe://example.org/" + "a" * 2100,
        None,
        42,
    ],
)
def test_malformed_spiffe_ids_are_refused(value):
    with pytest.raises(sp.SpiffeError) as info:
        sp.parse_spiffe_id(value)
    assert info.value.reason == sp.REASON_SPIFFE_ID_MALFORMED


# ---------------------------------------------------------------------------
# X.509-SVIDs
# ---------------------------------------------------------------------------


def test_a_good_x509_svid_gives_its_spiffe_id():
    ca = Authority()
    leaf, _ = ca.svid()
    facts = sp.x509_svid_facts([leaf], bundle=[ca.cert], trust_domain="example.org", now=NOW)
    assert facts.spiffe_id == PEER
    assert facts.kind == "x509"
    assert sp.peer_spiffe_id(der(leaf), bundle=[ca.cert], now=NOW) == PEER


def test_an_expired_svid_is_refused():
    ca = Authority()
    leaf, _ = ca.svid(not_before=NOW - timedelta(hours=2), not_after=NOW - timedelta(seconds=1))
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, now=NOW)
    assert info.value.reason == sp.REASON_SVID_EXPIRED


def test_an_svid_not_valid_yet_is_refused():
    ca = Authority()
    leaf, _ = ca.svid(not_before=NOW + timedelta(minutes=1))
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, now=NOW)
    assert info.value.reason == sp.REASON_SVID_NOT_YET_VALID


def test_an_svid_from_another_authority_is_untrusted():
    ca, rogue = Authority(), Authority()
    leaf, _ = rogue.svid()
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, bundle=[ca.cert], now=NOW)
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED


def test_an_svid_of_another_trust_domain_is_refused():
    other = Authority("evil.example")
    leaf, _ = other.svid()
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, bundle=[other.cert], trust_domain="example.org", now=NOW)
    assert info.value.reason == sp.REASON_TRUST_DOMAIN


@pytest.mark.parametrize(
    "kw",
    [
        {"uris": [PEER, OTHER_PEER]},
        {"uris": []},
        {"uris": ["spiffe://example.org"]},
        {"uris": ["https://example.org/agent"]},
        {"ca": True},
    ],
)
def test_malformed_leaves_are_refused(kw):
    leaf, _ = Authority().svid(**kw)
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, now=NOW)
    assert info.value.reason == sp.REASON_SVID_MALFORMED


def test_garbage_is_not_an_svid():
    for value in (
        b"",
        b"not a certificate",
        b"0\x82\xff\xff",
        "-----BEGIN CERTIFICATE-----\nxx",
        7,
    ):
        with pytest.raises(sp.SpiffeError) as info:
            sp.x509_svid_facts(value, now=NOW)
        assert info.value.reason == sp.REASON_SVID_MALFORMED


def test_a_chain_through_an_intermediate_verifies(monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    root = Authority()
    mid_key = ec.generate_private_key(ec.SECP256R1())
    mid = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "mid")]))
        .issuer_name(root.cert.subject)
        .public_key(mid_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root.key, hashes.SHA256())
    )
    issuer = Authority()
    issuer.key, issuer.cert = mid_key, mid
    leaf, _ = issuer.svid()
    facts = sp.x509_svid_facts(der(leaf) + der(mid), bundle=[root.cert], now=NOW)
    assert facts.spiffe_id == PEER
    # Without the intermediate the leaf does not reach the root.
    with pytest.raises(sp.SpiffeError):
        sp.x509_svid_facts(der(leaf), bundle=[root.cert], now=NOW)


def _ca_cert(issuer_key, issuer_name, *, ca=True, key_cert_sign=True, uri=None):
    """(certificate, key) signed by ``issuer_key``; a CA unless ``ca`` is False."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "signer")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if uri:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256()), key


def test_a_workload_cannot_sign_an_svid_for_another_workload():
    from cryptography.hazmat.primitives import serialization

    root = Authority()
    attacker, attacker_key = root.svid("/attacker")
    assert sp.x509_svid_facts(attacker, bundle=[root.cert], now=NOW).spiffe_id.endswith("/attacker")
    issuer = Authority()
    issuer.key, issuer.cert = attacker_key, attacker
    forged, _ = issuer.svid("/payments")
    for presented in (
        [forged, attacker],
        der(forged) + der(attacker),
        b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (forged, attacker)),
    ):
        with pytest.raises(sp.SpiffeError) as info:
            sp.x509_svid_facts(presented, bundle=[root.cert], trust_domain="example.org", now=NOW)
        assert info.value.reason == sp.REASON_SVID_UNTRUSTED
    with pytest.raises(sp.SpiffeError):
        sp.peer_spiffe_id(der(forged) + der(attacker), bundle=[root.cert], now=NOW)


def test_an_intermediate_that_may_not_sign_certificates_is_untrusted():
    root = Authority()
    mid, mid_key = _ca_cert(root.key, root.cert.subject, key_cert_sign=False)
    issuer = Authority()
    issuer.key, issuer.cert = mid_key, mid
    leaf, _ = issuer.svid()
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts([leaf, mid], bundle=[root.cert], now=NOW)
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED
    good, good_key = _ca_cert(root.key, root.cert.subject)
    issuer.key, issuer.cert = good_key, good
    leaf, _ = issuer.svid()
    assert sp.x509_svid_facts([leaf, good], bundle=[root.cert], now=NOW).spiffe_id == PEER


def test_only_the_path_to_the_bundle_counts():
    """Intermediates in any order are found, and a certificate off the path is
    ignored whatever its window (the shared vectors pin the rest)."""
    root = Authority()
    upper, upper_key = _ca_cert(root.key, root.cert.subject)
    lower, lower_key = _ca_cert(upper_key, upper.subject)
    issuer = Authority()
    issuer.key, issuer.cert = lower_key, lower
    leaf, _ = issuer.svid()
    assert sp.x509_svid_facts([leaf, upper, lower], bundle=[root.cert], now=NOW).spiffe_id == PEER
    # An expired CA that even shares the root's name, sent along: ignored.
    stale = Authority(now=NOW - timedelta(days=400))
    assert sp._not_after(stale.cert) < NOW
    chain = [leaf, stale.cert, lower, upper]
    assert sp.x509_svid_facts(chain, bundle=[root.cert], now=NOW).spiffe_id == PEER


def test_a_crowd_of_lookalike_signers_cannot_make_the_search_explode():
    import time

    from cryptography.hazmat.primitives.asymmetric import ec

    root = Authority()
    signer, signer_key = _ca_cert(root.key, root.cert.subject)
    # Forty CAs that all name themselves like the real signer: every one looks
    # like a possible issuer, none is.
    crowd = [
        _ca_cert(ec.generate_private_key(ec.SECP256R1()), signer.subject)[0] for _ in range(40)
    ]
    issuer = Authority()
    issuer.key, issuer.cert = signer_key, signer
    leaf, _ = issuer.svid()
    start = time.monotonic()
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts([leaf, *crowd], bundle=[root.cert], now=NOW)
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED
    assert time.monotonic() - start < 5


def test_a_bare_certificate_bundle_vouches_only_for_its_own_trust_domain():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    # The kit's CA names its trust domain in a SPIFFE URI SAN (spiffe://example.org).
    root = Authority()
    other, _ = root.svid(uris=["spiffe://b.org/payments"])
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(other, bundle=[root.cert], now=NOW)
    assert info.value.reason == sp.REASON_TRUST_DOMAIN
    own, _ = root.svid()
    assert sp.x509_svid_facts(own, bundle=[root.cert], now=NOW).spiffe_id == PEER

    # A CA that names no trust domain: the caller must say which one it is for.
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "A CA")])
    bare = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    issuer = Authority()
    issuer.key, issuer.cert = key, bare
    leaf, _ = issuer.svid()
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(leaf, bundle=[bare], now=NOW)
    assert info.value.reason == sp.REASON_TRUST_DOMAIN
    assert sp.x509_svid_facts(leaf, bundle=[bare], trust_domain="example.org", now=NOW)


def test_a_leaf_whose_key_may_not_sign_is_malformed():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    root = Authority()
    key = ec.generate_private_key(ec.SECP256R1())
    base = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "w")]))
        .issuer_name(root.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(minutes=5))
        .not_valid_after(NOW + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(PEER)]), critical=False
        )
    )
    no_usage = base.sign(root.key, hashes.SHA256())
    with pytest.raises(sp.SpiffeError) as info:
        sp.x509_svid_facts(no_usage, bundle=[root.cert], now=NOW)
    assert info.value.reason == sp.REASON_SVID_MALFORMED


def _svid_chain_vectors():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    return json.loads((root / "test-vectors/spiffe/svid-chains.json").read_text())


@pytest.mark.parametrize("case", _svid_chain_vectors()["cases"], ids=lambda c: c["name"])
def test_the_svid_chain_vectors(case):
    from datetime import datetime

    vector = _svid_chain_vectors()
    at = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    chain = "".join(case["chain"]).encode("ascii")
    bundle = "".join(case["bundle"]).encode("ascii")
    if "spiffeId" in case:
        facts = sp.x509_svid_facts(chain, bundle=bundle, trust_domain=vector["trustDomain"], now=at)
        assert facts.spiffe_id == case["spiffeId"]
    else:
        with pytest.raises(sp.SpiffeError) as info:
            sp.x509_svid_facts(chain, bundle=bundle, trust_domain=vector["trustDomain"], now=at)
        assert info.value.reason == case["reason"], case["note"]


def test_without_a_bundle_only_the_leaf_window_counts():
    """With no bundle the intermediates are not looked at, so an expired one
    after a leaf inside its window does not stop the leaf being read."""
    from datetime import datetime

    vector = _svid_chain_vectors()
    case = next(c for c in vector["cases"] if c["name"] == "expired_intermediate_on_the_path")
    at = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    facts = sp.x509_svid_facts("".join(case["chain"]).encode("ascii"), now=at)
    assert facts.spiffe_id == "spiffe://example.org/ns/prod/sa/agent"


# ---------------------------------------------------------------------------
# The binding credential
# ---------------------------------------------------------------------------


def test_a_binding_verifies_for_anyone_with_the_did():
    did, signer = identity()
    b = binding(signer)
    assert b["type"] == ["VerifiableCredential", sp.BINDING_TYPE]
    assert b["issuer"] == did and b["credentialSubject"] == {
        "id": did,
        "spiffeId": PEER,
        "trustDomain": "example.org",
    }
    check = sp.verify_binding(b, now=NOW)
    assert check.valid and check.did == did and check.spiffe_id == PEER


def test_a_binding_from_checked_svid_facts():
    _, signer = identity()
    ca = Authority()
    leaf, _ = ca.svid()
    facts = sp.x509_svid_facts(leaf, bundle=[ca.cert], now=NOW)
    b = sp.issue_binding(signer, facts, now=NOW)
    assert sp.verify_binding(b, now=NOW).valid


def test_an_expired_svid_cannot_be_bound():
    _, signer = identity()
    facts = sp.SvidFacts(PEER, "x509", not_after=NOW - timedelta(seconds=1))
    with pytest.raises(sp.SpiffeError) as info:
        sp.issue_binding(signer, facts, now=NOW)
    assert info.value.reason == sp.REASON_SVID_EXPIRED


def test_binding_lifetimes_are_bounded():
    _, signer = identity()
    for bad in (0, -1, sp.MAX_BINDING_SECONDS + 1, 1.5, True):
        with pytest.raises(ValueError):
            binding(signer, valid_seconds=bad)
    with pytest.raises(sp.SpiffeError):
        binding(signer, spiffe_id="spiffe://example.org")  # a trust domain is no workload


def test_a_binding_signed_by_another_key_is_refused():
    did, signer = identity()
    _, other = identity()
    b = binding(signer)
    forged = binding(other)
    # The forger keeps the victim's DID and its own signature.
    forged["issuer"] = did
    forged["credentialSubject"]["id"] = did
    forged["proof"]["verificationMethod"] = did + "#" + did.split(":")[-1]
    assert sp.verify_binding(forged, now=NOW).reason == sp.REASON_BINDING_SIGNATURE
    # A key handed in for a did:key must be the DID's own.
    assert (
        sp.verify_binding(b, public_key=other.get_public_key_multikey(), now=NOW).reason
        == sp.REASON_BINDING_SIGNATURE
    )


def test_a_tampered_binding_is_refused():
    _, signer = identity()
    b = binding(signer)
    for path, value in (
        (("credentialSubject", "spiffeId"), OTHER_PEER),
        (("validUntil",), "2027-12-01T12:00:00Z"),
        (("id",), "urn:uuid:00000000-0000-0000-0000-000000000000"),
    ):
        t = copy.deepcopy(b)
        node = t
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        assert sp.verify_binding(t, now=NOW).reason == sp.REASON_BINDING_SIGNATURE, path


def test_a_binding_must_speak_for_its_own_issuer():
    did, signer = identity()
    other_did, _ = identity()
    b = binding(signer)
    b["credentialSubject"]["id"] = other_did
    assert sp.verify_binding(b, now=NOW).reason == sp.REASON_BINDING_WRONG_AGENT


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(type=["VerifiableCredential"]),
        lambda b: b.update(type="VouchSpiffeBinding"),
        lambda b: b["credentialSubject"].update(trustDomain="evil.example"),
        lambda b: b["credentialSubject"].update(spiffeId="spiffe://example.org"),
        lambda b: b["credentialSubject"].update(spiffeId="not a spiffe id"),
        lambda b: b.update(validFrom="yesterday"),
        lambda b: b.pop("validUntil"),
        lambda b: b.pop("proof"),
        lambda b: b.update(proof=[b["proof"]]),
        lambda b: b["proof"].update(proofPurpose="authentication"),
        lambda b: b["proof"].update(verificationMethod="did:key:z6Mkother#z6Mkother"),
        lambda b: b.update(issuer="not-a-did"),
        # Text that is not valid Unicode.
        lambda b: b["proof"].update(verificationMethod=b["proof"]["verificationMethod"] + "\ud800"),
        lambda b: b["proof"].update(proofPurpose="assertionMethod\ud800"),
        lambda b: b["proof"].update(cryptosuite="eddsa-jcs-2022\ud800"),
    ],
)
def test_malformed_bindings_are_refused(mutate):
    _, signer = identity()
    b = binding(signer)
    mutate(b)
    assert sp.verify_binding(b, now=NOW).reason == sp.REASON_BINDING_MALFORMED
    assert sp.verify_binding("not a dict", now=NOW).reason == sp.REASON_BINDING_MALFORMED


def test_a_binding_window_is_enforced():
    _, signer = identity()
    b = binding(signer, valid_seconds=3600)
    assert sp.verify_binding(b, now=NOW + timedelta(hours=2)).reason == sp.REASON_BINDING_EXPIRED
    assert (
        sp.verify_binding(b, now=NOW - timedelta(minutes=5)).reason
        == sp.REASON_BINDING_NOT_YET_VALID
    )
    assert sp.verify_binding(b, now=NOW + timedelta(hours=2), check_window=False).valid


def test_a_binding_longer_than_the_cap_is_refused():
    _, signer = identity()
    b = binding(signer, valid_seconds=7 * 86400)
    assert (
        sp.verify_binding(b, now=NOW, max_lifetime_seconds=86400).reason
        == sp.REASON_BINDING_TOO_LONG
    )


def test_a_binding_in_another_trust_domain_is_refused():
    _, signer = identity()
    b = binding(signer, spiffe_id="spiffe://evil.example/agent")
    assert (
        sp.verify_binding(b, now=NOW, trust_domains=["example.org"]).reason
        == sp.REASON_TRUST_DOMAIN
    )


def test_a_did_web_binding_needs_its_key():
    did, signer = identity("agents.example.com")
    b = binding(signer)
    assert sp.verify_binding(b, now=NOW).reason == sp.REASON_BINDING_KEY_UNRESOLVED
    key = signer.get_public_key_multikey()
    assert sp.verify_binding(b, now=NOW, key_resolver=lambda d: key if d == did else None).valid


def test_a_key_resolver_that_raises_resolves_no_key():
    """A resolver that fails (a KeyError for an unknown DID, say) gives
    binding_key_unresolved, as in TypeScript, and never escapes."""
    did, signer = identity("agents.example.com")
    b = binding(signer)
    keys = {}
    check = sp.verify_binding(b, now=NOW, key_resolver=lambda d: keys[d])
    assert not check.valid and check.reason == sp.REASON_BINDING_KEY_UNRESOLVED
    bindings = sp.SpiffeBindings(key_resolver=lambda d: keys[d], accept_presented=True)
    assert bindings.refusal(did, PEER, now=NOW, presented=b) == sp.DETAIL_BINDING_INVALID


# ---------------------------------------------------------------------------
# The guard option
# ---------------------------------------------------------------------------


def credential(signer, action="read_events", resource="calendar/work"):
    return json.dumps(
        signer.sign({"action": action, "target": TARGET, "resource": resource}, valid_seconds=60)
    )


def spiffe_guard(did, bindings, **kw):
    g = guard({"issuers": [did]})
    return type(g)(g.policy, replay_store=g.replay_store, spiffe=sp.SpiffeBindings(bindings, **kw))


def live(signer, spiffe_id=PEER, **kw):
    """A binding valid now (the guard runs on the real clock)."""
    return sp.issue_binding(signer, spiffe_id, **kw)


def _check(g, signer, peer, **call):
    return g.check(
        credential(signer), Call("read_events", "calendar/work", peer_spiffe_id=peer, **call)
    )


def test_without_the_option_nothing_changes():
    did, signer = identity()
    g = guard({"issuers": [did]})
    assert g.check(credential(signer), Call("read_events", "calendar/work")).allowed


def test_the_bound_workload_is_allowed():
    did, signer = identity()
    decision = _check(spiffe_guard(did, [live(signer)]), signer, PEER)
    assert decision.allowed, decision


def test_a_wrong_spiffe_id_is_refused():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer)])
    decision = _check(g, signer, OTHER_PEER)
    assert not decision.allowed
    assert (decision.reason, decision.detail) == ("untrusted issuer", sp.DETAIL_MISMATCH)


def test_no_peer_identity_is_refused():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer)])
    for peer in (None, ""):
        decision = _check(g, signer, peer)
        assert decision.detail == sp.DETAIL_NO_PEER


def test_a_malformed_peer_id_is_refused():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer)])
    assert _check(g, signer, "spiffe://example.org/../x").detail == sp.DETAIL_PEER_MALFORMED


def test_a_peer_in_another_trust_domain_is_refused():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer)], trust_domains=["example.org"])
    decision = _check(g, signer, "spiffe://evil.example/ns/prod/sa/agent")
    assert decision.detail == sp.DETAIL_TRUST_DOMAIN


def test_a_credential_replayed_from_another_agents_workload_is_refused():
    did, signer = identity()
    other_did, other = identity()
    # Only the other agent is bound to PEER; this agent has no binding.
    g = spiffe_guard(did, [live(other)])
    assert _check(g, signer, PEER).detail == sp.DETAIL_NO_BINDING


def test_an_expired_binding_does_not_bind():
    did, signer = identity()
    from datetime import datetime, timezone

    stale = sp.issue_binding(
        signer, PEER, now=datetime.now(timezone.utc) - timedelta(days=2), valid_seconds=3600
    )
    g = spiffe_guard(did, [stale])
    assert _check(g, signer, PEER).detail == sp.DETAIL_BINDING_INVALID


def test_a_forged_binding_is_refused_when_loaded():
    did, signer = identity()
    _, other = identity()
    forged = live(other)
    forged["issuer"] = did
    forged["credentialSubject"]["id"] = did
    forged["proof"]["verificationMethod"] = did + "#" + did.split(":")[-1]
    with pytest.raises(sp.SpiffeError) as info:
        sp.SpiffeBindings([forged])
    assert info.value.reason == sp.REASON_BINDING_SIGNATURE


def test_presented_bindings_count_only_when_accepted():
    did, signer = identity()
    b = live(signer)
    closed = spiffe_guard(did, [])
    assert _check(closed, signer, PEER, spiffe_binding=b).detail == sp.DETAIL_NO_BINDING
    opened = spiffe_guard(did, [], accept_presented=True)
    assert _check(opened, signer, PEER, spiffe_binding=b).allowed
    # A presented binding by another key does not bind this issuer.
    _, other = identity()
    forged = live(other)
    forged["issuer"] = did
    forged["credentialSubject"]["id"] = did
    assert _check(opened, signer, PEER, spiffe_binding=forged).detail == sp.DETAIL_BINDING_INVALID


def test_several_workloads_may_be_bound():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer), live(signer, spiffe_id=OTHER_PEER)])
    assert _check(g, signer, PEER).allowed
    assert _check(g, signer, OTHER_PEER).allowed
    assert not _check(g, signer, "spiffe://example.org/ns/prod/sa/third").allowed


def test_a_refused_peer_does_not_use_the_credential_up():
    did, signer = identity()
    g = spiffe_guard(did, [live(signer)])
    cred = credential(signer)
    assert not g.check(cred, Call("read_events", "calendar/work", peer_spiffe_id=OTHER_PEER))
    assert g.check(cred, Call("read_events", "calendar/work", peer_spiffe_id=PEER)).allowed


def test_the_guard_rejects_a_wrong_option():
    from vouch.exceptions import PolicyError

    did, _ = identity()
    g = guard({"issuers": [did]})
    with pytest.raises(PolicyError):
        type(g)(g.policy, spiffe=object())


# ---------------------------------------------------------------------------
# JWT-SVIDs and the Workload API (py-spiffe)
# ---------------------------------------------------------------------------


def _spiffe_or_skip():
    return pytest.importorskip("spiffe", reason="py-spiffe is not installed (the spiffe extra)")


def test_a_jwt_svid_is_checked_with_its_bundle():
    spiffe = _spiffe_or_skip()
    from datetime import datetime, timezone

    from _spiffe_kit import JwtAuthority

    now = datetime.now(timezone.utc)
    authority = JwtAuthority()
    bundle = spiffe.JwtBundle.parse(spiffe.TrustDomain("example.org"), authority.jwks())
    token = authority.token(PEER, "vouch", expires=now + timedelta(minutes=5))
    facts = sp.jwt_svid_facts(token, bundle=bundle, audience="vouch")
    assert facts.spiffe_id == PEER and facts.kind == "jwt"

    # Expired.
    old = authority.token(PEER, "vouch", expires=now - timedelta(minutes=5))
    with pytest.raises(sp.SpiffeError) as info:
        sp.jwt_svid_facts(old, bundle=bundle, audience="vouch")
    assert info.value.reason == sp.REASON_SVID_EXPIRED
    # Another audience.
    with pytest.raises(sp.SpiffeError):
        sp.jwt_svid_facts(token, bundle=bundle, audience="someone-else")
    # Signed by another trust domain's key.
    rogue = JwtAuthority()
    forged = rogue.token(PEER, "vouch", expires=now + timedelta(minutes=5))
    with pytest.raises(sp.SpiffeError):
        sp.jwt_svid_facts(forged, bundle=bundle, audience="vouch")
    # A token for another trust domain against this bundle.
    other = authority.token(
        "spiffe://evil.example/agent", "vouch", expires=now + timedelta(minutes=5)
    )
    with pytest.raises(sp.SpiffeError) as info:
        sp.jwt_svid_facts(other, bundle=bundle, audience="vouch")
    assert info.value.reason in (sp.REASON_TRUST_DOMAIN, sp.REASON_SVID_MALFORMED)


def _live_svid(ca, **kw):
    from datetime import datetime, timezone

    from _spiffe_kit import pkcs8

    now = datetime.now(timezone.utc)
    kw.setdefault("not_before", now - timedelta(minutes=5))
    kw.setdefault("not_after", now + timedelta(hours=1))
    leaf, key = ca.svid(**kw)
    return leaf, pkcs8(key)


def test_fetching_an_x509_svid_from_the_workload_api_and_binding_it():
    _spiffe_or_skip()
    from _spiffe_kit import FakeWorkloadApi

    ca = Authority()
    leaf, key = _live_svid(ca)
    api = FakeWorkloadApi(x509=(PEER, der(leaf), key, ca.der()))
    try:
        facts = sp.fetch_svid(socket_path=api.address)
    finally:
        api.close()
    assert facts.spiffe_id == PEER and facts.kind == "x509"
    did, signer = identity()
    b = sp.issue_binding(signer, facts)
    assert sp.verify_binding(b).valid


def test_an_expired_svid_from_the_workload_api_is_refused():
    _spiffe_or_skip()
    from datetime import datetime, timezone

    from _spiffe_kit import FakeWorkloadApi

    now = datetime.now(timezone.utc)
    ca = Authority(now=now)
    leaf, key = _live_svid(
        ca, not_before=now - timedelta(hours=2), not_after=now - timedelta(minutes=1)
    )
    api = FakeWorkloadApi(x509=(PEER, der(leaf), key, ca.der()))
    try:
        with pytest.raises(sp.SpiffeError) as info:
            sp.fetch_svid(socket_path=api.address)
    finally:
        api.close()
    assert info.value.reason == sp.REASON_SVID_EXPIRED


def test_an_svid_the_bundle_did_not_sign_is_refused():
    _spiffe_or_skip()
    from _spiffe_kit import FakeWorkloadApi

    ca, rogue = Authority(), Authority()
    leaf, key = _live_svid(rogue)
    api = FakeWorkloadApi(x509=(PEER, der(leaf), key, ca.der()))
    try:
        with pytest.raises(sp.SpiffeError) as info:
            sp.fetch_svid(socket_path=api.address)
    finally:
        api.close()
    assert info.value.reason == sp.REASON_SVID_UNTRUSTED


def test_fetching_a_jwt_svid_from_the_workload_api():
    _spiffe_or_skip()
    from datetime import datetime, timezone

    from _spiffe_kit import FakeWorkloadApi, JwtAuthority

    authority = JwtAuthority()
    token = authority.token(
        PEER, "vouch", expires=datetime.now(timezone.utc) + timedelta(minutes=5)
    )
    api = FakeWorkloadApi(jwt=(PEER, token), jwt_bundles={"example.org": authority.jwks()})
    try:
        facts = sp.fetch_svid(socket_path=api.address, kind="jwt", audience="vouch")
    finally:
        api.close()
    assert facts.spiffe_id == PEER and facts.kind == "jwt"


def test_a_workload_api_with_nothing_to_give_is_unavailable():
    _spiffe_or_skip()
    from _spiffe_kit import FakeWorkloadApi

    api = FakeWorkloadApi()
    try:
        with pytest.raises(sp.SpiffeError) as info:
            sp.fetch_svid(socket_path=api.address, timeout=2)
    finally:
        api.close()
    assert info.value.reason == sp.REASON_SVID_UNAVAILABLE
    with pytest.raises(sp.SpiffeError):
        sp.fetch_svid(socket_path="unix:///nonexistent/agent.sock", timeout=1)


# ---------------------------------------------------------------------------
# The cross-language vector (test-vectors/spiffe/binding.json)
# ---------------------------------------------------------------------------


def test_the_binding_vector_is_reproduced_byte_for_byte():
    import base64
    from datetime import datetime
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from jwcrypto import jwk

    from vouch import Signer
    from vouch.crypto import jcs

    root = Path(__file__).resolve().parents[1]
    vector = json.loads((root / "test-vectors/spiffe/binding.json").read_text())
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(vector["ed25519Seed"]))
    signer = Signer(private_key=jwk.JWK.from_pyca(key).export_private(), did=vector["did"])
    at = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    made = sp.issue_binding(
        signer,
        vector["spiffeId"],
        now=at,
        valid_seconds=vector["lifetimeSeconds"],
        credential_id=vector["credentialId"],
    )
    assert jcs.canonicalize(made) == jcs.canonicalize(vector["binding"])
    assert sp.verify_binding(vector["binding"], now=at).valid


def test_the_method_a_binding_names_is_one_of_its_agents():
    """test-vectors/spiffe/binding-methods.json, which every SDK reads."""
    from datetime import datetime
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    vector = json.loads((root / "test-vectors/spiffe/binding-methods.json").read_text())
    at = datetime.fromisoformat(vector["now"].replace("Z", "+00:00"))
    assert len(vector["cases"]) >= 12
    for case in vector["cases"]:
        check = sp.verify_binding(case["binding"], public_key=vector["publicKey"], now=at)
        assert (check.valid, check.reason) == (case["valid"], case["reason"]), case["name"]
