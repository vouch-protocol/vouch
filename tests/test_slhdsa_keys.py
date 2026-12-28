"""SLH-DSA-SHA2-128s as an identity's optional third key (#key-3): saved
identities, key files, the Signer, and the verifier's requireSuites setting."""

from __future__ import annotations

import base64
import copy
import json

import pytest

pytest.importorskip("pqcrypto.sign.ml_dsa_44")

import vouch
from vouch import Signer, generate_identity
from vouch.crypto import data_integrity_hybrid as H
from vouch.crypto import multikey
from vouch.keys import (
    MLDSA44,
    SLHDSA128,
    SLHDSA128_KEY_ID,
    IdentityDamagedError,
    KeyManager,
    keyfile,
    new_slhdsa128_key,
)
from vouch.verifier import Verifier

INTENT = {"action": "read", "target": "files", "resource": "https://files.example/x"}
ML, SLH_SUITE = H.CRYPTOSUITE_MLDSA44, H.CRYPTOSUITE_SLHDSA128


def _identity(domain="agent.example.com"):
    identity = generate_identity(domain, post_quantum=True)
    identity.additional_keys.append(new_slhdsa128_key())
    return identity


def _document(signer: Signer, slots=("key-1", "key-2", "key-3")):
    keys = {
        "key-1": signer.get_public_key_multikey(),
        "key-2": signer.public_key_mldsa_multikey(),
        "key-3": signer.public_key_slhdsa128_multikey(),
    }
    did = signer.did
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#{slot}",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": keys[slot],
            }
            for slot in slots
        ],
        "assertionMethod": [f"{did}#{slot}" for slot in slots],
    }


# ---------------------------------------------------------------------------
# Saved identities
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("password", [None, "correct horse"])
def test_a_saved_identity_keeps_its_slhdsa_key(tmp_path, password):
    km = KeyManager(key_dir=str(tmp_path))
    identity = _identity()
    km.save_identity(identity, password)
    loaded = km.load_identity(identity.did, password)
    assert loaded.slhdsa128_keypair() == identity.slhdsa128_keypair()
    assert loaded.mldsa_keypair() == identity.mldsa_keypair()
    row = loaded.key_for(SLHDSA128)
    assert row.id == SLHDSA128_KEY_ID and row.public_key.startswith("u")
    assert km.slhdsa128_public_key(identity.did, password) == row.public_key


def test_ensure_slhdsa128_key_adds_one_key_once(tmp_path):
    km = KeyManager(key_dir=str(tmp_path))
    identity = generate_identity("agent.example.com", post_quantum=True)
    km.save_identity(identity)
    assert km.load_identity(identity.did).key_for(SLHDSA128) is None
    first = km.ensure_slhdsa128_key(identity.did)
    second = km.ensure_slhdsa128_key(identity.did)
    assert first.slhdsa128_keypair() == second.slhdsa128_keypair() is not None
    # The other keys are left as they are.
    assert first.mldsa_keypair() == identity.mldsa_keypair()
    assert first.private_key_jwk == identity.private_key_jwk


def _saved(tmp_path):
    km = KeyManager(key_dir=str(tmp_path))
    identity = _identity()
    km.save_identity(identity)
    path = km._get_filename(identity.did)
    return km, identity, path


def _edit(path, change):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    change(next(row for row in data["keys"] if row["alg"] == SLHDSA128), data)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


@pytest.mark.parametrize(
    "name",
    [
        "another key's public half",
        "public key in base58btc",
        "wrong slot",
        "second SLH-DSA key",
        "private key cut short",
        "private key of another pair",
    ],
)
def test_a_damaged_slhdsa_row_is_refused(tmp_path, name):
    km, identity, path = _saved(tmp_path)
    other_public, other_secret = H.generate_slhdsa128_keypair()

    def change(row, data):
        if name == "another key's public half":
            row["public_key"] = multikey.encode_slhdsa128_public(other_public)
        elif name == "public key in base58btc":
            raw = multikey.decode(row["public_key"])[1]
            row["public_key"] = "z" + multikey._b58encode(multikey.SLHDSA128_PUB_PREFIX + raw)
        elif name == "wrong slot":
            row["id"] = "#key-4"
        elif name == "second SLH-DSA key":
            data["keys"].append(dict(row))
        else:
            import hashlib

            secret = (
                base64.b64decode(row["private_key"])[:-1]
                if name == "private key cut short"
                else other_secret
            )
            row["private_key"] = base64.b64encode(secret).decode()
            row["private_key_sha256"] = hashlib.sha256(secret).hexdigest()

    _edit(path, change)
    with pytest.raises(IdentityDamagedError):
        km.load_identity(identity.did)


def test_a_row_in_key_3_of_another_algorithm_is_still_an_unknown_key(tmp_path):
    km = KeyManager(key_dir=str(tmp_path))
    identity = generate_identity("agent.example.com", post_quantum=True)
    identity.other_keys = [{"id": "#key-3", "alg": "X-1", "public_key": "z1"}]
    km.save_identity(identity)
    loaded = km.load_identity(identity.did)
    assert loaded.key_for(SLHDSA128) is None
    assert loaded.other_keys == identity.other_keys


# ---------------------------------------------------------------------------
# Key files
# ---------------------------------------------------------------------------


def test_a_key_file_carries_the_slhdsa_key():
    identity = _identity()
    text = keyfile.dumps(keyfile.from_key_pair(identity))
    data = json.loads(text)
    third = data["verificationMethod"][2]
    assert third["id"] == f"{identity.did}#key-3"
    assert third["publicKeyMultibase"].startswith("u")
    assert third["secretKeyMultibase"].startswith("u")
    loaded = keyfile.loads(text)
    assert loaded.slhdsa128 == identity.slhdsa128_keypair()
    assert loaded.mldsa == identity.mldsa_keypair()
    pair = keyfile.to_key_pair(loaded)
    assert pair.key_for(SLHDSA128).private_key == identity.key_for(SLHDSA128).private_key
    assert pair.key_for(MLDSA44) is not None
    # An SLH-DSA key without an ML-DSA-44 key is a key file too.
    only = keyfile.KeyFile(
        did=loaded.did, ed25519_seed=loaded.ed25519_seed, slhdsa128=loaded.slhdsa128
    )
    assert keyfile.loads(keyfile.dumps(only)).slhdsa128 == loaded.slhdsa128


def _key_file(change):
    identity = _identity()
    data = json.loads(keyfile.dumps(keyfile.from_key_pair(identity)))
    change(data["verificationMethod"][2], data)
    return json.dumps(data)


def _prefixed_u(prefix: bytes, raw: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(prefix + raw).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "name",
    [
        "wrong slot",
        "public key of another pair",
        "secret key of another pair",
        "secret key in base58btc",
        "secret key holding another public half",
        "public key where the secret key goes",
        "padded secret key",
        "two SLH-DSA keys",
        "short secret key",
    ],
)
def test_a_damaged_slhdsa_key_file_is_refused(name):
    other_public, other_secret = H.generate_slhdsa128_keypair()

    def change(method, data):
        secret = keyfile.decode_secret(method["secretKeyMultibase"])[1]
        if name == "wrong slot":
            method["id"] = method["id"].replace("#key-3", "#key-2b")
        elif name == "public key of another pair":
            method["publicKeyMultibase"] = multikey.encode_slhdsa128_public(other_public)
        elif name == "secret key of another pair":
            method["secretKeyMultibase"] = keyfile.encode_secret(SLHDSA128, other_secret)
        elif name == "secret key in base58btc":
            method["secretKeyMultibase"] = "z" + multikey._b58encode(
                multikey.SLHDSA128_PRIV_PREFIX + secret
            )
        elif name == "secret key holding another public half":
            method["secretKeyMultibase"] = keyfile.encode_secret(
                SLHDSA128, secret[:32] + other_public
            )
        elif name == "public key where the secret key goes":
            method["secretKeyMultibase"] = method["publicKeyMultibase"]
        elif name == "padded secret key":
            method["secretKeyMultibase"] += "="
        elif name == "two SLH-DSA keys":
            data["verificationMethod"].append(dict(method))
        else:
            method["secretKeyMultibase"] = _prefixed_u(multikey.SLHDSA128_PRIV_PREFIX, secret[:63])

    with pytest.raises(keyfile.KeyFileError):
        keyfile.loads(_key_file(change))


# ---------------------------------------------------------------------------
# The Signer and the verifier
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def signer():
    return Signer.from_keypair(_identity("slh.example.com"))


def _verify(credential, signer, **options):
    document = options.pop("document", None) or _document(signer)
    from unittest import mock

    from vouch import verifier
    from vouch.did import web as did_web

    def fetch(did, timeout, record=None, fetcher=None):
        return did_web.DIDDocument.from_json(copy.deepcopy(document))

    with mock.patch.object(verifier, "_fetch_document", fetch):
        return Verifier.verify(credential, replay_store=False, **options)


def test_a_signer_with_an_slhdsa_key_signs_three_proofs(signer):
    credential = signer.sign_post_quantum(INTENT)
    assert [p["cryptosuite"] for p in credential["proof"]] == [H.CRYPTOSUITE_EDDSA, ML, SLH_SUITE]
    assert [p["verificationMethod"].split("#")[1] for p in credential["proof"]] == [
        "key-1",
        "key-2",
        "key-3",
    ]
    assert all(p["proofValue"][0] == c for p, c in zip(credential["proof"], "zuu"))
    assert _verify(credential, signer).valid is True


@pytest.mark.parametrize(
    "suites, carried",
    [
        ([ML], [H.CRYPTOSUITE_EDDSA, ML]),
        ([SLH_SUITE], [H.CRYPTOSUITE_EDDSA, SLH_SUITE]),
        ([SLH_SUITE, ML], [H.CRYPTOSUITE_EDDSA, ML, SLH_SUITE]),
    ],
)
def test_the_post_quantum_proofs_can_be_chosen(signer, suites, carried):
    credential = signer.sign_post_quantum(INTENT, post_quantum_suites=suites)
    assert [p["cryptosuite"] for p in credential["proof"]] == carried
    # Verified with the keys the proofs name, from a document that lists
    # exactly those keys.
    slots = (
        ["key-1"] + (["key-2"] if ML in suites else []) + (["key-3"] if SLH_SUITE in suites else [])
    )
    assert _verify(credential, signer, document=_document(signer, slots)).valid is True
    attached = signer.attach_proof_set(
        {k: v for k, v in credential.items() if k != "proof"}, suites=suites
    )
    assert [p["cryptosuite"] for p in attached["proof"]] == carried


@pytest.mark.parametrize("suites", [[], ["eddsa-jcs-2022"], [ML, ML], "mldsa44-jcs-2024", ["x"]])
def test_bad_suite_choices_are_refused(signer, suites):
    with pytest.raises(ValueError):
        signer.sign_post_quantum(INTENT, post_quantum_suites=suites)


def test_a_signer_without_the_key_cannot_sign_slhdsa():
    plain = Signer.from_keypair(generate_identity("plain.example.com", post_quantum=True))
    assert plain.has_slhdsa128_key() is False
    assert [p["cryptosuite"] for p in plain.sign_post_quantum(INTENT)["proof"]] == [
        H.CRYPTOSUITE_EDDSA,
        ML,
    ]
    with pytest.raises(ValueError):
        plain.sign_post_quantum(INTENT, post_quantum_suites=[SLH_SUITE])
    with pytest.raises(ValueError):
        plain.public_key_slhdsa128()
    public, secret = H.generate_slhdsa128_keypair()
    other_public, _ = H.generate_slhdsa128_keypair()
    identity = generate_identity()
    for bad in [(other_public, secret), (public, secret[:63]), (public[:31], secret)]:
        with pytest.raises(ValueError):
            Signer(private_key=identity.private_key_jwk, did=identity.did, slhdsa128_keypair=bad)


def test_a_published_slhdsa_key_makes_its_proof_required(signer):
    """Stripping the SLH-DSA proof from a set, or signing without it, is
    refused when the issuer's DID document publishes the key."""
    full = signer.sign_post_quantum(INTENT)
    assert _verify(full, signer).valid is True
    stripped = dict(full, proof=full["proof"][:2])
    outcome = _verify(stripped, signer)
    assert (outcome.valid, outcome.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    without = signer.sign_post_quantum(INTENT, post_quantum_suites=[ML])
    assert _verify(without, signer).reason == H.REASON_REQUIRED_SUITE_MISSING
    assert _verify(signer.sign(intent=INTENT), signer).reason == "a post-quantum proof is required"
    # A document that does not publish it does not require it.
    two = _document(signer, ("key-1", "key-2"))
    assert _verify(without, signer, document=two).valid is True
    # And a set that carries it cannot be checked without the key.
    assert (
        _verify(full, signer, document=two).reason
        == "no SLH-DSA key to check the post-quantum proof with"
    )


def test_a_tampered_or_swapped_slhdsa_proof_is_refused(signer):
    full = signer.sign_post_quantum(INTENT)
    tampered = json.loads(json.dumps(full))
    tampered["credentialSubject"]["intent"]["action"] = "write"
    assert _verify(tampered, signer).reason == "the signature does not verify"
    # The SLH-DSA proof of another credential from the same signer.
    other = signer.sign_post_quantum(dict(INTENT, action="write"))
    swapped = json.loads(json.dumps(full))
    swapped["proof"][2] = other["proof"][2]
    assert _verify(swapped, signer).reason == "the signature does not verify"
    # Another signer's SLH-DSA key in the document.
    stranger = Signer.from_keypair(_identity("slh.example.com"))
    document = _document(signer)
    document["verificationMethod"][2]["publicKeyMultibase"] = (
        stranger.public_key_slhdsa128_multikey()
    )
    assert _verify(full, signer, document=document).reason == "the signature does not verify"


def test_require_suites_through_the_verifier_and_a_policy(signer):
    document = _document(signer, ("key-1", "key-2"))
    dual = signer.sign_post_quantum(INTENT, post_quantum_suites=[ML])
    assert _verify(dual, signer, document=document, require_suites=[ML]).valid is True
    refused = _verify(dual, signer, document=document, require_suites=[ML, SLH_SUITE])
    assert (refused.valid, refused.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    with pytest.raises(ValueError):
        _verify(dual, signer, document=document, require_suites=["rsa-jcs-2099"])

    policy = {
        "version": 1,
        "trust": {"issuers": [signer.did]},
        "credential": {"requireSuites": [H.CRYPTOSUITE_EDDSA, SLH_SUITE]},
    }
    from unittest import mock

    from vouch import verifier
    from vouch.did import web as did_web

    def fetch(did, timeout, record=None, fetcher=None):
        return did_web.DIDDocument.from_json(copy.deepcopy(_document(signer)))

    with mock.patch.object(verifier, "_fetch_document", fetch):
        full = signer.sign_post_quantum(INTENT)
        assert vouch.verify(full, policy=policy, replay_store=False).valid is True
        with_ml = signer.sign_post_quantum(INTENT, post_quantum_suites=[ML])
    with mock.patch.object(
        verifier,
        "_fetch_document",
        lambda did, timeout, record=None, fetcher=None: did_web.DIDDocument.from_json(
            copy.deepcopy(document)
        ),
    ):
        outcome = vouch.verify(with_ml, policy=policy, replay_store=False)
        assert (outcome.valid, outcome.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
        # Without the policy the same credential verifies.
        assert vouch.verify(with_ml, replay_store=False).valid is True


# ---------------------------------------------------------------------------
# SLH-DSA keys from the caller: the key resolver and the policy's trust.keys
# ---------------------------------------------------------------------------


NO_SLH_KEY = "no SLH-DSA key to check the post-quantum proof with"


def _offline(credential, **options):
    """Verify with no DID document: only the keys the caller gives."""
    return Verifier.verify(credential, replay_store=False, allow_did_resolution=False, **options)


def test_the_slhdsa_key_resolver_supplies_the_issuers_key(signer):
    full = signer.sign_post_quantum(INTENT)
    asked = []

    def slh(did):
        asked.append(did)
        return signer.public_key_slhdsa128_multikey()

    resolvers = {
        "key_resolver": lambda did: signer.get_public_key_multikey(),
        "mldsa_key_resolver": lambda did: signer.public_key_mldsa(),
    }
    assert _offline(full, slhdsa128_key_resolver=slh, **resolvers).valid is True
    assert asked == [signer.did]
    # Raw bytes are a key too.
    raw = multikey.decode(signer.public_key_slhdsa128_multikey())[1]
    assert _offline(full, slhdsa128_key_resolver=lambda did: raw, **resolvers).valid is True
    # Without the resolver the set has a proof nobody can check.
    assert _offline(full, **resolvers).reason == NO_SLH_KEY
    # Another key does not verify, and an answer that is not a key is no key.
    other = new_slhdsa128_key().public_key
    refused = _offline(full, slhdsa128_key_resolver=lambda did: other, **resolvers)
    assert (refused.valid, refused.reason) == (False, "the signature does not verify")
    for junk in (b"\x00" * 31, "zNotAKey", 7, signer.get_public_key_multikey()):
        assert _offline(full, slhdsa128_key_resolver=lambda did, j=junk: j, **resolvers).reason == (
            NO_SLH_KEY
        )

    def broken(did):
        raise RuntimeError("down")

    assert _offline(full, slhdsa128_key_resolver=broken, **resolvers).reason == (NO_SLH_KEY)


def test_a_resolved_slhdsa_key_checks_the_proof_and_the_explicit_key_requires_it(signer):
    slh = lambda did: signer.public_key_slhdsa128_multikey()  # noqa: E731
    ed = lambda did: signer.get_public_key_multikey()  # noqa: E731
    ml = lambda did: signer.public_key_mldsa()  # noqa: E731
    dual = signer.sign_post_quantum(INTENT, post_quantum_suites=[ML])
    # A resolved key makes its proof required, as a pinned or handed-over key
    # does: the SLH-DSA proof cannot be stripped from the issuer's credential.
    found = {"key_resolver": ed, "mldsa_key_resolver": ml, "slhdsa128_key_resolver": slh}
    refused = _offline(dual, **found)
    assert (refused.valid, refused.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    # A resolver that answers nothing for the issuer requires nothing.
    nothing = dict(found, slhdsa128_key_resolver=lambda did: None)
    assert _offline(dual, **nothing).valid is True
    refused = _offline(dual, require_suites=[SLH_SUITE], **found)
    assert (refused.valid, refused.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    refused = _offline(
        dual,
        key_resolver=ed,
        mldsa_key_resolver=ml,
        slhdsa128_public_key=signer.public_key_slhdsa128_multikey(),
    )
    assert (refused.valid, refused.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    # vouch.verify takes the resolver too.
    full = signer.sign_post_quantum(INTENT, post_quantum_suites=[SLH_SUITE])
    outcome = vouch.verify(
        full,
        key_resolver=ed,
        slhdsa128_key_resolver=slh,
        allow_did_resolution=False,
        replay_store=False,
    )
    assert outcome.valid is True


def _pin(signer, **keys):
    entry = {"ed25519": signer.get_public_key_multikey()}
    entry.update(keys)
    return {"version": 1, "trust": {"keys": {signer.did: entry}}}


def test_a_policy_pins_an_slhdsa_key(signer):
    from vouch.policy import Policy

    slh = signer.public_key_slhdsa128_multikey()
    document = _pin(signer, mldsa=signer.public_key_mldsa_multikey(), slhdsa128=slh)
    policy = Policy.from_dict(document, source="vouch-policy.json", env={})
    pinned = policy.trust.keys[signer.did]
    assert pinned.slhdsa128 == slh
    # Written back, the document says the same thing.
    assert policy.to_dict()["trust"]["keys"][signer.did] == document["trust"]["keys"][signer.did]
    only_slh = Policy.from_dict(_pin(signer, slhdsa128=slh), source="vouch-policy.json", env={})
    assert only_slh.to_dict()["trust"]["keys"][signer.did] == {
        "ed25519": signer.get_public_key_multikey(),
        "slhdsa128": slh,
    }

    full = signer.sign_post_quantum(INTENT)
    kwargs = {"allow_did_resolution": False, "replay_store": False}
    assert vouch.verify(full, policy=document, **kwargs).valid is True
    # The pinned key makes the SLH-DSA proof required.
    refused = vouch.verify(
        signer.sign_post_quantum(INTENT, post_quantum_suites=[ML]), policy=document, **kwargs
    )
    assert (refused.valid, refused.reason) == (False, H.REASON_REQUIRED_SUITE_MISSING)
    refused = vouch.verify(signer.sign(INTENT), policy=document, **kwargs)
    assert (refused.valid, refused.reason) == (False, "a post-quantum proof is required")
    # A pin on another SLH-DSA key refuses the issuer's own proof.
    wrong = _pin(
        signer,
        mldsa=signer.public_key_mldsa_multikey(),
        slhdsa128=new_slhdsa128_key().public_key,
    )
    refused = vouch.verify(full, policy=wrong, **kwargs)
    assert (refused.valid, refused.reason) == (False, "the signature does not verify")


@pytest.mark.parametrize(
    "value",
    [
        # An Ed25519 Multikey: base58btc ("z") in a post-quantum slot.
        "z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz",
        "u" + "A" * 46,  # base64url of the right length, another codec
        "uoCQ",  # too short
        "u" + "A" * 47,
        "",
        7,
        None,
        ["u" + "A" * 46],
    ],
)
def test_a_policy_refuses_a_pin_that_is_not_an_slhdsa_key(signer, value):
    from vouch.exceptions import PolicyError
    from vouch.policy import Policy

    from vouch.crypto.multikey import REASON_PQ_KEY_NOT_BASE64URL

    why = (
        REASON_PQ_KEY_NOT_BASE64URL
        if isinstance(value, str) and value.startswith("z")
        else "is not an SLH-DSA-SHA2-128s Multikey"
    )
    with pytest.raises(PolicyError) as refused:
        Policy.from_dict(_pin(signer, slhdsa128=value), source="vouch-policy.json", env={})
    assert f"/slhdsa128: {why}" in str(refused.value)
    # And an SLH-DSA key is not an Ed25519 or ML-DSA key.
    slh = signer.public_key_slhdsa128_multikey()
    for slot, name in (("ed25519", "Ed25519"), ("mldsa", "ML-DSA")):
        document = _pin(signer)
        document["trust"]["keys"][signer.did][slot] = slh
        with pytest.raises(PolicyError, match=f"is not an {name} Multikey"):
            Policy.from_dict(document, source="vouch-policy.json", env={})


def test_the_did_document_and_the_key_source_give_the_slhdsa_key(signer):
    from vouch import verifier
    from vouch.did import web as did_web

    did = signer.did
    raw = multikey.decode(signer.public_key_slhdsa128_multikey())[1]
    document = did_web.DIDDocument.from_json(_document(signer))
    assert document.publishes_slhdsa128_assertion_key(did) is True
    assert document.get_slhdsa128_public_key() == raw
    assert document.get_slhdsa128_public_key(f"{did}#key-3") == raw
    assert document.get_slhdsa128_public_key_multibase(f"{did}#key-3") == (
        signer.public_key_slhdsa128_multikey()
    )
    # The key of another slot, or another algorithm, is not this key.
    assert document.get_slhdsa128_public_key(f"{did}#key-2") is None
    assert document.get_mldsa_public_key(f"{did}#key-3") is None
    with pytest.raises(ValueError):
        document.assertion_key(did, f"{did}#key-3", "Ed25519")
    without = did_web.DIDDocument.from_json(_document(signer, ("key-1", "key-2")))
    assert without.publishes_slhdsa128_assertion_key(did) is False
    assert without.get_slhdsa128_public_key() is None
    # Listed but not for assertions: not published, and not a proof key.
    unlisted = _document(signer)
    unlisted["assertionMethod"] = unlisted["assertionMethod"][:2]
    unlisted = did_web.DIDDocument.from_json(unlisted)
    assert unlisted.publishes_slhdsa128_assertion_key(did) is False
    assert unlisted.get_slhdsa128_public_key(f"{did}#key-3") is None

    source = verifier._KeySource(
        allow_did_resolution=True, document_loader=lambda d, timeout: document
    )
    found = source.keys(did, f"{did}#key-1", f"{did}#key-2", f"{did}#key-3")
    assert (found.slhdsa128, found.publishes_slhdsa128) == (raw, True)
    assert found.mldsa is not None and found.publishes_mldsa is True
    # Asked for no SLH-DSA method, the source still says the key is published.
    found = source.keys(did, f"{did}#key-1", None)
    assert (found.slhdsa128, found.publishes_slhdsa128) == (None, True)
    # The caller's resolver comes first.
    other = multikey.decode(new_slhdsa128_key().public_key)[1]
    source = verifier._KeySource(
        allow_did_resolution=True,
        document_loader=lambda d, timeout: document,
        slhdsa128_key_resolver=lambda d: other,
    )
    assert source.keys(did, None, None, f"{did}#key-3").slhdsa128 == other


def test_the_slhdsa_key_resolver_checks_a_grant_issuers_proof(signer):
    """A delegation grant signed with an SLH-DSA proof: the resolver's key
    checks it, and with post-quantum required the proof needs that key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from jwcrypto import jwk

    from vouch.signer import _parent_proof_binding_value
    from vouch.verifier import verify_delegation_chain

    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    agent = Signer(
        private_key=jwk.JWK.from_pyca(private).export_private(),
        did="did:key:" + multikey.encode_ed25519_public(raw),
    )

    def leaf_under(grant):
        link = {
            "issuer": grant["issuer"],
            "subject": agent.did,
            "intent": INTENT,
            "validFrom": grant.get("validFrom"),
            "validUntil": grant.get("validUntil"),
            "parentProofValue": _parent_proof_binding_value(grant)[:64],
            "parentCredential": grant,
        }
        return agent.sign(intent=INTENT, delegation_chain=[link])

    grant_intent = dict(INTENT, delegatee=agent.did)
    with_slh = leaf_under(
        signer.sign_post_quantum(grant_intent, valid_seconds=3600, post_quantum_suites=[SLH_SUITE])
    )
    roots = {signer.did: signer.get_public_key_multikey()}
    slh = signer.public_key_slhdsa128_multikey()
    other = new_slhdsa128_key().public_key

    def check(leaf, **options):
        return verify_delegation_chain(leaf, trusted_root=roots, **options)

    assert check(with_slh, slhdsa128_key_resolver=lambda did: slh) is None
    assert check(with_slh, slhdsa128_key_resolver=lambda did: other) == (
        "delegation_signature_invalid"
    )
    # Post-quantum required of every grant: the SLH-DSA proof needs its key.
    assert check(with_slh, require_post_quantum=True) == "delegation_signature_invalid"
    assert (
        check(with_slh, require_post_quantum=True, slhdsa128_key_resolver=lambda did: slh) is None
    )
    # A resolver's key makes that proof required, as a pinned key does: a
    # classical grant from a DID the resolver answers for is refused, so the
    # SLH-DSA proof cannot be stripped from a grant.
    classical = leaf_under(signer.sign(grant_intent, valid_seconds=3600))
    assert check(classical, slhdsa128_key_resolver=lambda did: slh) == (
        "delegation_signature_invalid"
    )
    # A resolver that answers nothing for the grant issuer requires nothing.
    assert check(classical, slhdsa128_key_resolver=lambda did: None) is None
    assert (
        check(classical, require_post_quantum=True, slhdsa128_key_resolver=lambda did: slh)
        == "delegation_signature_invalid"
    )


def test_a_guard_checks_a_pinned_slhdsa_key(signer):
    """The guard reads trust.keys: a pinned SLH-DSA key checks the issuer's
    proof, and a credential without that proof is refused."""
    from _guard_kit import TARGET, guard

    from vouch.guard import Call

    def call():
        return Call("read", "reports/q3")

    def signed(**options):
        intent = {"action": "read", "target": TARGET, "resource": "reports/q3"}
        if options.pop("classical", False):
            return json.dumps(signer.sign(intent))
        return json.dumps(signer.sign_post_quantum(intent, **options))

    def pinned(slh):
        entry = {
            "ed25519": signer.get_public_key_multikey(),
            "mldsa": signer.public_key_mldsa_multikey(),
            "slhdsa128": slh,
        }
        return guard({"keys": {signer.did: entry}})

    g = pinned(signer.public_key_slhdsa128_multikey())
    assert g.check(signed(), call()).allowed
    assert g.check(signed(post_quantum_suites=[ML]), call()).reason == "credential did not verify"
    assert g.check(signed(classical=True), call()).reason == "credential did not verify"
    # A pin on another SLH-DSA key refuses the issuer's own proof.
    other = pinned(new_slhdsa128_key().public_key)
    assert other.check(signed(), call()).reason == "credential did not verify"
