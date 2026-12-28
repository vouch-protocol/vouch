"""The Python verifier's hardening: one test (or more) per review finding.

Covers: a verdict always checks a proof (D1), proof and DID document binding
(D6), strict keys and proof values (D5, D7, D8, D12), proof contexts, types,
vouchVersion (D13), post-quantum downgrade on the resolving paths, the earlier
composite proof (D21), status (D2), replay (D3), time and skew (D4), the
passport's chain, and the integrations (D14).
"""

import asyncio
import base64
import copy
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import vouch
from vouch import Signer, generate_identity, timefmt
from vouch.crypto import data_integrity, multikey
from vouch.did import web as did_web
from vouch.crypto.ed25519_check import raw_public_key
from vouch.replay import MemoryReplayStore, ReplayStoreError
from vouch.verifier import (
    REASON_NO_KEY,
    MissingMLDSAKeyError,
    Verifier,
    verify_delegation_chain,
)

INTENT = {"action": "read", "target": "files", "resource": "https://files.example/x"}
VICTIM = "did:web:victim.example"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _no_saved_roots(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VOUCH_TRUSTED_ROOTS", raising=False)


def _keypair():
    sk = Ed25519PrivateKey.generate()
    from jwcrypto import jwk

    return sk, raw_public_key(sk.public_key()), jwk.JWK.from_pyca(sk).export_private()


def _did_key_signer():
    sk, raw, priv = _keypair()
    return Signer(private_key=priv, did="did:key:" + multikey.encode_ed25519_public(raw))


def _did_key_pq_signer():
    """A did:key signer that also holds an ML-DSA-44 key."""
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    sk, raw, priv = _keypair()
    return Signer(
        private_key=priv,
        did="did:key:" + multikey.encode_ed25519_public(raw),
        mldsa_keypair=generate_mldsa_keypair(),
    )


def _vm(vm_id, controller, raw=None, jwk_raw=None, type_="Multikey", **extra):
    vm = {"id": vm_id, "type": type_, "controller": controller}
    if raw is not None:
        vm["publicKeyMultibase"] = multikey.encode_ed25519_public(raw)
    if jwk_raw is not None:
        vm["publicKeyJwk"] = {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(jwk_raw).rstrip(b"=").decode(),
        }
    vm.update(extra)
    return vm


def _doc(did, methods, assertion=None, **extra):
    d = {"id": did, "verificationMethod": methods}
    if assertion is not None:
        d["assertionMethod"] = assertion
    d.update(extra)
    return d


@pytest.fixture
def serve(monkeypatch):
    """Serve DID documents from memory: serve({did: document})."""
    docs = {}

    def resolve(did, timeout=10.0, verify_ssl=True):
        if did not in docs:
            raise did_web.DIDWebFetchError("not served")
        value = docs[did]
        return did_web.DIDDocument.from_json(copy.deepcopy(value))

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)

    def put(mapping):
        docs.clear()
        docs.update(mapping)

    return put


# ---------------------------------------------------------------------------
# D1: no key, no pass
# ---------------------------------------------------------------------------


def test_structure_only_is_a_separate_named_check_and_gives_no_passport():
    forged = _did_key_signer().sign(intent=INTENT)
    forged["proof"]["proofValue"] = "z" + multikey._b58encode(os.urandom(64))
    assert Verifier.check_structure_only(forged) == (True, None)
    assert Verifier.verify(forged)[0] is False


def test_verify_without_key_resolves_a_did_web_issuer_through_its_document(serve):
    sk, raw, priv = _keypair()
    cred = Signer(private_key=priv, did=VICTIM).sign(intent=INTENT)
    serve({VICTIM: _doc(VICTIM, [_vm(VICTIM + "#key-1", VICTIM, raw)], [VICTIM + "#key-1"])})
    assert Verifier.verify(cred)[0] is True
    assert vouch.verify(cred, replay_store=False)[0] is True
    serve({})
    outcome = Verifier.verify(cred)
    assert outcome == (False, None) and outcome.reason == REASON_NO_KEY


def test_async_verification_resolves_did_key_and_dual_proof_issuers(serve):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    pub, sec = generate_mldsa_keypair()
    sk, raw, priv = _keypair()
    dual = Signer(private_key=priv, did=VICTIM, mldsa_keypair=(pub, sec)).sign_post_quantum(INTENT)
    serve(
        {
            VICTIM: _doc(
                VICTIM,
                [
                    _vm(VICTIM + "#key-1", VICTIM, raw),
                    {
                        "id": VICTIM + "#key-2",
                        "type": "Multikey",
                        "controller": VICTIM,
                        "publicKeyMultibase": multikey.encode_mldsa_public(pub),
                    },
                ],
                [VICTIM + "#key-1", VICTIM + "#key-2"],
            )
        }
    )

    async def run():
        # One credential is checked twice here, so replay protection is off.
        v = Verifier(replay_store=False)
        return (
            (await v.acheck_vouch_credential(cred, trusted_root=[signer.did]))[0],
            (await v.acheck_vouch_credential(dual))[0],
            (await Verifier.averify(cred, trusted_root=[signer.did], replay_store=False))[0],
        )

    assert asyncio.run(run()) == (True, True, True)
    assert Verifier().check_vouch_credential(dual)[0] is True


def test_the_auto_path_turns_a_missing_mldsa_key_into_a_refusal():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    signer = _did_key_pq_signer()
    dual = signer.sign_post_quantum(INTENT)
    # A did:key has no ML-DSA-44 key: refused, not raised.
    assert Verifier.verify(dual) == (False, None)
    assert Verifier().check_vouch_credential(dual) == (False, None)
    # Handing over only the Ed25519 key still says plainly what is missing.
    with pytest.raises(MissingMLDSAKeyError):
        Verifier.verify(dual, public_key=signer.get_public_key_multikey())


def test_the_one_line_verify_keeps_no_shared_mutable_verifier():
    import vouch.verifier as V

    assert not hasattr(V, "_DEFAULT_VERIFIER")


def test_a_refusal_does_not_log_the_issuer_at_warning(caplog):
    cred = _did_key_signer().sign(intent=INTENT)
    cred["issuer"] = cred["credentialSubject"]["id"] = "did:web:secret-name.invalid"
    with caplog.at_level(logging.WARNING, logger="vouch"):
        Verifier(allow_did_resolution=False).check_vouch_credential(cred)
    assert "secret-name" not in caplog.text


# ---------------------------------------------------------------------------
# D6: did:web documents
# ---------------------------------------------------------------------------


@pytest.fixture
def victim():
    sk, raw, priv = _keypair()
    sk2, raw2, priv2 = _keypair()
    return {
        "raw": raw,
        "raw2": raw2,
        "cred": Signer(private_key=priv, did=VICTIM).sign(intent=INTENT),
        "cred2": Signer(private_key=priv2, did=VICTIM).sign(intent=INTENT),
    }


VM1 = VICTIM + "#key-1"


@pytest.mark.parametrize(
    "label,build,expected",
    [
        ("baseline", lambda v: _doc(VICTIM, [_vm(VM1, VICTIM, v["raw"])], [VM1]), True),
        (
            "JsonWebKey2020",
            lambda v: _doc(
                VICTIM, [_vm(VM1, VICTIM, jwk_raw=v["raw"], type_="JsonWebKey2020")], [VM1]
            ),
            True,
        ),
        (
            "relative ids",
            lambda v: _doc(VICTIM, [_vm("#key-1", VICTIM, v["raw"])], ["#key-1"]),
            True,
        ),
        (
            "embedded in assertionMethod",
            lambda v: _doc(VICTIM, [], [_vm(VM1, VICTIM, v["raw"])]),
            True,
        ),
        (
            "doc id is another DID",
            lambda v: _doc("did:web:x.example", [_vm(VM1, VICTIM, v["raw"])], [VM1]),
            False,
        ),
        (
            "doc has no id",
            lambda v: {
                "verificationMethod": [_vm(VM1, VICTIM, v["raw"])],
                "assertionMethod": [VM1],
            },
            False,
        ),
        (
            "authentication only",
            lambda v: _doc(VICTIM, [_vm(VM1, VICTIM, v["raw"])], [], authentication=[VM1]),
            False,
        ),
        ("no relationship", lambda v: _doc(VICTIM, [_vm(VM1, VICTIM, v["raw"])]), False),
        (
            "keyAgreement only",
            lambda v: _doc(VICTIM, [_vm(VM1, VICTIM, v["raw"])], keyAgreement=[VM1]),
            False,
        ),
        (
            "controller is another DID",
            lambda v: _doc(VICTIM, [_vm(VM1, "did:web:o.example", v["raw"])], [VM1]),
            False,
        ),
        (
            "method id names another DID",
            lambda v: _doc(VICTIM, [_vm("did:web:x.example#key-1", VICTIM, v["raw"])], [VM1]),
            False,
        ),
        (
            "duplicate id, real key second",
            lambda v: _doc(
                VICTIM, [_vm(VM1, VICTIM, v["raw2"]), _vm(VM1, VICTIM, v["raw"])], [VM1]
            ),
            False,
        ),
        (
            "duplicate id, real key first",
            lambda v: _doc(
                VICTIM, [_vm(VM1, VICTIM, v["raw"]), _vm(VM1, VICTIM, v["raw2"])], [VM1]
            ),
            False,
        ),
        (
            "Multikey with a second, JWK key",
            lambda v: _doc(VICTIM, [_vm(VM1, VICTIM, v["raw"], jwk_raw=v["raw2"])], [VM1]),
            False,
        ),
        (
            "Multikey holding ML-DSA with an Ed25519 JWK",
            lambda v: _doc(
                VICTIM,
                [
                    _vm(
                        VM1,
                        VICTIM,
                        jwk_raw=v["raw"],
                        publicKeyMultibase=multikey.encode_mldsa_public(os.urandom(1312)),
                    )
                ],
                [VM1],
            ),
            False,
        ),
        (
            "JWK with a private d",
            lambda v: _doc(
                VICTIM, [_vm(VM1, VICTIM, jwk_raw=v["raw"], type_="JsonWebKey2020")], [VM1], _d=True
            ),
            False,
        ),
        (
            "JWK for encryption",
            lambda v: _doc(
                VICTIM,
                [_vm(VM1, VICTIM, jwk_raw=v["raw"], type_="JsonWebKey2020")],
                [VM1],
                _use=True,
            ),
            False,
        ),
        (
            "verificationMethod is an object",
            lambda v: {
                "id": VICTIM,
                "verificationMethod": _vm(VM1, VICTIM, v["raw"]),
                "assertionMethod": [VM1],
            },
            False,
        ),
        (
            "a junk entry beside the key",
            lambda v: _doc(VICTIM, ["junk", _vm(VM1, VICTIM, v["raw"])], [VM1]),
            True,
        ),
        (
            "ed25519-priv codec over the key",
            lambda v: _doc(
                VICTIM,
                [
                    _vm(
                        VM1,
                        VICTIM,
                        publicKeyMultibase="z"
                        + multikey._b58encode(multikey.ED25519_PRIV_PREFIX + v["raw"]),
                    )
                ],
                [VM1],
            ),
            False,
        ),
    ],
)
def test_did_web_document_rules(serve, victim, label, build, expected):
    doc = build(victim)
    for vm in (
        doc.get("verificationMethod", []) if isinstance(doc.get("verificationMethod"), list) else []
    ):
        if isinstance(vm, dict) and doc.pop("_d", False):
            vm["publicKeyJwk"]["d"] = "AAAA"
        if isinstance(vm, dict) and doc.pop("_use", False):
            vm["publicKeyJwk"].update(use="enc", key_ops=["encrypt"])
    serve({VICTIM: doc})
    assert Verifier().check_vouch_credential(victim["cred"])[0] is expected, label
    assert Verifier.verify(victim["cred"])[0] is expected, label


def test_the_key_used_is_the_one_the_proof_names(serve, victim):
    # The document lists two keys; the credential signed by the second names #key-2.
    sk, raw, priv = _keypair()
    signer = Signer(private_key=priv, did=VICTIM)
    cred = signer.sign(intent=INTENT)
    body = {k: v for k, v in cred.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(body, signer._raw_priv, VICTIM + "#key-2")
    serve(
        {
            VICTIM: _doc(
                VICTIM,
                [_vm(VM1, VICTIM, victim["raw"]), _vm(VICTIM + "#key-2", VICTIM, raw)],
                [VM1, VICTIM + "#key-2"],
            )
        }
    )
    assert Verifier.verify(body)[0] is True
    # The same proof naming a key that does not exist is refused.
    body["proof"] = data_integrity.build_proof(
        {k: v for k, v in body.items() if k != "proof"}, signer._raw_priv, VICTIM + "#key-9"
    )
    assert Verifier.verify(body)[0] is False


def test_object_and_odd_issuers_never_raise():
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    body = {k: v for k, v in cred.items() if k != "proof"}
    body["issuer"] = {"id": signer.did}
    body["proof"] = data_integrity.build_proof(body, signer._raw_priv, signer.did + "#key-1")
    ok, passport = Verifier.verify(body, public_key=signer.get_public_key_multikey())
    assert ok is True and passport.issuer == signer.did
    # An object issuer naming someone else with the proof by this key: refused.
    other = copy.deepcopy(body)
    other.pop("proof")
    other["issuer"] = {"id": VICTIM}
    other["proof"] = data_integrity.build_proof(other, signer._raw_priv, signer.did + "#key-1")
    assert Verifier.verify(other, public_key=signer.get_public_key_multikey())[0] is False
    for issuer in (7, None, ["did:key:x"], {"id": 7}, ""):
        weird = copy.deepcopy(cred)
        weird["issuer"] = issuer
        assert Verifier.verify(weird, public_key=signer.get_public_key_multikey()) == (False, None)


def test_hostile_nesting_is_refused_not_raised():
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    deep = {}
    cursor = deep
    for _ in range(5000):
        cursor["x"] = {}
        cursor = cursor["x"]
    cred["credentialSubject"]["intent"]["extra"] = deep
    assert Verifier.verify(cred, public_key=signer.get_public_key_multikey()) == (False, None)
    assert Verifier.verify("[" * 100000 + "]" * 100000) == (False, None)


# ---------------------------------------------------------------------------
# D9: did:web to URL
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "did,url",
    [
        ("did:web:example.com", "https://example.com/.well-known/did.json"),
        ("did:web:example.com%3A8443", "https://example.com:8443/.well-known/did.json"),
        ("did:web:example.com:user:alice", "https://example.com/user/alice/did.json"),
        ("did:web:xn--bcher-kva.example", "https://xn--bcher-kva.example/.well-known/did.json"),
        ("did:web:trusted.example%40evil.example", None),
        ("did:web:trusted.example%3Ax%40evil.example", None),
        ("did:web:evil.example%2Fany%2Fpath%3F", None),
        ("did:web:example.com:..:..:other", None),
        ("did:web:example.com:a%2F..%2F..%2Fb", None),
        ("did:web:example.com:%2e%2e", None),
        ("did:web:example.com::x", None),
        ("did:web:example.com.", None),
        ("did:web:ex%61mple.com", None),
        ("did:web:8.8.8.8", None),
        ("did:web:0x7f000001", None),
        ("did:web:%5B2606%3A4700%3A4700%3A%3A1111%5D", None),
        ("did:web:", None),
        ("did:web:example.com%5Cevil.example", None),
        ("did:web:example.com%3A99999", None),
        ("did:web:example.com%3A0", None),
        ("did:web:example.com:a b", None),
        ("did:web:example.com:a%20b", None),
    ],
)
def test_did_web_to_url(did, url):
    if url is None:
        with pytest.raises(ValueError):
            did_web.did_web_to_url(did)
        with pytest.raises(ValueError):
            did_web.extract_domain_from_did_web(did)
    else:
        assert did_web.did_web_to_url(did) == url


def test_a_document_with_repeated_members_or_deep_nesting_is_refused():
    with pytest.raises(ValueError):
        did_web._parse_document(b'{"id":"a","id":"b"}')
    with pytest.raises(ValueError):
        did_web._parse_document(b"[" * 200000 + b"]" * 200000)
    with pytest.raises(ValueError):
        did_web._parse_document(b"\xff\xfe{")
    with pytest.raises(ValueError):
        did_web.DIDDocument.from_json([{"id": VICTIM}])


# ---------------------------------------------------------------------------
# Post-quantum downgrade on the resolving paths, and the composite proof
# ---------------------------------------------------------------------------


@pytest.fixture
def pq_victim(serve):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    pub, sec = generate_mldsa_keypair()
    pub_b, _ = generate_mldsa_keypair()
    sk, raw, priv = _keypair()
    signer = Signer(private_key=priv, did=VICTIM, mldsa_keypair=(pub, sec))

    def ml(vm_id, key):
        return {
            "id": vm_id,
            "type": "Multikey",
            "controller": VICTIM,
            "publicKeyMultibase": multikey.encode_mldsa_public(key),
        }

    return {"signer": signer, "raw": raw, "pub": pub, "pub_b": pub_b, "ml": ml, "serve": serve}


def test_a_published_mldsa_key_makes_the_post_quantum_proof_required(pq_victim):
    s = pq_victim
    dual = s["signer"].sign_post_quantum(INTENT)
    s["serve"](
        {
            VICTIM: _doc(
                VICTIM,
                [_vm(VM1, VICTIM, s["raw"]), s["ml"](VICTIM + "#key-2", s["pub"])],
                [VM1, VICTIM + "#key-2"],
            )
        }
    )
    assert vouch.verify(dual)[0] is True
    single = copy.deepcopy(dual)
    single["proof"] = next(p for p in dual["proof"] if p["cryptosuite"] == "eddsa-jcs-2022")
    assert vouch.verify(single)[0] is False
    assert Verifier().check_vouch_credential(single)[0] is False
    classical = s["signer"].sign(intent=INTENT)
    assert vouch.verify(classical)[0] is False


@pytest.mark.parametrize(
    "layout",
    ["ml key at another id", "another ml key at key-2", "ml key under authentication only"],
)
def test_the_mldsa_key_is_the_one_the_proof_names(pq_victim, layout):
    s = pq_victim
    dual = s["signer"].sign_post_quantum(INTENT)
    if layout == "ml key at another id":
        methods = [_vm(VM1, VICTIM, s["raw"]), s["ml"](VICTIM + "#mldsa44-1", s["pub"])]
        assertion = [VM1, VICTIM + "#mldsa44-1"]
        extra = {}
    elif layout == "another ml key at key-2":
        methods = [
            _vm(VM1, VICTIM, s["raw"]),
            s["ml"](VICTIM + "#key-2", s["pub_b"]),
            s["ml"](VICTIM + "#key-9", s["pub"]),
        ]
        assertion = [VM1, VICTIM + "#key-2"]
        extra = {}
    else:
        methods = [_vm(VM1, VICTIM, s["raw"]), s["ml"](VICTIM + "#key-2", s["pub"])]
        assertion = [VM1]
        extra = {"authentication": [VICTIM + "#key-2"]}
    s["serve"]({VICTIM: _doc(VICTIM, methods, assertion, **extra)})
    assert Verifier().check_vouch_credential(dual)[0] is False


def test_the_composite_profile_is_refused_even_with_the_mldsa_key():
    # The post-quantum profile is the proof set of two separate proofs only:
    # the earlier composite proof is an unsupported cryptosuite.
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    v = json.loads((ROOT / "test-vectors" / "hybrid-eddsa-mldsa44" / "vector.json").read_text())
    cred = v["signed_credential"]
    ed = Ed25519PublicKey.from_public_bytes(base64.b64decode(v["ed25519"]["public_key_b64"]))
    ml = base64.b64decode(v["mldsa"]["public_key_b64"])
    now = datetime(2026, 4, 26, 10, 1, tzinfo=timezone.utc)
    for kwargs in ({"mldsa_public_key": ml}, {}):
        outcome = Verifier.verify(cred, public_key=ed, now=now, replay_store=False, **kwargs)
        assert outcome.valid is False
        assert outcome.reason == "a proof uses an unsupported cryptosuite"


# 1952 and 2592 are ML-DSA-65 and ML-DSA-87 key sizes: a key of another level
# than the mldsa44-jcs-2024 proof is refused too.
@pytest.mark.parametrize("size", [0, 1311, 1313, 1952, 2560, 2592])
def test_an_mldsa_key_of_the_wrong_size_is_refused(size):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    signer = _did_key_pq_signer()
    dual = signer.sign_post_quantum(INTENT)
    assert (
        Verifier.verify(
            dual, public_key=signer.get_public_key_multikey(), mldsa_public_key=os.urandom(size)
        )[0]
        is False
    )


# ---------------------------------------------------------------------------
# D5, D12, proof contexts, types, vouchVersion (D13)
# ---------------------------------------------------------------------------


def test_a_small_order_key_handed_over_directly_is_refused():
    cred = _did_key_signer().sign(intent=INTENT)
    weak = Ed25519PublicKey.from_public_bytes((1).to_bytes(32, "little"))
    outcome = Verifier.verify(cred, public_key=weak)
    assert outcome[0] is False
    with pytest.raises(ValueError):
        data_integrity.verify_proof(cred, weak)


def test_proof_values_are_exact():
    signer = _did_key_signer()
    key = signer.get_public_key_multikey()
    cred = signer.sign(intent=INTENT)
    for value in (
        "z1" + cred["proof"]["proofValue"][1:],  # a leading zero byte: 65 bytes
        "z" + "2" * 400_000,  # over the base58 limit
        cred["proof"]["proofValue"][:-3],
        "u" + "A" * 86,
    ):
        bad = copy.deepcopy(cred)
        bad["proof"]["proofValue"] = value
        assert Verifier.verify(bad, public_key=key)[0] is False


def test_a_proof_context_other_than_the_documents_is_refused():
    signer = _did_key_signer()
    key = signer.get_public_key_multikey()
    cred = signer.sign(intent=INTENT)
    same = copy.deepcopy(cred)
    same["proof"]["@context"] = cred["@context"]
    assert Verifier.verify(same, public_key=key)[0] is True
    other = copy.deepcopy(cred)
    other["proof"]["@context"] = ["https://example.com/other-context"]
    assert Verifier.verify(other, public_key=key)[0] is False


@pytest.mark.parametrize(
    "path,value",
    [
        (("credentialSubject", "vouchVersion"), None),
        (("credentialSubject", "vouchVersion"), "2.0"),
        (("credentialSubject", "vouchVersion"), 1.0),
        (("type",), ["VerifiableCredential"]),
        (("type",), "VouchCredential"),
        (("@context",), ["https://www.w3.org/2018/credentials/v1"]),
        (("@context",), "https://www.w3.org/ns/credentials/v2"),
        (("credentialSubject", "intent", "resource"), ""),
        (("credentialSubject", "intent", "resource"), 42),
        (("credentialSubject", "intent", "resource"), None),
    ],
)
def test_shape_rules_refuse_before_any_signature(path, value):
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    target = cred
    for step in path[:-1]:
        target = target[step]
    if value is None:
        target.pop(path[-1], None)
    else:
        target[path[-1]] = value
    # Re-signed, so only the shape rule can refuse it.
    body = {k: v for k, v in cred.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(body, signer._raw_priv, signer.did + "#key-1")
    assert Verifier.verify(body, public_key=signer.get_public_key_multikey())[0] is False


def test_a_relative_resource_name_is_a_valid_resource():
    signer = _did_key_signer()
    cred = signer.sign(intent=dict(INTENT, resource="reports/q3.txt"))
    assert Verifier.verify(cred, trusted_root=[signer.did], replay_store=False)[0] is True
    assert (
        Verifier.verify(
            cred, trusted_root=[signer.did], expected_resource="reports/q3.txt", replay_store=False
        )[0]
        is True
    )
    assert (
        Verifier.verify(
            cred, trusted_root=[signer.did], expected_resource="reports/q4.txt", replay_store=False
        )[0]
        is False
    )


def test_issuance_refuses_a_resource_that_is_not_a_string():
    with pytest.raises(ValueError):
        _did_key_signer().sign(intent=dict(INTENT, resource=42))


# ---------------------------------------------------------------------------
# D4: time
# ---------------------------------------------------------------------------


def test_naive_now_and_skew_out_of_range_are_refused():
    cred = _did_key_signer().sign(intent=INTENT)
    with pytest.raises(timefmt.ProtocolTimeError):
        Verifier.verify(cred, now=datetime.now())
    for skew in (-1, 121, 10**9):
        with pytest.raises(timefmt.ProtocolTimeError):
            Verifier.verify(cred, clock_skew_seconds=skew)
        with pytest.raises(timefmt.ProtocolTimeError):
            Verifier(clock_skew_seconds=skew)


def test_an_old_credential_cannot_be_stretched_by_a_huge_skew():
    signer = _did_key_signer()
    old = signer.sign(
        intent=INTENT,
        valid_from=datetime.now(timezone.utc) - timedelta(days=400),
        valid_seconds=300,
    )
    with pytest.raises(timefmt.ProtocolTimeError):
        Verifier.verify(old, clock_skew_seconds=10**9)
    assert Verifier.verify(old, clock_skew_seconds=120)[0] is False


def test_an_inverted_window_and_bad_times_are_refused():
    signer = _did_key_signer()
    for valid_from, valid_until in [
        ("2026-11-29T00:10:00Z", "2026-11-29T00:00:00Z"),
        ("2026-11-29T00:00:00", "2026-11-29T00:05:00Z"),
        ("2026-02-30T00:00:00Z", "2026-11-29T00:05:00Z"),
        ("2026-11-29T24:00:00Z", "2026-11-29T00:05:00Z"),
    ]:
        cred = signer.sign(intent=INTENT)
        body = {k: v for k, v in cred.items() if k != "proof"}
        body["validFrom"], body["validUntil"] = valid_from, valid_until
        body["proof"] = data_integrity.build_proof(body, signer._raw_priv, signer.did + "#key-1")
        now = datetime(2026, 11, 29, 0, 2, tzinfo=timezone.utc)
        assert Verifier.verify(body, now=now)[0] is False


@pytest.mark.parametrize("field", ["validFrom", "validUntil"])
@pytest.mark.parametrize("value", [None, 0, "", ["2026-11-29T00:00:00Z"]])
def test_a_null_or_odd_window_bound_is_refused(field, value):
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    body = {k: v for k, v in cred.items() if k != "proof"}
    body[field] = value
    body["proof"] = data_integrity.build_proof(body, signer._raw_priv, signer.did + "#key-1")
    outcome = Verifier.verify(body)
    assert outcome == (False, None)
    if value is None:
        assert outcome.reason == "the credential has no validity window"
    del body[field]
    assert Verifier.verify(body)[0] is False


def test_proof_expires_and_created_are_checked():
    signer = _did_key_signer()
    for field, value in [
        ("expires", "2000-01-01T00:00:00Z"),
        ("expires", "soon"),
        ("created", "yesterday"),
    ]:
        cred = signer.sign(intent=INTENT)
        body = {k: v for k, v in cred.items() if k != "proof"}
        proof = {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": "2026-11-29T00:00:00Z",
            "verificationMethod": signer.did + "#key-1",
            "proofPurpose": "assertionMethod",
        }
        proof[field] = value
        signing_input = data_integrity.hash_data(body, proof)
        proof["proofValue"] = "z" + multikey._b58encode(signer._raw_priv.sign(signing_input))
        body["proof"] = proof
        assert Verifier.verify(body)[0] is False, field


# ---------------------------------------------------------------------------
# D2: status, D3: replay
# ---------------------------------------------------------------------------


def _with_status(signer, bits=(), index=7):
    from vouch.status.list import (
        StatusList,
        build_status_list_credential,
        build_status_list_entry,
    )

    url = "https://status.example/1"
    lst = StatusList(status_list_id=url)
    for b in bits:
        lst.revoke(b)
    doc = build_status_list_credential(
        issuer_did=signer.did,
        status_list=lst,
        valid_from=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    doc["proof"] = data_integrity.build_proof(doc, signer._raw_priv, signer.did + "#key-1")
    entry = build_status_list_entry(status_list_credential=url, status_list_index=index)
    cred = signer.sign(intent=INTENT, credential_status=entry)
    return cred, (lambda u: copy.deepcopy(doc) if u == url else (_ for _ in ()).throw(OSError()))


def test_status_is_checked_by_default():
    signer = _did_key_signer()
    good, fetch = _with_status(signer, bits=())
    assert Verifier.verify(good, trusted_root=[signer.did], status_fetch=fetch)[0] is True
    revoked, fetch = _with_status(signer, bits=(7,))
    outcome = Verifier.verify(revoked, trusted_root=[signer.did], status_fetch=fetch)
    assert outcome == (False, None) and outcome.reason == "revoked"
    assert (
        Verifier.verify(revoked, trusted_root=[signer.did], status_fetch=fetch, check_status=False)[
            0
        ]
        is True
    )

    def down(url):
        raise OSError("down")

    outcome = Verifier.verify(good, trusted_root=[signer.did], status_fetch=down)
    assert outcome.reason == "status_unavailable"
    pinned = {signer.did: signer.get_public_key_jwk()}
    assert (
        Verifier(trusted_root=pinned, status_fetch=fetch).check_vouch_credential(revoked)[0]
        is False
    )


def test_a_revoked_grant_refuses_the_chain():
    from vouch.status.list import (
        StatusList,
        build_status_list_credential,
        build_status_list_entry,
    )

    root, agent = _did_key_signer(), _did_key_pq_signer()
    url = "https://status.example/root"
    lst = StatusList(status_list_id=url)
    lst.revoke(3)
    doc = build_status_list_credential(
        issuer_did=root.did,
        status_list=lst,
        valid_from=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    doc["proof"] = data_integrity.build_proof(doc, root._raw_priv, root.did + "#key-1")
    grant = root.sign(
        intent=dict(INTENT, delegatee=agent.did),
        valid_seconds=3600,
        credential_status=build_status_list_entry(status_list_credential=url, status_list_index=3),
    )
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    outcome = Verifier.verify(
        leaf, trusted_root=[root.did], status_fetch=lambda u: copy.deepcopy(doc)
    )
    assert outcome[0] is False and outcome.reason == "delegation_revoked"
    assert Verifier.verify(leaf, trusted_root=[root.did], check_status=False)[0] is True
    # An unreachable status list for the grant refuses too.
    down = Verifier.verify(leaf, trusted_root=[root.did], status_fetch=lambda u: {}.pop("x"))
    assert down.reason == "delegation_status_unavailable"


def test_replay_store_accepts_a_credential_once():
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    pinned = [signer.did]
    store = MemoryReplayStore()
    assert Verifier.verify(cred, trusted_root=pinned, replay_store=store)[0] is True
    second = Verifier.verify(cred, trusted_root=pinned, replay_store=store)
    assert second[0] is False and second.reason == "this credential was already used"
    verifier = Verifier(replay_store=MemoryReplayStore())
    assert verifier.check_vouch_credential(cred, trusted_root=pinned)[0] is True
    assert verifier.check_vouch_credential(cred, trusted_root=pinned)[0] is False
    # Turned off explicitly, there is no replay tracking.
    assert Verifier.verify(cred, trusted_root=pinned, replay_store=False)[0] is True
    assert Verifier.verify(cred, trusted_root=pinned, replay_store=False)[0] is True


def test_a_failing_replay_store_refuses():
    class Broken:
        def check_and_mark_sync(self, key, expires_at, now=None):
            raise ReplayStoreError("down")

    cred = _did_key_signer().sign(intent=INTENT)
    assert Verifier.verify(cred, replay_store=Broken())[0] is False


def test_async_verification_uses_the_replay_store_it_is_given():
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    store = MemoryReplayStore()
    key = signer.get_public_key_multikey()

    async def run():
        options = {"replay_store": store, "allow_did_resolution": False}
        first = (await Verifier.averify(cred, public_key=key, **options))[0]
        second = (await Verifier.averify(cred, public_key=key, **options))[0]
        third = (await Verifier(**options).acheck_vouch_credential(cred))[0]
        return first, second, third

    assert asyncio.run(run()) == (True, False, False)


def test_async_verification_honours_roots_for_chains():
    root, agent = _did_key_signer(), _did_key_pq_signer()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign(intent=INTENT, parent_credential=grant)

    async def run():
        v = Verifier(allow_did_resolution=False, replay_store=False)
        return (
            (await v.acheck_vouch_credential(leaf))[0],
            (await v.acheck_vouch_credential(leaf, trusted_root=[root.did]))[0],
            (
                await Verifier.averify(
                    leaf, trusted_root=[root.did], allow_did_resolution=False, replay_store=False
                )
            )[0],
        )

    assert asyncio.run(run()) == (False, True, True)


# ---------------------------------------------------------------------------
# Passport and delegation grants
# ---------------------------------------------------------------------------


def test_did_web_grants_are_checked_with_the_key_their_proof_names(serve):
    agent = _did_key_signer()
    grantor = "did:web:grantor.example"
    sk1, raw1, priv1 = _keypair()
    sk2, raw2, priv2 = _keypair()
    g_signer = Signer(private_key=priv1, did=grantor)

    def grant_by(sk, vm):
        g = g_signer.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
        body = {k: v for k, v in g.items() if k != "proof"}
        body["proof"] = data_integrity.build_proof(body, sk, vm)
        return body

    doc = _doc(
        grantor,
        [_vm(grantor + "#key-1", grantor, raw1), _vm(grantor + "#key-2", grantor, raw2)],
        [grantor + "#key-1", grantor + "#key-2"],
    )
    serve({grantor: doc})
    ok_leaf = agent.sign(intent=INTENT, parent_credential=grant_by(sk2, grantor + "#key-2"))
    assert Verifier.verify(ok_leaf, trusted_root=[grantor])[0] is True
    bad_leaf = agent.sign(intent=INTENT, parent_credential=grant_by(sk1, grantor + "#key-9"))
    assert Verifier.verify(bad_leaf, trusted_root=[grantor])[0] is False
    serve(
        {
            grantor: _doc(
                grantor,
                [_vm(grantor + "#key-1", grantor, raw1)],
                [],
                authentication=[grantor + "#key-1"],
            )
        }
    )
    auth_leaf = agent.sign(intent=INTENT, parent_credential=grant_by(sk1, grantor + "#key-1"))
    assert Verifier.verify(auth_leaf, trusted_root=[grantor])[0] is False


def test_post_quantum_required_reaches_every_grant():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    root, agent = _did_key_signer(), _did_key_pq_signer()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign_post_quantum(INTENT, parent_credential=grant)
    assert (
        verify_delegation_chain(leaf, trusted_root=[root.did], require_post_quantum=True)
        == "delegation_signature_invalid"
    )
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) is None


# ---------------------------------------------------------------------------
# Integrations (D14) and the Agent
# ---------------------------------------------------------------------------


def test_hasura_roles_come_from_the_verified_issuer_only():
    from _guard_kit import guard

    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    attacker = _did_key_signer()
    hasura_intent = {
        "action": "hasura.request",
        "target": "api",
        "resource": "https://api.example/graphql",
    }
    cred = attacker.sign(intent=hasura_intent, reputation_score=100)
    cred_body = {k: v for k, v in cred.items() if k != "proof"}
    cred_body["credentialSubject"]["id"] = "did:web:ops-admin.example"
    cred_body["proof"] = data_integrity.build_proof(
        cred_body, attacker._raw_priv, attacker.did + "#key-1"
    )
    hook = HasuraWebhook(
        guard({"allowAnyIssuer": True}, target="api"),
        resource=hasura_intent["resource"],
        roles=RoleMapping(did_roles={"did:web:ops-admin.example": "admin"}),
    )
    ok, session = hook.authenticate({"Vouch-Credential": json.dumps(cred_body)})
    assert ok is True
    assert session["X-Hasura-Role"] == "agent_minimal"
    assert session["X-Hasura-User-Id"] == attacker.did


def test_hasura_fails_closed_when_its_stores_fail():
    from _guard_kit import guard

    from vouch.guard import Guard
    from vouch.guard.hasura import HasuraWebhook
    from vouch.replay import MemoryReplayStore

    signer = _did_key_signer()
    intent = {
        "action": "hasura.request",
        "target": "api",
        "resource": "https://api.example/graphql",
    }
    headers = {"Vouch-Credential": json.dumps(signer.sign(intent=intent))}

    class Down:
        def is_revoked(self, did):
            raise ConnectionError("down")

        def check_and_mark_sync(self, *a, **k):
            raise ConnectionError("down")

    with_registry = Guard(
        guard({"allowAnyIssuer": True}, target="api").policy,
        replay_store=MemoryReplayStore(),
        revocation_registry=Down(),
    )
    assert (
        HasuraWebhook(with_registry, resource=intent["resource"]).authenticate(headers)[0] is False
    )
    down_store = guard({"allowAnyIssuer": True}, target="api", store=Down())
    assert HasuraWebhook(down_store, resource=intent["resource"]).authenticate(headers)[0] is False


def test_safetensors_without_key_refuses_swapped_weights(tmp_path):
    import struct

    from vouch.integrations import safetensors as st

    signer = _did_key_signer()
    path = tmp_path / "m.safetensors"
    header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    path.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00\x00\x80\x3f")
    st.sign_safetensors(signer, str(path), valid_seconds=3600)
    assert st.verify_safetensors(str(path), expected_issuer=signer.did)[0] is True
    head, _data = st._read(str(path))
    data = b"\xde\xad\xbe\xef"
    st._write(str(path), head, data)
    cred = json.loads(head["__metadata__"]["vouch_credential"])
    cred["credentialSubject"]["intent"]["resource"] = st._RESOURCE_PREFIX + st.safetensors_digest(
        str(path)
    )
    head["__metadata__"]["vouch_credential"] = json.dumps(cred)
    st._write(str(path), head, data)
    assert st.verify_safetensors(str(path), expected_issuer=signer.did)[0] is False
    (tmp_path / "junk.safetensors").write_bytes(b"\x01")
    junk = str(tmp_path / "junk.safetensors")
    assert st.verify_safetensors(junk, expected_issuer=signer.did) == (False, None)


def test_an_a2a_credential_lifted_onto_another_card_is_refused():
    from _guard_kit import guard

    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    signer = _did_key_signer()
    g = guard(
        {"issuers": [signer.did]},
        rules=[
            {
                "did": "*",
                "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}],
            }
        ],
        target=None,
    )
    card = sign_agent_card(signer, {"name": "a", "url": "https://agent-a.example/a2a"})
    assert check_agent_card(g, card).allowed is True
    lifted = dict(card, url="https://agent-b.example/a2a")
    assert check_agent_card(g, lifted).allowed is False


def test_agent_load_checks_the_did_matches_the_key():
    from vouch.agent import AgentIdentity

    a = AgentIdentity(persist=False, allow_key_export=True)
    b = AgentIdentity(persist=False)
    with pytest.raises(ValueError):
        AgentIdentity.load(a.private_key_jwk, b.did)
    with pytest.raises(ValueError):
        AgentIdentity.load(a.private_key_jwk, a.did, public_key_jwk=b.public_key_jwk)
    same = AgentIdentity.load(a.private_key_jwk, a.did)
    assert same.verify(same.sign(intent=INTENT))[0] is True
    # A did:web identity's key is checked against its DID document when verified.
    assert (
        AgentIdentity.load(a.private_key_jwk, "did:web:agent.example").did
        == "did:web:agent.example"
    )


def test_identity_generated_keys_pass_the_strict_checks():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    from vouch.crypto.ed25519_check import check_public_key

    check_public_key(raw)


def test_the_one_line_verify_passes_every_option_through():
    import inspect

    import vouch.verifier as V
    from vouch.net.hosts import as_hosts, host_listed, in_both

    full = set(inspect.signature(V.Verifier.verify).parameters) - {
        "credential",
        "public_key",
        "clock_skew_seconds",
        "mldsa_key_resolver",
    }
    one_line = set(inspect.signature(V.verify).parameters)
    assert full <= one_line
    # A host has to be in the policy's list, and in the one given here.
    assert in_both((), ()) == () and in_both(("a.example",), ()) == ("a.example",)
    assert in_both((), ("a.example",)) == ("a.example",)
    assert in_both(("a.example", "b.example"), ("b.example:443",)) == ("b.example",)
    # One name given as text is that host, and no part of it is another one.
    assert as_hosts("My-Agent.example") == ("my-agent.example",)
    assert not host_listed(
        "agent.example", V._KeySource(fetch_hosts="my-agent.example").fetch_hosts
    )
    none = in_both(("a.example",), ("b.example",))
    assert none and not any(host_listed(host, none) for host in ("a.example", "b.example"))
    signer = _did_key_signer()
    good, fetch = _with_status(signer, bits=(7,))
    assert vouch.verify(good, trusted_root=[signer.did], status_fetch=fetch).reason == "revoked"
