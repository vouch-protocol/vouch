"""
Generate the shared test vectors for the grader's identity and evidence checks.

Each case gives a DID, the document fetched for it (or, as didDocumentBody, the
raw text served for it, which each implementation parses as strict JSON), the
documents a fetcher
would return by URL (status lists), the agent cards found, and what every
implementation must produce: the signals
(`vouch.profiles.reputation.grade.did_signals` in Python, `didSignals` in
agent-trust-index/grader-worker/evidence.js) and the score they earn. The
reasons are part of the contract, so both implementations print the same text.

Keys are derived from fixed seeds so a re-run reproduces the Ed25519 material;
the ML-DSA-44 and SLH-DSA-SHA2-128s public keys come from fresh keypairs, so a
re-run changes those bytes and the vector must be regenerated as a whole.

Run from the repository root:

    python test-vectors/grade/generate.py
"""

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import data_integrity, multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa44_keypair, generate_slhdsa128_keypair
from vouch.profiles.reputation.grade import KEY_FORMATS, did_signals, parse_json, score_signals
from vouch.status.list import StatusList
from vouch.tools.onboard import build_did_document

DID = "did:web:grade.example"
OTHER = "did:web:other.example"
NOW = "2026-11-11T00:00:00Z"
CREATED = datetime(2026, 1, 1, tzinfo=timezone.utc)
VALID_FROM = "2026-01-01T00:00:00Z"
VALID_UNTIL = "2036-01-01T00:00:00Z"
LIST_URL = "https://grade.example/credentials/status/1.json"
CARD_URL = "https://agent.grade.example/a2a"


def _key(seed: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


def _b64u(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _raw_pub(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


KEY1 = _key("vouch-protocol grade vector key-1")
STRANGER = _key("vouch-protocol grade vector stranger")
MLDSA_PUB, _MLDSA_PRIV = generate_mldsa44_keypair()
SLHDSA_PUB, _SLHDSA_PRIV = generate_slhdsa128_keypair()


def _ec_key(seed: bytes, curve: ec.EllipticCurve) -> ec.EllipticCurvePublicKey:
    scalar = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (2**200)
    return ec.derive_private_key(scalar + 1, curve).public_key()


# Elliptic-curve and RSA keys the grader reads, besides Ed25519 and the
# post-quantum keys. The RSA key is fresh on each run, like the ML-DSA-44 key.
EC_KEYS = {
    "P-256": (_ec_key(b"vouch-protocol grade vector p256", ec.SECP256R1()), 0x1200, 32),
    "P-384": (_ec_key(b"vouch-protocol grade vector p384", ec.SECP384R1()), 0x1201, 48),
    "secp256k1": (_ec_key(b"vouch-protocol grade vector k256", ec.SECP256K1()), 0xE7, 32),
}
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
RSA_SHORT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()


def _varint(code: int) -> bytes:
    return multikey._varint(code)


def _compressed(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)


def _rsa_der(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)


def _int_b64u(value: int, size: int) -> str:
    return _b64u(value.to_bytes(size, "big"))


def _off_curve_x(name: str, size: int) -> bytes:
    """The first x, counting up from a fixed start, that no point of the
    curve has: the cryptography package refuses the compressed point."""
    curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "secp256k1": ec.SECP256K1}[name]()
    x = int.from_bytes(hashlib.sha256(f"off curve {name}".encode()).digest(), "big")
    while True:
        raw = x.to_bytes(size, "big")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x02" + raw)
        except ValueError:
            return raw
        x += 1


def _ec_jwk(name: str, cut: int = 0) -> dict:
    key, _, size = EC_KEYS[name]
    numbers = key.public_numbers()
    x = numbers.x.to_bytes(size, "big")[cut:]
    return {"kty": "EC", "crv": name, "x": _b64u(x), "y": _int_b64u(numbers.y, size)}


def _rsa_jwk(key: rsa.RSAPublicKey) -> dict:
    numbers = key.public_numbers()
    n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "n": _b64u(n), "e": _b64u(numbers.e.to_bytes(3, "big"))}


def _only_key(fragment: str, **key) -> dict:
    vm = dict({"id": f"{DID}#{fragment}", "controller": DID}, **key)
    return _doc([vm], [f"{DID}#{fragment}"])


def _multikey_only(raw: bytes, base: str = "z") -> dict:
    text = "z" + multikey._b58encode(raw) if base == "z" else "u" + _b64u(raw)
    return _only_key("key-1", type="Multikey", publicKeyMultibase=text)


def _jwk_only(jwk: dict) -> dict:
    return _only_key("key-1", type="JsonWebKey2020", publicKeyJwk=jwk)


def key_format_cases() -> list:
    """For each key type the grader reads besides Ed25519 and the
    post-quantum keys: a good key, one of the wrong length, and the same bytes
    under a codec or key type the grader does not know."""
    cases = []
    for name, (key, codec, _size) in EC_KEYS.items():
        slug = name.lower()
        point = _compressed(key)
        cases += [
            _case(
                f"multikey-{slug}",
                f"The only key is a {name} Multikey.",
                doc=_multikey_only(_varint(codec) + point),
            ),
            _case(
                f"multikey-{slug}-wrong-length",
                f"The only key is a {name} Multikey one byte short.",
                doc=_multikey_only(_varint(codec) + point[:-1]),
            ),
            _case(
                f"multikey-{slug}-uncompressed",
                f"The only key is a {name} Multikey with the point uncompressed.",
                doc=_multikey_only(
                    _varint(codec)
                    + key.public_bytes(
                        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                    )
                ),
            ),
            _case(f"jwk-{slug}", f"The only key is a {name} JWK.", doc=_jwk_only(_ec_jwk(name))),
            _case(
                f"jwk-{slug}-wrong-length",
                f"The only key is a {name} JWK whose x is one byte short.",
                doc=_jwk_only(_ec_jwk(name, cut=1)),
            ),
        ]
    for name, (key, codec, size) in EC_KEYS.items():
        slug = name.lower()
        numbers = key.public_numbers()
        cases += [
            _case(
                f"multikey-{slug}-off-curve",
                f"The only key is a {name} Multikey whose x has no point on the curve.",
                doc=_multikey_only(_varint(codec) + b"\x02" + _off_curve_x(name, size)),
            ),
            _case(
                f"multikey-{slug}-x-too-large",
                f"The only key is a {name} Multikey whose x is not below the field prime.",
                doc=_multikey_only(_varint(codec) + b"\x02" + b"\xff" * size),
            ),
            _case(
                f"jwk-{slug}-off-curve",
                f"The only key is a {name} JWK whose y does not match its x.",
                doc=_jwk_only(dict(_ec_jwk(name), y=_int_b64u(numbers.y ^ 1, size))),
            ),
        ]
    cases += [
        _case(
            "multikey-rsa",
            "The only key is an RSA-2048 Multikey (a DER RSAPublicKey).",
            doc=_multikey_only(_varint(0x1205) + _rsa_der(RSA_KEY)),
        ),
        _case(
            "multikey-rsa-1024",
            "The only key is an RSA-1024 Multikey, a size the grader does not read.",
            doc=_multikey_only(_varint(0x1205) + _rsa_der(RSA_SHORT_KEY)),
        ),
        _case(
            "multikey-rsa-truncated",
            "The only key is an RSA Multikey cut one byte short.",
            doc=_multikey_only(_varint(0x1205) + _rsa_der(RSA_KEY)[:-1]),
        ),
        _case("jwk-rsa", "The only key is an RSA-2048 JWK.", doc=_jwk_only(_rsa_jwk(RSA_KEY))),
        _case(
            "jwk-rsa-1024",
            "The only key is an RSA-1024 JWK.",
            doc=_jwk_only(_rsa_jwk(RSA_SHORT_KEY)),
        ),
        _case(
            "jwk-rsa-without-exponent",
            "The only key is an RSA JWK with no e.",
            doc=_jwk_only({k: v for k, v in _rsa_jwk(RSA_KEY).items() if k != "e"}),
        ),
        _case(
            "multikey-unknown-codec",
            "The only key is a P-256 point under a multicodec (0x1202, p521-pub) the "
            "grader does not read, on a verification method with no id.",
            doc=_doc(
                [
                    {
                        "type": "Multikey",
                        "controller": DID,
                        "publicKeyMultibase": "z"
                        + multikey._b58encode(_varint(0x1202) + _compressed(EC_KEYS["P-256"][0])),
                    }
                ],
                [],
            ),
        ),
        _case(
            "jwk-unknown-curve",
            "The only key is a JWK on a curve the grader does not "
            "read (X25519, a key-agreement curve).",
            doc=_jwk_only({"kty": "OKP", "crv": "X25519", "x": _b64u(bytes(32))}),
        ),
        _case(
            "jwk-unknown-type",
            "The only key is a JWK of a type the grader does not read.",
            doc=_jwk_only({"kty": "oct", "k": _b64u(bytes(32))}),
        ),
        _case(
            "multikey-p256-private-codec",
            "The only key carries the P-256 private-key multicodec.",
            doc=_multikey_only(_varint(0x1306) + bytes(32)),
        ),
        _case(
            "jwk-mldsa44-private",
            "The only key is an ML-DSA-44 JWK that carries priv.",
            doc=_jwk_only(
                {
                    "kty": "AKP",
                    "alg": "ML-DSA-44",
                    "pub": _b64u(MLDSA_PUB),
                    "priv": _b64u(bytes(32)),
                }
            ),
        ),
        _case(
            "unreadable-key-then-readable-key",
            "A key the grader cannot read comes before an Ed25519 key, which counts.",
            doc=_doc(
                [
                    {
                        "id": f"{DID}#key-1",
                        "type": "Multikey",
                        "controller": DID,
                        "publicKeyMultibase": "z"
                        + multikey._b58encode(_varint(0x1202) + bytes(33)),
                    },
                    _jwk_vm("key-2", KEY1),
                ],
                [f"{DID}#key-2"],
            ),
        ),
    ]
    return cases


def _jwk_vm(fragment: str, key: Ed25519PrivateKey, controller: str = DID) -> dict:
    return {
        "id": f"{DID}#{fragment}",
        "type": "JsonWebKey2020",
        "controller": controller,
        "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64u(_raw_pub(key))},
    }


def _mldsa_vm(fragment: str = "mldsa44-1", raw: bytes = MLDSA_PUB, controller: str = DID) -> dict:
    return {
        "id": f"{DID}#{fragment}",
        "type": "Multikey",
        "controller": controller,
        "publicKeyMultibase": "z" + multikey._b58encode(multikey.MLDSA44_PUB_PREFIX + raw),
    }


def _doc(vms, assertion, service=None) -> dict:
    doc = {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": DID,
        "verificationMethod": vms,
        "authentication": [f"{DID}#key-1"],
        "assertionMethod": assertion,
    }
    if service is not None:
        doc["service"] = service
    return doc


SERVICE = [{"id": f"{DID}#revocation", "type": "BitstringStatusList", "serviceEndpoint": LIST_URL}]
BASE_DOC = _doc(
    [_jwk_vm("key-1", KEY1), _mldsa_vm()],
    [f"{DID}#key-1", f"{DID}#mldsa44-1"],
    SERVICE,
)


def _sign(cred: dict, key: Ed25519PrivateKey, vm: str) -> dict:
    signed = copy.deepcopy(cred)
    signed.pop("proof", None)
    signed["proof"] = data_integrity.build_proof(signed, key, vm, created=CREATED)
    return signed


def _status_list(
    issuer: str = DID,
    valid_until: str = VALID_UNTIL,
    key: Ed25519PrivateKey = KEY1,
    vm: str = f"{DID}#key-1",
    encoded: str = "",
) -> dict:
    lst = StatusList(status_list_id=LIST_URL, status_purpose="revocation")
    cred = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": LIST_URL,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": issuer,
        "validFrom": VALID_FROM,
        "validUntil": valid_until,
        "credentialSubject": {
            "id": LIST_URL + "#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": encoded or lst.encode(),
        },
    }
    return _sign(cred, key, vm)


def _card_credential(
    issuer: str = DID,
    target: str = CARD_URL,
    key: Ed25519PrivateKey = KEY1,
    vm: str = f"{DID}#key-1",
) -> dict:
    cred = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "id": "urn:uuid:5d3f1a2e-7c4b-4e0a-9b1d-2f6a8c0e4d71",
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": issuer,
        "validFrom": VALID_FROM,
        "validUntil": VALID_UNTIL,
        "credentialSubject": {
            "id": issuer,
            "vouchVersion": "1.0",
            "intent": {"action": "operate", "target": target, "resource": "a2a:agent-card"},
        },
    }
    return _sign(cred, key, vm)


def _card(credential=None, **extra) -> dict:
    card = {
        "name": "Grade Example Agent",
        "description": "An agent used by the grader vectors.",
        "url": CARD_URL,
        "version": "1.0.0",
        "capabilities": {"streaming": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "qa", "name": "Q&A", "description": "Answers questions."}],
    }
    card.update(extra)
    if credential is not None:
        card["vouchCredential"] = credential
    return card


_BASE = object()


def _case(name, description, doc=_BASE, documents=None, cards=None) -> dict:
    return {
        "name": name,
        "description": description,
        "did": DID,
        "didDocument": BASE_DOC if doc is _BASE else doc,
        "documents": {LIST_URL: _status_list()} if documents is None else documents,
        "cards": [] if cards is None else cards,
    }


def _short_list() -> str:
    import base64
    import gzip

    return "u" + base64.urlsafe_b64encode(gzip.compress(bytes(1024), mtime=0)).rstrip(b"=").decode()


def _as_other(value):
    """The same JSON with every mention of the DID replaced by the other DID."""
    return json.loads(json.dumps(value).replace(DID, OTHER))


def _with_id(doc_id) -> dict:
    return dict(BASE_DOC, id=doc_id)


def _multikey_vm(fragment: str, prefix: bytes, raw: bytes) -> dict:
    return {
        "id": f"{DID}#{fragment}",
        "type": "Multikey",
        "controller": DID,
        "publicKeyMultibase": "z" + multikey._b58encode(prefix + raw),
    }


def identity_cases() -> list:
    signed_card = [_card(_card_credential())]
    other_list = _status_list(issuer=OTHER, vm=f"{OTHER}#key-1")
    other_card = _card(_card_credential(issuer=OTHER, vm=f"{OTHER}#key-1"))
    return [
        _case(
            "document-of-another-domain",
            "The document, status list and signed card another DID publishes for "
            "itself, served for this DID.",
            doc=_as_other(BASE_DOC),
            documents={LIST_URL: other_list},
            cards=[other_card],
        ),
        _case(
            "document-id-names-another-did",
            "This DID's keys, status list and signed card under a document whose "
            "id is another DID.",
            doc=_with_id(OTHER),
            cards=signed_card,
        ),
        _case(
            "document-without-id",
            "A document with no id member.",
            doc={k: v for k, v in BASE_DOC.items() if k != "id"},
            cards=signed_card,
        ),
        _case(
            "document-id-empty",
            "A document whose id is an empty string.",
            doc=_with_id(""),
        ),
        _case(
            "document-id-different-case",
            "A document whose id differs from the DID only in letter case.",
            doc=_with_id("did:web:Grade.Example"),
            cards=signed_card,
        ),
        _case(
            "document-id-path-form",
            "A document whose id is a path-based DID under the same domain.",
            doc=_with_id(f"{DID}:agents:one"),
        ),
        _case(
            "document-id-with-fragment",
            "A document whose id is the DID followed by a fragment.",
            doc=_with_id(f"{DID}#key-1"),
        ),
        _case(
            "document-id-url",
            "A document whose id is the domain's URL.",
            doc=_with_id("https://grade.example"),
        ),
        _case(
            "document-id-trailing-space",
            "A document whose id is the DID followed by a space.",
            doc=_with_id(DID + " "),
        ),
        _case(
            "document-id-not-a-string",
            "A document whose id is a list holding the DID.",
            doc=_with_id([DID]),
        ),
        *[
            dict(
                _case(
                    f"document-holds-{name}",
                    f"The document's body holds {constant}, which is not JSON; a signed "
                    "card is served.",
                    doc=None,
                    cards=signed_card,
                ),
                didDocumentBody=json.dumps(BASE_DOC)[:-1] + f', "weight": {constant}}}',
            )
            for name, constant in (
                ("nan", "NaN"),
                ("infinity", "Infinity"),
                ("minus-infinity", "-Infinity"),
            )
        ],
        dict(
            _case(
                "document-with-byte-order-mark",
                "The document's body starts with a UTF-8 byte order mark, which is "
                "dropped before the JSON is read.",
                doc=None,
            ),
            didDocumentBody="\ufeff" + json.dumps(BASE_DOC),
        ),
        _case(
            "document-not-an-object",
            "The fetched document is a JSON list holding the DID document.",
            doc=[BASE_DOC],
            cards=signed_card,
        ),
        _case(
            "no-document",
            "Nothing is served for the DID; a signed card is.",
            doc=None,
            cards=signed_card,
        ),
        _case(
            "verification-method-not-a-list-of-objects",
            "The verificationMethod list holds a string beside a key.",
            doc=dict(BASE_DOC, verificationMethod=["#key-1", _jwk_vm("key-1", KEY1)]),
        ),
        _case(
            "document-without-keys",
            "The DID resolves, and its document lists no verification method.",
            doc=_doc([], []),
        ),
        _case(
            "multikey-ed25519",
            "The only key is an Ed25519 Multikey.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, _raw_pub(KEY1))],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "vouch-did-document-post-quantum",
            "The document `vouch did-document` builds for an identity with an Ed25519 "
            "key and both post-quantum keys.",
            doc=build_did_document(
                DID,
                json.dumps({"kty": "OKP", "crv": "Ed25519", "x": _b64u(_raw_pub(KEY1))}),
                multikey.encode_mldsa44_public(MLDSA_PUB),
                multikey.encode_slhdsa128_public(SLHDSA_PUB),
            ),
        ),
        _case(
            "multikey-mldsa44-only",
            "The only key is an ML-DSA-44 Multikey, a post-quantum key with no Ed25519 "
            "key beside it.",
            doc=_doc(
                [_multikey_vm("key-2", multikey.MLDSA44_PUB_PREFIX, MLDSA_PUB)],
                [f"{DID}#key-2"],
            ),
        ),
        _case(
            "multikey-slhdsa128-only",
            "The only key is an SLH-DSA-SHA2-128s Multikey (base64url).",
            doc=_doc(
                [
                    {
                        "id": f"{DID}#key-3",
                        "type": "Multikey",
                        "controller": DID,
                        "publicKeyMultibase": multikey.encode_slhdsa128_public(SLHDSA_PUB),
                    }
                ],
                [f"{DID}#key-3"],
            ),
        ),
        _case(
            "multikey-ed25519-private-codec",
            "The only key carries the Ed25519 private-key multicodec, which no "
            "verifier reads as a public key.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PRIV_PREFIX, _raw_pub(KEY1))],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "jwk-with-private-key",
            "The only JWK carries its private key (d), beside an Ed25519 Multikey.",
            doc=_doc(
                [
                    dict(
                        _jwk_vm("key-1", KEY1),
                        publicKeyJwk=dict(
                            _jwk_vm("key-1", KEY1)["publicKeyJwk"], d=_b64u(b"\x01" * 32)
                        ),
                    ),
                    _multikey_vm("key-2", multikey.ED25519_PUB_PREFIX, _raw_pub(KEY1)),
                ],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "multikey-base58-too-long",
            "The only key is a private-key Multikey longer than any verifier reads.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PRIV_PREFIX, bytes(6100))],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "multikey-mldsa44-old-codec",
            "The only key is an ML-DSA-44 key under a draft multicodec (0x1207) that "
            "was never registered.",
            doc=_doc(
                [_multikey_vm("key-2", bytes([0x87, 0x24]), MLDSA_PUB)],
                [f"{DID}#key-2"],
            ),
        ),
        _case(
            "multikey-ed25519-wrong-length",
            "The only key has the Ed25519 multicodec and 31 bytes of key.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, _raw_pub(KEY1)[:31])],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "key-in-another-format",
            "The only key is an Ed25519VerificationKey2020 with a publicKeyMultibase.",
            doc=_doc(
                [
                    {
                        "id": f"{DID}#key-1",
                        "type": "Ed25519VerificationKey2020",
                        "controller": DID,
                        "publicKeyMultibase": multikey.encode_ed25519_public(_raw_pub(KEY1)),
                    }
                ],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "key-without-material",
            "Verification methods that name a key type and hold no public key.",
            doc=_doc(
                [
                    {"id": f"{DID}#key-1", "type": "JsonWebKey2020", "controller": DID},
                    {
                        "id": f"{DID}#key-2",
                        "type": "JsonWebKey2020",
                        "controller": DID,
                        "publicKeyJwk": {},
                    },
                ],
                [f"{DID}#key-1"],
            ),
        ),
    ]


def cases() -> list:
    jwk_mldsa = {
        "id": f"{DID}#mldsa44-jwk",
        "type": "JsonWebKey",
        "controller": DID,
        "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-44", "pub": _b64u(MLDSA_PUB)},
    }
    no_mldsa_doc = _doc(
        [
            dict(_jwk_vm("mldsa-ready", KEY1), id=f"{DID}#key-1"),
            {
                "id": f"{DID}#pq-note",
                "type": "JsonWebKey2020",
                "controller": DID,
                "description": "ML-DSA / mldsa / dilithium support planned",
                "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64u(_raw_pub(KEY1))},
            },
        ],
        [f"{DID}#key-1"],
        SERVICE,
    )
    return [
        _case(
            "real-mldsa44-key",
            "A well-formed ML-DSA-44 Multikey in assertionMethod, a valid status list, "
            "and a valid signed card.",
            cards=[_card(_card_credential())],
        ),
        _case(
            "mldsa-text-without-key",
            "ML-DSA words in descriptions, no ML-DSA key.",
            doc=no_mldsa_doc,
        ),
        _case(
            "mldsa-not-in-assertion-method",
            "A well-formed ML-DSA-44 key that is listed only under authentication.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), _mldsa_vm()],
                [f"{DID}#key-1"],
                SERVICE,
            ),
        ),
        _case(
            "mldsa-truncated-key",
            "An ML-DSA-44 Multikey one byte short.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), _mldsa_vm(raw=MLDSA_PUB[:-1])],
                [f"{DID}#key-1", f"{DID}#mldsa44-1"],
                SERVICE,
            ),
        ),
        _case(
            "mldsa-other-controller",
            "A well-formed ML-DSA-44 key controlled by another DID.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), _mldsa_vm(controller=OTHER)],
                [f"{DID}#key-1", f"{DID}#mldsa44-1"],
                SERVICE,
            ),
        ),
        _case(
            "mldsa-jwk-akp",
            "A well-formed ML-DSA-44 JWK (kty AKP) referenced by a relative id.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), jwk_mldsa],
                ["#key-1", "#mldsa44-jwk"],
                SERVICE,
            ),
        ),
        _case(
            "unrelated-service-type",
            "The only service is a LinkedDomains entry.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), _mldsa_vm()],
                [f"{DID}#key-1", f"{DID}#mldsa44-1"],
                [
                    {
                        "id": f"{DID}#site",
                        "type": "LinkedDomains",
                        "serviceEndpoint": "https://grade.example",
                    }
                ],
            ),
        ),
        _case(
            "no-service",
            "No service entries at all.",
            doc=_doc([_jwk_vm("key-1", KEY1)], ["#key-1"]),
        ),
        _case(
            "status-list-expired",
            "The status list's validUntil is before now.",
            documents={LIST_URL: _status_list(valid_until="2026-06-01T00:00:00Z")},
        ),
        _case(
            "status-list-key-not-in-document",
            "The status list is signed by a key the DID document does not list.",
            documents={LIST_URL: _status_list(key=STRANGER, vm=f"{DID}#key-9")},
        ),
        _case(
            "status-list-wrong-signature",
            "The status list names #key-1 but is signed by another key.",
            documents={LIST_URL: _status_list(key=STRANGER)},
        ),
        _case(
            "status-list-other-issuer",
            "The status list is issued by another DID.",
            documents={LIST_URL: _status_list(issuer=OTHER, key=STRANGER, vm=f"{OTHER}#key-1")},
        ),
        _case(
            "status-list-short-bitstring",
            "The encodedList decodes to fewer than 131,072 bits.",
            documents={LIST_URL: _status_list(encoded=_short_list())},
        ),
        _case(
            "status-list-unfetchable",
            "The status list URL returns nothing.",
            documents={},
        ),
        _case(
            "card-unsigned",
            "An agent card with no DID and no credential.",
            cards=[_card()],
        ),
        _case(
            "card-names-did-only",
            "An agent card that names the DID but carries no credential.",
            cards=[_card(provider={"organization": "Grade Example", "did": DID})],
        ),
        _case(
            "card-signed-by-stranger",
            "A card credential that names #key-1 but is signed by another key.",
            cards=[_card(_card_credential(key=STRANGER))],
        ),
        _case(
            "card-bound-to-other-url",
            "A valid credential copied from a card with another url.",
            cards=[_card(_card_credential(target="https://elsewhere.example/a2a"))],
        ),
        _case(
            "card-best-of-two",
            "Two cards: an unsigned one and a signed one; the signed one counts.",
            cards=[_card(), _card(_card_credential())],
        ),
    ]


def main() -> None:
    now = datetime(2026, 11, 11, tzinfo=timezone.utc)
    out = []
    for case in cases() + identity_cases() + key_format_cases():
        documents = case["documents"]
        document = case["didDocument"]
        if "didDocumentBody" in case:
            document = parse_json(case["didDocumentBody"].encode("utf-8"))
        signals = did_signals(case["did"], document, case["cards"], documents.get, now)
        case["expected"] = signals
        case["scored"] = score_signals(signals)
        out.append(case)
    vector = {
        "description": "Identity and evidence checks of the grader: whether the DID "
        "resolves, its verification method, post-quantum key, revocation status list and "
        "agent-card identity, with the score they earn. Fetches are replaced by the "
        "documents map. keyFormats is the table of keys the grader reads.",
        "now": NOW,
        "keyFormats": KEY_FORMATS,
        "cases": out,
    }
    path = Path(__file__).with_name("vector.json")
    path.write_text(json.dumps(vector, indent=2) + "\n")
    for case in out:
        e = case["expected"]
        print(
            f"{case['name']:42} {case['scored']['grade']} {case['scored']['score']:3} "
            f"pq={e['pq_ready']!s:5} rev={e['has_revocation']!s:5} "
            f"card={e['card_identity']:8} | {e['reasons']['has_did']} | "
            f"{e['reasons']['has_verification_method']} | {e['reasons']['pq_ready']} | "
            f"{e['reasons']['has_revocation']} | {e['reasons']['card_identity']}"
        )


if __name__ == "__main__":
    main()
