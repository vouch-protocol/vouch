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

Every key comes from a fixed seed, so a re-run writes the same vector byte for
byte. The ML-DSA-44, SLH-DSA-SHA2-128s and RSA public keys are fixed bytes of
the right shape: the grader reads their length and encoding, and never signs
or verifies with them.

declaredCases covers the Agent Trust Index's check of a DID an agent card
names (`vouch.profiles.reputation.grade.declared_did_signals`): a domain, the
DID, the documents served by DID, the cards, and the signals or the reason.

Run from the repository root:

    python test-vectors/grade/generate.py
"""

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import data_integrity, multikey
from vouch.crypto.jcs import canonicalize
from vouch.guard._cards import read_card
from vouch.profiles.reputation.grade import evidence_signals
from vouch.status.list import StatusList
from vouch.profiles.reputation.grade import (
    TOO_LARGE,
    TOO_MANY_VALUES,
    KEY_FORMATS,
    declared_did_signals,
    did_signals,
    read_typed,
    parse_json,
    score_signals,
)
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
MLDSA_PUB = hashlib.shake_256(b"vouch-protocol grade vector mldsa44").digest(1312)
SLHDSA_PUB = hashlib.shake_256(b"vouch-protocol grade vector slhdsa128").digest(32)


def _ec_key(seed: bytes, curve: ec.EllipticCurve) -> ec.EllipticCurvePublicKey:
    scalar = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (2**200)
    return ec.derive_private_key(scalar + 1, curve).public_key()


# Elliptic-curve and RSA keys the grader reads, besides Ed25519 and the
# post-quantum keys.
EC_KEYS = {
    "P-256": (_ec_key(b"vouch-protocol grade vector p256", ec.SECP256R1()), 0x1200, 32),
    "P-384": (_ec_key(b"vouch-protocol grade vector p384", ec.SECP384R1()), 0x1201, 48),
    "secp256k1": (_ec_key(b"vouch-protocol grade vector k256", ec.SECP256K1()), 0xE7, 32),
}


def _rsa_key(bits: int) -> rsa.RSAPublicKey:
    """A fixed odd modulus of exactly `bits` bits: the grader reads only the
    DER shape and the modulus size."""
    seed = f"vouch-protocol grade vector rsa-{bits}".encode()
    n = int.from_bytes(hashlib.shake_256(seed).digest(bits // 8), "big") | (1 << (bits - 1)) | 1
    return rsa.RSAPublicNumbers(65537, n).public_key()


RSA_KEY = _rsa_key(2048)
RSA_SHORT_KEY = _rsa_key(1024)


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
        "publicKeyMultibase": "u" + _b64u(multikey.MLDSA44_PUB_PREFIX + raw),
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
            "encodedList": encoded or EMPTY_LIST,
        },
    }
    return _sign(cred, key, vm)


def _card_credential(
    issuer: str = DID,
    target: str = CARD_URL,
    key: Ed25519PrivateKey = KEY1,
    vm: str = f"{DID}#key-1",
    subject: str = "",
) -> Callable[[dict], dict]:
    """What signs a card: given the card, it gives the credential for it."""

    def signed(card: dict) -> dict:
        intent = {
            "action": "operate",
            "target": target,
            "resource": "a2a:agent-card",
            "cardDigest": read_card(card)["digest"],
        }
        return _signed_card_credential(issuer, key, vm, subject or issuer, intent)

    return signed


def _signed_card_credential(
    issuer: str, key: Ed25519PrivateKey, vm: str, subject: str, intent: dict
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
            "id": subject,
            "vouchVersion": "1.0",
            "intent": intent,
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
        card["vouchCredential"] = credential(card)
    return card


#: The A2A extension whose entry in capabilities.extensions holds a card's
#: credential, in its params.
A2A_EXTENSION = "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"


def _extension_card(credential=None, **extra) -> dict:
    """An A2A 1.0 card, with no url of its own, that declares the extension."""
    entry = {"uri": A2A_EXTENSION, "params": {}}
    card = _card(capabilities={"extensions": [entry]}, **extra)
    del card["url"]
    card["supportedInterfaces"] = [{"url": CARD_URL, "protocolBinding": "JSONRPC"}]
    if credential is not None:
        entry["params"]["vouchCredential"] = credential(card)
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


def _gunzip_b64u(text: str) -> bytes:
    import base64
    import gzip

    return gzip.decompress(base64.urlsafe_b64decode(text[1:] + "=" * (-len(text[1:]) % 4)))


# The encoded status lists, written out. gzip output is not the same on every
# Python release (3.11 and 3.12 mark the gzip header with another operating
# system), so the vector carries fixed text. EMPTY_LIST is 131,072 zero bits,
# the smallest status list; SHORT_LIST is 1,024 zero bytes, too short to be one.
EMPTY_LIST = "uH4sIAAAAAAAC_-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
SHORT_LIST = "uH4sIAAAAAAAC_2NgGAWjYBSMVAAALq-17wAEAAA"
assert _gunzip_b64u(EMPTY_LIST) == bytes(131_072 // 8)
assert _gunzip_b64u(SHORT_LIST) == bytes(1024)


def _as_other(value):
    """The same JSON with every mention of the DID replaced by the other DID."""
    return json.loads(json.dumps(value).replace(DID, OTHER))


def _with_id(doc_id) -> dict:
    return dict(BASE_DOC, id=doc_id)


def _multikey_vm(fragment: str, prefix: bytes, raw: bytes, base: str = "z") -> dict:
    text = "z" + multikey._b58encode(prefix + raw) if base == "z" else "u" + _b64u(prefix + raw)
    return {
        "id": f"{DID}#{fragment}",
        "type": "Multikey",
        "controller": DID,
        "publicKeyMultibase": text,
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
                multikey.encode_mldsa_public(MLDSA_PUB),
                multikey.encode_slhdsa128_public(SLHDSA_PUB),
            ),
        ),
        _case(
            "multikey-mldsa44-only",
            "The only key is an ML-DSA-44 Multikey, a post-quantum key with no Ed25519 "
            "key beside it.",
            doc=_doc(
                [_multikey_vm("key-2", multikey.MLDSA44_PUB_PREFIX, MLDSA_PUB, "u")],
                [f"{DID}#key-2"],
            ),
        ),
        _case(
            "multikey-mldsa44-base58",
            "The only key is an ML-DSA-44 Multikey in base58btc (z). A post-quantum key "
            "is written in base64url (u), so it is not read.",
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
                [_multikey_vm("key-2", bytes([0x87, 0x24]), MLDSA_PUB, "u")],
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
    page = _card()
    new_page = {
        **{k: v for k, v in page.items() if k != "url"},
        "supportedInterfaces": [{"url": CARD_URL, "protocolBinding": "JSONRPC"}],
    }
    signature = {"protected": "e30", "signature": "Q"}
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
            documents={LIST_URL: _status_list(encoded=SHORT_LIST)},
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
        _case(
            "card-extension-signed",
            "A card that declares the A2A extension and holds its credential there.",
            cards=[_extension_card(_card_credential())],
        ),
        _case(
            "card-extension-credential-at-the-top",
            "A card that declares the A2A extension with its credential at the top.",
            cards=[dict(_extension_card(), vouchCredential=_card_credential()(_extension_card()))],
        ),
        _case(
            "card-extension-odd-signatures",
            "A card that declares the A2A extension, and whose signatures are a text.",
            cards=[dict(_extension_card(_card_credential()), signatures="x")],
        ),
        _case(
            "card-of-a2a-1-bound-to-its-first-interface",
            "An A2A 1.0 card with no url of its own, signed as it was before the extension.",
            cards=[
                dict(new_page, vouchCredential=_card_credential()(new_page)),
            ],
        ),
        _case(
            "card-changed-after-signing",
            "A signed card whose description was changed.",
            cards=[dict(_card(_card_credential()), description="Another agent.")],
        ),
        _case(
            "card-with-a-member-added-after-signing",
            "A signed card with a second address added to it.",
            cards=[
                dict(
                    _card(_card_credential()),
                    additionalInterfaces=[{"url": "https://elsewhere.example/a2a"}],
                )
            ],
        ),
        _case(
            "card-nested-too-deeply",
            "A signed card with a member that nests 200 levels deep.",
            cards=[dict(_card(_card_credential()), more=json.loads("[" * 200 + "]" * 200))],
        ),
        _case(
            "card-with-a-number-that-is-too-large",
            "A signed card with the number 2^53 + 1 in it, which some programs round.",
            cards=[_card(_card_credential(), size=2**53 + 1)],
        ),
        _case(
            "card-extension-credential-as-text",
            "A card that declares the A2A extension and holds its credential as a text.",
            cards=[_extension_card(lambda card: json.dumps(_card_credential()(card)))],
        ),
        _case(
            "card-credential-names-no-digest",
            "A card credential with no cardDigest in it.",
            cards=[_card(_no_digest)],
        ),
        _case(
            "card-changed-and-the-same-card-unchanged",
            "Two cards: a changed one and the one that was signed; the signed one counts.",
            cards=[dict(_card(_card_credential()), version="2.0.0"), _card(_card_credential())],
        ),
        _case(
            "card-extension-changed-after-signing",
            "A card that declares the A2A extension, with its name changed.",
            cards=[dict(_extension_card(_card_credential()), name="Another agent")],
        ),
        _case(
            "card-extension-signatures-added-after-signing",
            "A card that declares the A2A extension, with A2A's own signatures added.",
            cards=[dict(_extension_card(_card_credential()), signatures=[signature])],
        ),
        _case(
            "card-extension-with-a-number-too-large",
            "A card that declares the A2A extension, with a number above 2^53 in its signatures.",
            cards=[
                dict(
                    _extension_card(_card_credential()),
                    signatures=[dict(signature, header={"x": 2**53 + 1})],
                )
            ],
        ),
        _case(
            "card-signatures-added-after-signing",
            "A card without the extension, with A2A's own signatures added.",
            cards=[dict(_card(_card_credential()), signatures=[signature])],
        ),
    ]


def _no_digest(card: dict) -> dict:
    intent = {"action": "operate", "target": CARD_URL, "resource": "a2a:agent-card"}
    return _signed_card_credential(DID, KEY1, f"{DID}#key-1", DID, intent)


ED25519_P = 2**255 - 19
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P


def _off_edwards_curve_y() -> bytes:
    """The first y, counting up from a fixed start, with no Ed25519 point:
    (y^2 - 1) / (d y^2 + 1) is not a square."""
    p = ED25519_P
    y = int.from_bytes(hashlib.sha256(b"off curve Ed25519").digest(), "big") % p
    while True:
        y2 = y * y % p
        x2 = (y2 - 1) * pow((ED25519_D * y2 + 1) % p, p - 2, p) % p
        if x2 and pow(x2, (p - 1) // 2, p) != 1:
            return y.to_bytes(32, "little")
        y += 1


def _non_canonical(text: str) -> str:
    """The same base64url bytes with the spare low bits of the last character
    set, a spelling the Rust core refuses."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    spare = {2: 4, 3: 2}[len(text) % 4]
    last = alphabet.index(text[-1]) | ((1 << spare) - 1)
    return text[:-1] + alphabet[last]


def _nested(depth: int) -> str:
    """A body: the base document with one extra member, so the whole text
    nests `depth` levels deep."""
    inner = "[" * (depth - 1) + "]" * (depth - 1)
    return json.dumps(BASE_DOC)[:-1] + f', "deep": {inner}}}'


def _named_signer(cred: dict, vm: str) -> dict:
    """The credential with its proof naming another signing key."""
    named = copy.deepcopy(cred)
    named["proof"]["verificationMethod"] = vm
    return named


ESCAPE_ID = "#\x1b]0;pwned\x07\x1b[2J"
SURROGATE_ID = "#\ud800"


_ED25519_Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826


def _small_order_encodings() -> list:
    """The 8 encodings of the Ed25519 points of small order, as
    (name, 32 bytes): both signs of x where x is not 0."""
    p = ED25519_P
    found = [("identity", 1, 0), ("order-2", p - 1, 0)]
    for name, y in (("order-4", 0), ("order-8-a", _ED25519_Y8), ("order-8-b", p - _ED25519_Y8)):
        found += [(f"{name}-x-even", y, 0), (f"{name}-x-odd", y, 1)]
    return [(name, (y | (sign << 255)).to_bytes(32, "little")) for name, y, sign in found]


def _forged_small_order_card() -> list:
    """A card credential whose proof names a small-order key, with R the
    identity and S zero: an equation a cofactorless check accepts for any
    message, which the Rust core refuses."""
    identity = (1).to_bytes(32, "little")
    card = _card(_card_credential())
    forged = "z" + multikey._b58encode(identity + bytes(32))
    card["vouchCredential"]["proof"]["proofValue"] = forged
    return [card]


def hardening_cases() -> list:
    """Hostile text in reasons, the Ed25519 point check, the private-key
    codec range, embedded methods, canonical base64url and the nesting
    limit."""
    ed_pub = _raw_pub(KEY1)
    sign_zero = (1).to_bytes(32, "little")[:31] + b"\x80"  # y = 1, x = 0, sign bit set
    y_too_large = (ED25519_P + 1).to_bytes(32, "little")
    slh_text = multikey.encode_slhdsa128_public(SLHDSA_PUB)
    ed_jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64u(ed_pub)}
    cases = [
        _case(
            f"multikey-ed25519-small-order-{name}",
            f"The only key is an Ed25519 Multikey of small order ({name}).",
            doc=_doc([_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, raw)], [f"{DID}#key-1"]),
        )
        for name, raw in _small_order_encodings()
    ]
    cases += [
        _case(
            "card-forged-with-small-order-key",
            "The card's proof names #key-1, a small-order Ed25519 key, with R the "
            "identity and S zero. A real Ed25519 key (#key-2) gives the key points.",
            doc=_doc(
                [
                    _multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, (1).to_bytes(32, "little")),
                    dict(_jwk_vm("key-2", KEY1)),
                ],
                [f"{DID}#key-1", f"{DID}#key-2"],
            ),
            cards=_forged_small_order_card(),
        ),
        _case(
            "status-list-arabic-digits",
            "The status list's validUntil is written with Arabic-Indic digits, which "
            "an XML Schema dateTime does not allow.",
            documents={
                LIST_URL: _status_list(valid_until="\u0662\u0660\u0663\u0666-01-01T00:00:00Z")
            },
        ),
    ]
    for slug, vm_id in (("escape-codes", ESCAPE_ID), ("lone-surrogate", SURROGATE_ID)):
        cases += [
            _case(
                f"method-id-with-{slug}",
                f"The only key holds a private key, under a method id with {slug}.",
                doc=_doc(
                    [
                        {
                            "id": vm_id,
                            "type": "JsonWebKey2020",
                            "controller": DID,
                            "publicKeyJwk": dict(ed_jwk, d=_b64u(b"\x01" * 32)),
                        }
                    ],
                    [vm_id],
                ),
            ),
            _case(
                f"mldsa-id-with-{slug}",
                f"An ML-DSA-44 key one byte short, under a method id with {slug}.",
                doc=_doc(
                    [_jwk_vm("key-1", KEY1), dict(_mldsa_vm(raw=MLDSA_PUB[:-1]), id=vm_id)],
                    [f"{DID}#key-1", vm_id],
                    SERVICE,
                ),
            ),
            _case(
                f"status-list-signed-by-id-with-{slug}",
                f"The status list names a signing key whose id has {slug}.",
                documents={LIST_URL: _named_signer(_status_list(), DID + vm_id)},
            ),
        ]
    hostile = "https://grade.example/\x1b[2J\ud800"
    cases += [
        _case(
            "status-list-endpoint-unprintable",
            "The status list service's endpoint holds escape codes and a lone surrogate.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1), _mldsa_vm()],
                [f"{DID}#key-1", f"{DID}#mldsa44-1"],
                [{"id": "#revocation", "type": "BitstringStatusList", "serviceEndpoint": hostile}],
            ),
            documents={},
        ),
        _case(
            "service-type-unprintable",
            "The only service has a type with escape codes.",
            doc=_doc(
                [_jwk_vm("key-1", KEY1)],
                [f"{DID}#key-1"],
                [{"id": "#x", "type": ["\x1b[2J", "LinkedDomains"], "serviceEndpoint": "x"}],
            ),
        ),
        _case(
            "status-list-issuer-unprintable",
            "The status list's issuer holds escape codes.",
            documents={LIST_URL: _status_list(issuer="did:web:\x1b[2J")},
        ),
        _case(
            "card-bound-to-unprintable-target",
            "A card credential bound to a target with escape codes, on a card whose "
            "url holds a lone surrogate.",
            cards=[
                dict(
                    _card(_card_credential(target="https://x.example/\x1b[2J")),
                    url="https://agent.grade.example/\ud800",
                )
            ],
        ),
        _case(
            "multikey-ed25519-off-curve",
            "The only key is an Ed25519 Multikey whose y has no point on the curve.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, _off_edwards_curve_y())],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "jwk-ed25519-off-curve",
            "The only key is an Ed25519 JWK whose x has no point on the curve.",
            doc=_jwk_only(dict(ed_jwk, x=_b64u(_off_edwards_curve_y()))),
        ),
        _case(
            "multikey-ed25519-zero-x-with-sign-bit",
            "The only key is an Ed25519 Multikey with y = 1 and the sign bit set, "
            "which asks for the negative of x = 0.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, sign_zero)],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "multikey-ed25519-y-too-large",
            "The only key is an Ed25519 Multikey whose y is not below the field prime.",
            doc=_doc(
                [_multikey_vm("key-1", multikey.ED25519_PUB_PREFIX, y_too_large)],
                [f"{DID}#key-1"],
            ),
        ),
        _case(
            "multikey-p521-private-codec",
            "The only key carries the P-521 private-key multicodec (0x1308).",
            doc=_multikey_only(_varint(0x1308) + bytes(66)),
        ),
        _case(
            "multikey-x25519-private-codec",
            "The only key carries the X25519 private-key multicodec (0x1302).",
            doc=_multikey_only(_varint(0x1302) + bytes(32)),
        ),
        _case(
            "multikey-mldsa65-private-codec",
            "The only key carries the ML-DSA-65 private-key multicodec (0x1318).",
            doc=_multikey_only(_varint(0x1318) + bytes(32)),
        ),
        _case(
            "key-embedded-in-assertion-method",
            "The only key is an Ed25519 JWK embedded in assertionMethod.",
            doc=dict(
                _doc([], [_jwk_vm("key-1", KEY1)]),
            ),
        ),
        _case(
            "slhdsa128-non-canonical-base64url",
            "The only key is an SLH-DSA-SHA2-128s Multikey whose base64url sets spare bits.",
            doc=_only_key(
                "key-3", type="Multikey", publicKeyMultibase="u" + _non_canonical(slh_text[1:])
            ),
        ),
        _case(
            "jwk-ed25519-non-canonical-base64url",
            "The only key is an Ed25519 JWK whose x sets spare base64url bits.",
            doc=_jwk_only(dict(ed_jwk, x=_non_canonical(ed_jwk["x"]))),
        ),
        dict(
            _case(
                "document-nested-at-the-limit",
                "The document's body nests 512 levels deep, the most that is read.",
                doc=None,
            ),
            didDocumentBody=_nested(512),
        ),
        dict(
            _case(
                "document-nested-too-deep",
                "The document's body nests 513 levels deep, one more than is read.",
                doc=None,
            ),
            didDocumentBody=_nested(513),
        ),
    ]
    return cases


ED25519_L = 2**252 + 27742317777372353535851937790883648493
TWO_CONTEXTS = ["https://www.w3.org/ns/credentials/v2", "https://example.org/extra/v1"]


def _signed_by_hand(cred: dict, proof_context=None, signature=None) -> dict:
    """The credential signed by KEY1 over the Data Integrity signing input,
    built here and not by the SDK: with the proof carrying `proof_context`
    as its own @context when given, and with `signature(message)` in place of
    the real signature when given."""
    signed = copy.deepcopy(cred)
    signed.pop("proof", None)
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-01-01T00:00:00Z",
        "verificationMethod": f"{DID}#key-1",
        "proofPurpose": "assertionMethod",
    }
    if proof_context is not None:
        proof["@context"] = proof_context
    config = dict(proof)
    if "@context" not in config:
        config["@context"] = signed["@context"]
    message = hashlib.sha256(canonicalize(config)).digest()
    message += hashlib.sha256(canonicalize(signed)).digest()
    raw = signature(message) if signature else KEY1.sign(message)
    proof["proofValue"] = "z" + multikey._b58encode(raw)
    signed["proof"] = proof
    return signed


def _s_not_below_order(message: bytes) -> bytes:
    """KEY1's signature with L added to S: the same equation, spelled with an
    S that is not below the group order."""
    real = KEY1.sign(message)
    s = int.from_bytes(real[32:], "little") + ED25519_L
    return real[:32] + s.to_bytes(32, "little")


def _r_of_small_order(message: bytes) -> bytes:
    """A signature by KEY1's owner with R the identity point and S = h a:
    [S]B = R + [h]A holds, so a check that lets a small-order R through
    accepts it. The Rust core refuses such an R."""
    seed = KEY1.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    digest = bytearray(hashlib.sha512(seed).digest()[:32])
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    a = int.from_bytes(bytes(digest), "little")
    r = (1).to_bytes(32, "little")
    h = int.from_bytes(hashlib.sha512(r + _raw_pub(KEY1) + message).digest(), "little")
    return r + (h % ED25519_L * a % ED25519_L).to_bytes(32, "little")


def _list_with(**extra) -> dict:
    """The base status list with members added to its subject."""
    lst = copy.deepcopy(_status_list())
    lst.pop("proof")
    lst["credentialSubject"].update(extra)
    return lst


def _two_eddsa_proofs() -> dict:
    lst = _status_list()
    lst["proof"] = [lst["proof"], copy.deepcopy(lst["proof"])]
    return lst


def _forged_card() -> list:
    """A card whose credential is signed by the domain's key, with a proof
    value replaced by the stranger's signature over the same input."""
    card = _card(_card_credential())
    card["vouchCredential"]["proof"]["proofValue"] = _card(_card_credential(key=STRANGER))[
        "vouchCredential"
    ]["proof"]["proofValue"]
    return [card]


def proof_cases() -> list:
    """How a proof is read: its own @context, the strict signature rules,
    values that programs read differently, and how many Ed25519 proofs."""
    two_contexts = dict(_list_with(), **{"@context": TWO_CONTEXTS})
    edited = _signed_by_hand(two_contexts)
    edited["proof"]["@context"] = ["https://other.example/context/v1"]
    broken = _status_list()
    broken["credentialSubject"]["note"] = "\ud800"
    cases = [
        (
            "status-list-proof-with-its-own-context",
            "The status list's proof carries its own @context, the first of the list's "
            "two, and is signed over it.",
            _signed_by_hand(two_contexts, proof_context=TWO_CONTEXTS[:1]),
        ),
        (
            "status-list-proof-context-changed",
            "The status list's proof was signed over the list's @context, then given "
            "another @context of its own.",
            edited,
        ),
        *[
            (
                f"status-list-proof-context-{slug}",
                f"The proof's own @context ends in {shown_proof} and the list's in "
                f"{shown_doc}, signed over the proof's.",
                _signed_by_hand(
                    dict(_list_with(), **{"@context": [TWO_CONTEXTS[0], doc_value]}),
                    proof_context=[TWO_CONTEXTS[0], proof_value],
                ),
            )
            for slug, shown_proof, shown_doc, proof_value, doc_value in (
                ("1-and-1.0", "1", "1.0", 1, 1.0),
                ("10-and-1e1", "10", "1e1 (read as 10.0)", 10, 1e1),
                ("same-number", "1", "1", 1, 1),
            )
        ],
        (
            "status-list-signature-s-not-below-order",
            "The status list's signature is KEY1's with L added to S.",
            _signed_by_hand(_list_with(), signature=_s_not_below_order),
        ),
        (
            "status-list-signature-r-of-small-order",
            "The status list is signed by KEY1's owner with R the identity point.",
            _signed_by_hand(_list_with(), signature=_r_of_small_order),
        ),
        (
            "status-list-with-a-number-too-large",
            "The status list, signed, holds the whole number 2^60 + 1.",
            _signed_by_hand(_list_with(count=2**60 + 1)),
        ),
        (
            "status-list-with-a-lone-surrogate",
            "The status list holds a text with a lone surrogate.",
            broken,
        ),
        (
            "status-list-with-two-eddsa-proofs",
            "The status list carries the same good eddsa-jcs-2022 proof twice.",
            _two_eddsa_proofs(),
        ),
    ]
    out = [_case(name, text, documents={LIST_URL: lst}) for name, text, lst in cases]
    out.append(
        _case(
            "card-with-a-forged-proof",
            "The card's credential names the domain's key, but its proof value is "
            "the stranger's signature.",
            cards=_forged_card(),
        )
    )
    return out


#: What a person may type as the domain, and the domain graded (None: refused).
TYPED_DOMAINS = [
    "agent.example.com",
    "  Agent.Example.COM  ",
    "https://agent.example.com/",
    "http://agent.example.com/.well-known/did.json",
    "agent.example.com:443",
    "HTTPS://agent.example.com:8443/a2a?x=1",
    "xn--bcher-kva.example",
    "agent.xn--p1ai",
    "b\u00fccher.example",
    "agent.example.com\nother.example",
    "agent.example.com/\nx",
    "agent .example.com",
    "\u00a0agent.example.com",
    "127.0.0.1",
    "[::1]",
    "localhost",
    "printer.local",
    "metadata.internal",
    "dev.localhost",
    "user@agent.example.com",
    "agent.example.com#frag",
    "agent",
    "",
    "ftp://agent.example.com",
    "agent.example.c0m",
    "agent.example.k\u212a",
    ".example.com",
    "a..example.com",
    "-a.example.com",
    "a-.example.com",
    "example.com.",
    "a" * 63 + ".example.com",
    "a" * 64 + ".example.com",
    ".".join(["a" * 63] * 3 + ["b" * 57]) + ".com",
    ".".join(["a" * 63] * 3 + ["b" * 58]) + ".com",
    "https://agent.example.com:443",
    "agent.example.com/a2a",
    "agent.example.com/",
]


# Lists of 64 KB of zeros and one byte more, once decoded, written out as
# fixed text: gzip output differs between Python versions (the header's
# operating-system byte) and zlib builds, and the vector must not.
LIST_OF_64_KB = (
    "uH4sIAAAAAAAC_-3BAQEAAACAkP6v7ggKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAauuOl9cAAAEA"
)
LIST_PAST_64_KB = (
    "uH4sIAAAAAAAC_-3BAQEAAACCIP-vriFAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwA3zQw3lAQABAA"
)
assert _gunzip_b64u(LIST_OF_64_KB) == bytes(64 * 1024)
assert _gunzip_b64u(LIST_PAST_64_KB) == bytes(64 * 1024 + 1)


def _no_key_vm(fragment: str) -> dict:
    return {"id": f"{DID}#{fragment}", "type": "Multikey", "controller": DID}


def limit_cases() -> list:
    """What a site may send: documents larger than the grader reads, more
    verification methods than it reads, a key text too long to read, a status
    list too large once decoded, and status-list services past the first two.
    fetchedAs names what the fetch refused, by where it was ("didDocument",
    "card 0" or a status list URL): TOO_LARGE or TOO_MANY_VALUES."""
    base_vms = BASE_DOC["verificationMethod"]
    other = "https://grade.example/credentials/status/2.json"
    third = "https://grade.example/credentials/status/3.json"
    three = SERVICE + [
        {"id": f"{DID}#suspension", "type": "BitstringStatusList", "serviceEndpoint": other},
        {"id": f"{DID}#third", "type": "BitstringStatusList", "serviceEndpoint": third},
    ]
    cases = [
        dict(
            _case("did-document-too-large", "A DID document larger than 32 KB.", doc=None),
            fetchedAs={"didDocument": "TOO_LARGE"},
        ),
        dict(
            _case("card-too-large", "An agent card larger than 32 KB.", cards=[None]),
            fetchedAs={"card 0": "TOO_LARGE"},
        ),
        dict(
            _case("status-list-too-large", "A status list larger than 32 KB.", documents={}),
            fetchedAs={LIST_URL: "TOO_LARGE"},
        ),
        dict(
            _case(
                "did-document-too-many-values",
                "A DID document of more than 500 values.",
                doc=None,
            ),
            fetchedAs={"didDocument": "TOO_MANY_VALUES"},
        ),
        dict(
            _case("card-too-many-values", "An agent card of more than 500 values.", cards=[None]),
            fetchedAs={"card 0": "TOO_MANY_VALUES"},
        ),
        dict(
            _case(
                "status-list-too-many-values",
                "A status list of more than 500 values.",
                documents={},
            ),
            fetchedAs={LIST_URL: "TOO_MANY_VALUES"},
        ),
        _case(
            "methods-8-are-read",
            "8 verification methods, the most the grader reads.",
            doc=dict(
                BASE_DOC,
                verificationMethod=base_vms + [_no_key_vm(f"extra-{i}") for i in range(6)],
            ),
        ),
        _case(
            "methods-9-are-too-many",
            "9 verification methods.",
            doc=dict(
                BASE_DOC,
                verificationMethod=base_vms + [_no_key_vm(f"extra-{i}") for i in range(7)],
            ),
        ),
        _case(
            "embedded-methods-count-too",
            "Two listed verification methods and 7 written out in assertionMethod.",
            doc=dict(
                BASE_DOC,
                assertionMethod=BASE_DOC["assertionMethod"]
                + [_no_key_vm(f"extra-{i}") for i in range(7)],
            ),
        ),
        _case(
            "base58-key-text-of-1800-is-read",
            "A private-key Multikey of 1,800 base58btc characters, the longest the grader "
            "reads: read, and refused as a private key.",
            doc=_multikey_only(_varint(0x1317) + bytes([7]) * 1316),
        ),
        _case(
            "base58-key-text-too-long",
            "The same codec in 1,802 characters, longer than the grader reads: not read.",
            doc=_multikey_only(_varint(0x1317) + bytes([7]) * 1317),
        ),
        _case(
            "status-list-decodes-to-64-kb",
            "An encodedList of 64 KB once decoded, the most the grader reads.",
            documents={LIST_URL: _status_list(encoded=LIST_OF_64_KB)},
        ),
        _case(
            "status-list-decodes-past-64-kb",
            "An encodedList one byte over 64 KB once decoded.",
            documents={LIST_URL: _status_list(encoded=LIST_PAST_64_KB)},
        ),
        _case(
            "third-status-list-is-not-fetched",
            "Three status-list services; only the first two are fetched.",
            doc=dict(BASE_DOC, service=three),
            documents={third: _status_list()},
        ),
    ]
    return cases


FETCH_MARKERS = {"TOO_LARGE": TOO_LARGE, "TOO_MANY_VALUES": TOO_MANY_VALUES}


def as_fetched(case: dict) -> tuple:
    """The DID document, cards and fetcher of a case, with what fetchedAs
    names replaced by what the fetch gives for it."""
    marked = {where: FETCH_MARKERS[what] for where, what in case.get("fetchedAs", {}).items()}
    document = marked.get("didDocument", case["didDocument"])
    cards = [marked.get(f"card {i}", c) for i, c in enumerate(case["cards"])]

    def fetch(url):
        return marked[url] if url in marked else case["documents"].get(url)

    return document, cards, fetch


# Bodies around the value limit: the count is of commas and brackets in the
# text, inside strings too, so both graders count the same bytes.
VALUE_BODIES = [
    "[" + "0," * 499 + "0]",
    "[" + "0," * 500 + "0]",
    "{}" + "," * 499,
    '{"a": "' + "," * 499 + '"}',
    '{"a": "' + "," * 500 + '"}',
    "[" * 501,
]


def _too_many_values(body: bytes) -> bool:
    from vouch.net import ssrf
    from vouch.profiles.reputation.grade import MAX_VALUES

    return ssrf._too_many_values(body, MAX_VALUES)


AGENT = "agent.grade.example"
DID_KEY = "did:key:" + multikey.encode_ed25519_public(_raw_pub(KEY1))
PATH_DID = f"did:web:{AGENT}:agents:one"


def _key_card(url: str = f"https://{AGENT}/a2a", key: Ed25519PrivateKey = KEY1, **extra) -> dict:
    multibase = DID_KEY[len("did:key:") :]
    signer = DID_KEY if key is KEY1 else "did:key:" + multikey.encode_ed25519_public(_raw_pub(key))
    cred = _card_credential(issuer=signer, target=url, key=key, vm=f"{signer}#{multibase}")
    return _card(cred, url=url, **extra)


def _key_extension_card() -> dict:
    entry = {"uri": A2A_EXTENSION, "params": {}}
    card = _card(url=f"https://{AGENT}/a2a", capabilities={"extensions": [entry]})
    made = _card_credential(issuer=DID_KEY, target=card["url"], vm=f"{DID_KEY}#{DID_KEY[8:]}")
    entry["params"]["vouchCredential"] = made(card)
    return card


def _path_doc(did: str) -> dict:
    return {
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64u(_raw_pub(KEY1))},
            }
        ],
    }


def declared_cases() -> list:
    """A DID an agent card names counts for the domain only when it is tied
    to it."""
    mention = _card(description=f"We love {DID_KEY}.")

    def case(name, description, did, cards, documents=None):
        return {
            "name": name,
            "description": description,
            "domain": AGENT,
            "did": did,
            "documents": documents or {},
            "cards": cards,
        }

    other_path = "did:web:other.example:agents:one"
    return [
        case(
            "did-key-only-mentioned",
            "A did:key the card's description mentions; nothing on the card is signed by it.",
            DID_KEY,
            [mention],
        ),
        case(
            "did-key-signed-the-card",
            "A did:key that signed the card's vouchCredential, bound to the card's url "
            "on the domain.",
            DID_KEY,
            [_key_card()],
        ),
        case(
            "did-key-signed-the-card-and-it-was-changed",
            "A did:key that signed the card's vouchCredential, on a card that was changed after.",
            DID_KEY,
            [dict(_key_card(), description="Another agent.")],
        ),
        case(
            "did-key-signed-the-card-in-the-extension",
            "A did:key that signed the credential in the A2A extension the card declares.",
            DID_KEY,
            [_key_extension_card()],
        ),
        case(
            "did-key-signed-a-card-for-another-host",
            "A did:key that signed a card copied from another host: the card's url and "
            "the credential's target are on that host.",
            DID_KEY,
            [_key_card(url="https://other.example/a2a")],
        ),
        case(
            "did-key-card-signed-by-another-key",
            "The card's vouchCredential names the did:key but is signed by another key.",
            DID_KEY,
            [
                _card(
                    _card_credential(
                        issuer=DID_KEY,
                        target=f"https://{AGENT}/a2a",
                        key=STRANGER,
                        vm=f"{DID_KEY}#{DID_KEY[8:]}",
                    ),
                    url=f"https://{AGENT}/a2a",
                )
            ],
        ),
        case(
            "did-key-signed-a-card-about-someone-else",
            "A did:key that signed the card's vouchCredential, bound to the card's url, "
            "about another DID.",
            DID_KEY,
            [
                _card(
                    _card_credential(
                        issuer=DID_KEY,
                        target=f"https://{AGENT}/a2a",
                        vm=f"{DID_KEY}#{DID_KEY[8:]}",
                        subject="did:web:other.example",
                    ),
                    url=f"https://{AGENT}/a2a",
                )
            ],
        ),
        case(
            "did-key-signed-a-card-about-the-domain",
            "A did:key that signed the card's vouchCredential about the domain's own "
            "did:web, not about itself.",
            DID_KEY,
            [
                _card(
                    _card_credential(
                        issuer=DID_KEY,
                        target=f"https://{AGENT}/a2a",
                        vm=f"{DID_KEY}#{DID_KEY[8:]}",
                        subject=f"did:web:{AGENT}",
                    ),
                    url=f"https://{AGENT}/a2a",
                )
            ],
        ),
        *[
            case(
                f"did-key-card-url-{slug}",
                f"A did:key that signed a card whose url {what}.",
                DID_KEY,
                [_key_card(url=url)],
            )
            for slug, what, url in (
                ("with-userinfo", "carries a user name", f"https://user@{AGENT}/a2a"),
                ("with-backslash", "holds a backslash", f"https://{AGENT}\\@other.example/a2a"),
                ("with-port", "names a port", f"https://{AGENT}:443/a2a"),
                ("with-space", "holds a space", f"https://{AGENT}/a 2a"),
                ("upper-case-host", "spells the host in capitals", f"https://{AGENT.upper()}/a2a"),
            )
        ],
        case(
            "did-key-unreadable",
            "A did:key whose key the grader can't read.",
            "did:key:z6MkNotAKey",
            [mention],
        ),
        case(
            "did-web-other-host",
            "Another host's did:web, whose document really names itself.",
            "did:web:other.example",
            [_card(provider={"did": "did:web:other.example"})],
            {"did:web:other.example": dict(_path_doc("did:web:other.example"))},
        ),
        case(
            "did-web-path-other-host",
            "A path did:web on another host.",
            other_path,
            [_card(provider={"did": other_path})],
            {other_path: _path_doc(other_path)},
        ),
        case(
            "did-web-path-same-host",
            "A path did:web on the domain's own host, whose document names it.",
            PATH_DID,
            [_card(provider={"did": PATH_DID})],
            {PATH_DID: _path_doc(PATH_DID)},
        ),
        case(
            "did-web-path-same-host-other-id",
            "A path did:web on the domain's host, whose document names another DID.",
            PATH_DID,
            [_card(provider={"did": PATH_DID})],
            {PATH_DID: _path_doc(f"did:web:{AGENT}:agents:two")},
        ),
        case(
            "did-web-path-same-host-without-key",
            "A path did:web on the domain's host, whose document lists no key.",
            PATH_DID,
            [_card(provider={"did": PATH_DID})],
            {PATH_DID: {"id": PATH_DID}},
        ),
    ]


def main() -> None:
    now = datetime(2026, 11, 11, tzinfo=timezone.utc)
    out = []
    every = (
        cases()
        + identity_cases()
        + key_format_cases()
        + hardening_cases()
        + proof_cases()
        + limit_cases()
    )
    for case in every:
        document, cards, fetch = as_fetched(case)
        if "didDocumentBody" in case:
            document = parse_json(case["didDocumentBody"].encode("utf-8"))
        signals = did_signals(case["did"], document, cards, fetch, now)
        case["expected"] = signals
        case["scored"] = score_signals(signals)
        out.append(case)
    declared = []
    for case in declared_cases():
        signals, reason = declared_did_signals(
            case["domain"], case["did"], case["cards"], case["documents"].get, now
        )
        case["expected"] = {"signals": signals, "reason": reason}
        declared.append(case)
    vector = {
        "description": "Identity and evidence checks of the grader: whether the DID "
        "resolves, its verification method, post-quantum key, revocation status list and "
        "agent-card identity, with the score they earn. Fetches are replaced by the "
        "documents map; fetchedAs names what the fetch refused, by where it was "
        '("didDocument", "card 0" or a status list URL): TOO_LARGE or TOO_MANY_VALUES. '
        "valueCounts pairs a body with whether it holds more than 500 values. keyFormats "
        "is the table of keys the grader reads. declaredCases "
        "are the Agent Trust Index's check of a DID an agent card names, with documents "
        "by DID. typedDomains is what a person may type as the domain, the domain "
        "graded (null: refused) and the note shown when a port or path was dropped.",
        "now": NOW,
        "keyFormats": KEY_FORMATS,
        "cases": out,
        "declaredCases": declared,
        "typedDomains": [[typed, *(read_typed(typed) or (None, None))] for typed in TYPED_DOMAINS],
        "valueCounts": [[body, _too_many_values(body.encode())] for body in VALUE_BODIES],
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
    for case in declared:
        e = case["expected"]
        print(f"declared {case['name']:42} {e['signals'] is not None!s:5} | {e['reason']}")


if __name__ == "__main__":
    main()
