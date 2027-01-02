"""
Self-check grader for a single agent's trust posture.

The Agent Trust Index scores the whole agent population. This is the on-ramp: a
free, local check of one agent, the same scoring the Index uses, with a letter
grade, the exact reasons, numbered fixes, and an embeddable badge. Run it on your
own agent before anyone else grades it for you.

Scoring mirrors the Index: 60 points for a resolvable DID, 40 for a usable
verification method. Post-quantum readiness, a revocation status list, and
agent-card identity are reported as extra signals but do not change the score,
exactly as the public Index measures it.

A DID resolves when the document fetched for it names that DID as its `id`,
as did:web resolution requires. A document published for another identifier
is not this DID's document, so nothing in it counts for this DID: no points
for its verification methods and no extra signals.

The extra signals count only evidence that checks out:

- post-quantum: a verification method that decodes to a well-formed ML-DSA-44
  public key (a Multikey with the ML-DSA-44 multicodec, or a JWK with kty "AKP"
  and alg "ML-DSA-44"), controlled by the DID and listed in assertionMethod.
- revocation: a `BitstringStatusList` service whose https endpoint returns a
  BitstringStatusListCredential issued by the same DID, inside its validity
  period, with an encodedList that decodes, and an eddsa-jcs-2022 proof that
  verifies against an assertionMethod key of the DID document.
- agent card: "verified" when the card carries a vouchCredential issued by the
  domain's DID, bound to the card, and signed by an assertionMethod key of that
  DID document; "declared" when the card only names a DID; "no" otherwise.

Every signal carries its reason. Every network fetch goes through
`vouch.net.ssrf.fetch_json`. The identity and evidence checks are pure functions of
the fetched documents, so the shared vectors in test-vectors/grade/ run them
offline, here and in the web grader.

Open and hosting-free: grade from the command line, get an SVG badge to embed.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

GRADE_COLORS = {
    "A": "#22c55e",
    "B": "#84cc16",
    "C": "#eab308",
    "D": "#f97316",
    "F": "#ef4444",
}

MLDSA44_PUBLIC_KEY_LENGTH = 1312
ED25519_PUBLIC_KEY_LENGTH = 32
STATUS_LIST_SERVICE_TYPES = ("BitstringStatusList",)
CARD_PATHS = ("/.well-known/agent.json", "/.well-known/agent-card.json")
CARD_STATES = ("no", "declared", "verified")
EDDSA_CRYPTOSUITE = "eddsa-jcs-2022"

# What a site may send, the same in the web grader. A real DID document,
# agent card or status list is a few KB, and these limits keep a grade inside
# a small, fixed amount of work.
DID_DOCUMENT_MAX_BYTES = 32 * 1024
STATUS_LIST_MAX_BYTES = 32 * 1024
CARD_MAX_BYTES = 32 * 1024
STATUS_LIST_MIN_BITS = 131_072
STATUS_LIST_MAX_DECODED_BYTES = 64 * 1024
# Only the first two status-list services are fetched (one for revocation, one
# for suspension), and an agent card or status list is followed through at
# most two redirects, so a site cannot make the grader fetch without limit.
STATUS_LIST_MAX_SERVICES = 2
MAX_REDIRECTS = 2
# The verification methods a DID document may hold: the verificationMethod
# list and the methods written out in assertionMethod, together.
MAX_METHODS = 8
# The values a fetched document may hold, counted before it is parsed by its
# commas and brackets (vouch.net.ssrf._too_many_values). This site's DID
# document holds 34 and its status list 29.
MAX_VALUES = 500
_MANY = f"more than {MAX_VALUES:,} values"
# The longest base58btc key text the grader reads: an ML-DSA-44 public key
# written in base58btc is 1,795 characters, the longest public key the grader
# reads or points out. Decoding base58 costs the square of its length, so this
# limit keeps a document of many keys cheap to read.
MAX_BASE58_LEN = 1800


def _kb(size: int) -> str:
    return f"{size // 1024} KB"


_DID_RE = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]+")
# A document's own `id` is quoted in a reason only when it is short, printable
# ASCII with no spaces.
_SHOWN_ID_RE = re.compile(r"[\x21-\x7e]{1,200}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_TIME_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})"
)

# A fetcher takes a URL and returns the parsed JSON body, or None when the
# document is missing or unsafe to fetch.
Fetcher = Callable[[str], Any]


def empty_signals() -> Dict[str, Any]:
    return {
        "has_did": False,
        "has_verification_method": False,
        "did": None,
        "method": None,
        "pq_ready": False,
        "has_revocation": False,
        "has_card_identity": False,
        "card_identity": "no",
        "reasons": {
            "has_did": "no DID document",
            "has_verification_method": "no DID document",
            "pq_ready": "no DID document",
            "has_revocation": "no DID document",
            "card_identity": "no agent card",
        },
    }


def score_signals(signals: Dict[str, Any]) -> Dict[str, Any]:
    """Turn signals into a 0-100 score and a letter grade. Mirrors the Index."""
    breakdown = {
        "resolvable_did": 60 if signals.get("has_did") else 0,
        "valid_verification_method": 40 if signals.get("has_verification_method") else 0,
    }
    points = sum(breakdown.values())
    if points >= 90:
        grade = "A"
    elif points >= 75:
        grade = "B"
    elif points >= 60:
        grade = "C"
    elif points >= 40:
        grade = "D"
    else:
        grade = "F"
    return {"score": points, "grade": grade, "breakdown": breakdown}


def _found(signals: Dict[str, Any], key: str) -> str:
    reason = (signals.get("reasons") or {}).get(key)
    return f" Found: {reason}." if reason else ""


def fix_its(signals: Dict[str, Any]) -> List[str]:
    """Numbered, actionable remediation for whatever is missing."""
    fixes: List[str] = []
    if not signals.get("has_did"):
        fixes.append(
            "Publish a did:web. Run `vouch init --domain yourdomain.com`, then serve the "
            "DID document that `vouch did-document` prints at "
            "https://yourdomain.com/.well-known/did.json, with its `id` set to "
            "did:web:yourdomain.com." + _found(signals, "has_did")
        )
    if not signals.get("has_verification_method"):
        fixes.append(
            "Add a verificationMethod with your public key to the DID document, as a JWK "
            "or a Multikey of a type the grader reads (Ed25519, ML-DSA-44, "
            "SLH-DSA-SHA2-128s, P-256, P-384, secp256k1 or RSA), so others can verify what you sign."
            + (_found(signals, "has_verification_method") if signals.get("has_did") else "")
        )
    if not signals.get("pq_ready"):
        fixes.append(
            "Add an ML-DSA-44 key to your DID document (a Multikey verification method "
            "holding the 1312-byte public key, listed in assertionMethod) and sign with "
            "`sign_post_quantum`, so credentials survive a future quantum break."
            + _found(signals, "pq_ready")
        )
    if not signals.get("has_revocation"):
        fixes.append(
            "Publish a signed BitstringStatusListCredential at an https URL and list it "
            "in your DID document as a `BitstringStatusList` service, so a revocation "
            "can be published and discovered." + _found(signals, "has_revocation")
        )
    if not signals.get("has_card_identity"):
        if signals.get("card_identity") == "declared":
            text = (
                "Sign your agent card with `sign_agent_card`, using a key in your DID "
                "document's assertionMethod, so a counterparty can verify the identity "
                "the card names."
            )
        else:
            text = (
                "Publish an agent card at /.well-known/agent-card.json and sign it with "
                "`sign_agent_card`, using a key in your DID document's assertionMethod, "
                "so a counterparty can tie the card to a verifiable identity."
            )
        fixes.append(text + _found(signals, "card_identity"))
    return fixes


@dataclass
class GradeReport:
    domain: Optional[str]
    score: int
    grade: str
    signals: Dict[str, Any]
    breakdown: Dict[str, int]
    fixes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "score": self.score,
            "grade": self.grade,
            "signals": self.signals,
            "breakdown": self.breakdown,
            "fixes": self.fixes,
        }


def grade_signals(signals: Dict[str, Any], domain: Optional[str] = None) -> GradeReport:
    """Score a set of signals and attach fixes (no network)."""
    scored = score_signals(signals)
    return GradeReport(
        domain=domain,
        score=scored["score"],
        grade=scored["grade"],
        signals=signals,
        breakdown=scored["breakdown"],
        fixes=fix_its(signals),
    )


# ---------------------------------------------------------------------------
# Evidence checks (pure functions of the fetched documents)
# ---------------------------------------------------------------------------


def _list(doc: Dict[str, Any], key: str) -> List[Any]:
    value = doc.get(key)
    return value if isinstance(value, list) else []


def _types(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _absolute(ref: Any, did: str) -> Optional[str]:
    if not isinstance(ref, str) or not ref:
        return None
    return did + ref if ref.startswith("#") else ref


def _short(vm_id: str, did: str) -> str:
    return vm_id[len(did) :] if vm_id.startswith(did + "#") else vm_id


def _shown(value: Any) -> Optional[str]:
    """`value` when a reason may quote it: short, printable ASCII with no
    spaces. Text from a fetched document can hold terminal escape codes or
    lone surrogates, so anything else is never printed."""
    return value if isinstance(value, str) and _SHOWN_ID_RE.fullmatch(value) else None


def _method_name(vm_id: Optional[str], did: str) -> str:
    """How a reason names a verification method: its short id, "with no
    id", or "with an unprintable id"."""
    if vm_id is None:
        return "with no id"
    return _shown(_short(vm_id, did)) or "with an unprintable id"


def _all_methods(doc: Dict[str, Any], did: str) -> List[Dict[str, Any]]:
    """Every verification method object, in the order `_methods` reads them:
    the verificationMethod list first, then methods embedded in
    assertionMethod. An embedded method whose id is already listed is the
    same method, so it is read once."""
    found: List[Dict[str, Any]] = []
    seen = set()
    for vm in _list(doc, "verificationMethod") + _list(doc, "assertionMethod"):
        if not isinstance(vm, dict):
            continue
        vm_id = _absolute(vm.get("id"), did)
        if vm_id is not None:
            if vm_id in seen:
                continue
            seen.add(vm_id)
        found.append(vm)
    return found


def _methods(doc: Dict[str, Any], did: str) -> Dict[str, Dict[str, Any]]:
    """Every verification method in the document, by absolute id: the
    verificationMethod list first, then methods embedded in assertionMethod."""
    found: Dict[str, Dict[str, Any]] = {}
    for vm in _list(doc, "verificationMethod") + _list(doc, "assertionMethod"):
        if isinstance(vm, dict):
            vm_id = _absolute(vm.get("id"), did)
            if vm_id and vm_id not in found:
                found[vm_id] = vm
    return found


def _assertion_ids(doc: Dict[str, Any], did: str) -> List[str]:
    ids: List[str] = []
    for ref in _list(doc, "assertionMethod"):
        vm_id = _absolute(ref.get("id") if isinstance(ref, dict) else ref, did)
        if vm_id:
            ids.append(vm_id)
    return ids


class NotJSON:
    """Stands for a fetched DID document whose body is not strict JSON
    (RFC 8259): text that is not UTF-8, that does not parse, or that holds
    NaN, Infinity or -Infinity, which JSON has no words for."""

    def __repr__(self) -> str:
        return "NOT_JSON"


NOT_JSON = NotJSON()
NOT_JSON_REASON = "DID document is not valid JSON"


class TooLarge:
    """Stands for a fetched document larger than the grader reads."""

    def __repr__(self) -> str:
        return "TOO_LARGE"


TOO_LARGE = TooLarge()


class TooManyValues:
    """Stands for a fetched document that holds more values than the grader
    reads."""

    def __repr__(self) -> str:
        return "TOO_MANY_VALUES"


TOO_MANY_VALUES = TooManyValues()


def parse_json(body: bytes) -> Any:
    """The JSON value of a fetched body, or NOT_JSON. Strict, as the web
    grader's JSON.parse and the Rust core read JSON: UTF-8 (one leading byte
    order mark is dropped), and NaN, Infinity and -Infinity are refused. A
    body nested more than vouch.net.ssrf.MAX_JSON_DEPTH levels deep is refused
    before it is parsed."""
    from vouch.keys import _json_too_deep
    from vouch.net.ssrf import MAX_JSON_DEPTH

    def refuse(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    if _json_too_deep(body, MAX_JSON_DEPTH):
        return NOT_JSON
    try:
        return json.loads(body.decode("utf-8-sig"), parse_constant=refuse)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return NOT_JSON


def resolve_document(document: Any, did: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """The DID document of `did`, or None, each with the reason.

    A fetched document is the DID document of `did` only when its `id` equals
    `did`, compared as exact strings. Another domain's document, a document
    with no `id`, and an `id` that differs in case or carries a path all belong
    to some other identifier. The verificationMethod member, when present, has
    to be a list of objects.
    """
    if document is None:
        return None, "no DID document"
    if document is NOT_JSON:
        return None, NOT_JSON_REASON
    if document is TOO_LARGE:
        return None, f"DID document is larger than {_kb(DID_DOCUMENT_MAX_BYTES)}"
    if document is TOO_MANY_VALUES:
        return None, f"DID document holds {_MANY}"
    if not isinstance(document, dict):
        return None, "DID document is not a JSON object"
    doc_id = document.get("id")
    if doc_id is None or doc_id == "":
        return None, "DID document has no id"
    if not isinstance(doc_id, str) or doc_id != did:
        if isinstance(doc_id, str) and _SHOWN_ID_RE.fullmatch(doc_id):
            return None, f"DID document id is {doc_id}, not {did}"
        return None, f"DID document id is not {did}"
    if "verificationMethod" in document:
        listed = document["verificationMethod"]
        if not isinstance(listed, list) or not all(isinstance(vm, dict) for vm in listed):
            return None, "DID document has a malformed verificationMethod"
    written = len(_list(document, "verificationMethod")) + sum(
        isinstance(vm, dict) for vm in _list(document, "assertionMethod")
    )
    if written > MAX_METHODS:
        return None, f"DID document has more than {MAX_METHODS} verification methods"
    return document, f"DID document id is {did}"


# The keys the grader can read: only these earn the verification-method
# points. One table for `vouch grade` and the Agent Trust Index; the web grader
# keeps the same table, and the shared vector (test-vectors/grade) carries this
# one so its test can check the two match.
RSA_MODULUS_BITS = (2048, 3072, 4096)
KEY_FORMATS: Dict[str, Any] = {
    # Multikey: the multibase letter, the public-key multicodec, and the key's
    # length in bytes after the multicodec. "compressed" is an elliptic-curve
    # point in compressed form (first byte 2 or 3), and "edwards" an Ed25519
    # point (RFC 8032); either must be a real point on its curve. An RSA key is
    # a DER RSAPublicKey whose modulus has one of RSA_MODULUS_BITS bits.
    "multikey": [
        {"name": "Ed25519", "base": "z", "codec": 0xED, "length": 32, "edwards": True},
        {"name": "P-256", "base": "z", "codec": 0x1200, "length": 33, "compressed": True},
        {"name": "P-384", "base": "z", "codec": 0x1201, "length": 49, "compressed": True},
        {"name": "secp256k1", "base": "z", "codec": 0xE7, "length": 33, "compressed": True},
        {"name": "RSA", "base": "z", "codec": 0x1205, "rsa": True},
        {"name": "ML-DSA-44", "base": "u", "codec": 0x1210, "length": 1312},
        {"name": "SLH-DSA-SHA2-128s", "base": "u", "codec": 0x1220, "length": 32},
    ],
    # The private-key multicodecs, first and last: every code from
    # ed25519-priv (0x1300) up to 0x13ff names a private key (secp256k1,
    # x25519, rsa, p256, p384, p521, bls12-381, ml-kem, ml-dsa, slh-dsa and
    # the rest of that range).
    "privateCodecRange": [0x1300, 0x13FF],
    # JWK: kty, and crv or alg where the type needs one, with the length in
    # bytes of each base64url member. An RSA key's n has one of
    # RSA_MODULUS_BITS bits and its e is present.
    "jwk": [
        {"name": "Ed25519", "kty": "OKP", "crv": "Ed25519", "members": {"x": 32}, "edwards": True},
        {"name": "P-256", "kty": "EC", "crv": "P-256", "members": {"x": 32, "y": 32}},
        {"name": "P-384", "kty": "EC", "crv": "P-384", "members": {"x": 48, "y": 48}},
        {"name": "secp256k1", "kty": "EC", "crv": "secp256k1", "members": {"x": 32, "y": 32}},
        {"name": "RSA", "kty": "RSA", "rsa": True},
        {"name": "ML-DSA-44", "kty": "AKP", "alg": "ML-DSA-44", "members": {"pub": 1312}},
        {
            "name": "SLH-DSA-SHA2-128s",
            "kty": "AKP",
            "alg": "SLH-DSA-SHA2-128s",
            "members": {"pub": 32},
        },
    ],
    # A JWK with one of these members carries its private key.
    "jwkPrivateMembers": ["d", "priv"],
    "rsaModulusBits": list(RSA_MODULUS_BITS),
}

UNREADABLE_KEY = "the grader can't read this key's format"


def _varint(code: int) -> bytes:
    out = bytearray()
    while True:
        byte = code & 0x7F
        code >>= 7
        if not code:
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _read_varint(raw: bytes) -> Optional[int]:
    """The unsigned varint at the start of `raw` (at most three bytes, as
    every key multicodec is), or None."""
    code = 0
    for index, byte in enumerate(raw[:3]):
        code |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            return code
    return None


def _is_private_codec(raw: bytes) -> bool:
    first, last = KEY_FORMATS["privateCodecRange"]
    code = _read_varint(raw)
    return code is not None and first <= code <= last


# Ed25519 (RFC 8032): the field prime and the curve constant d.
ED25519_P = 2**255 - 19
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
# The y of every point of small order (1, 2, 4 or 8): a key there signs
# nothing that a verifier which checks the point, like the Rust core, accepts.
# With both signs of x these are the 8 small-order encodings.
_ED25519_Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
ED25519_SMALL_ORDER_Y = (0, 1, ED25519_P - 1, _ED25519_Y8, ED25519_P - _ED25519_Y8)


def _on_edwards_curve(raw: bytes) -> bool:
    """Whether 32 bytes are an Ed25519 public key that decompresses to a real
    point (RFC 8032 section 5.1.3): y below the field prime, and
    x^2 = (y^2 - 1) / (d y^2 + 1) a square, with x = 0 refused when the sign
    bit is set. A point of small order is refused too. A made-up key earns
    nothing."""
    if len(raw) != ED25519_PUBLIC_KEY_LENGTH:
        return False
    value = int.from_bytes(raw, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    p = ED25519_P
    if y >= p or y in ED25519_SMALL_ORDER_Y:
        return False
    y2 = y * y % p
    x2 = (y2 - 1) * pow((ED25519_D * y2 + 1) % p, p - 2, p) % p
    if x2 == 0:
        return sign == 0
    return pow(x2, (p - 1) // 2, p) == 1


def _bit_length(raw: bytes) -> int:
    return int.from_bytes(raw, "big").bit_length()


def _der_integer(der: bytes, at: int) -> Optional[Tuple[bytes, int]]:
    """A positive DER INTEGER at `at`, minimally encoded, as (value without
    its sign byte, offset after it)."""
    if at >= len(der) or der[at] != 0x02:
        return None
    read = _der_length(der, at + 1)
    if read is None:
        return None
    length, at = read
    value = der[at : at + length]
    if length == 0 or len(value) != length or value[0] >= 0x80:
        return None
    if value[0] == 0:
        if length == 1 or value[1] < 0x80:
            return None
        value = value[1:]
    return value, at + length


def _der_length(der: bytes, at: int) -> Optional[Tuple[int, int]]:
    """A minimal DER length at `at`, as (length, offset after it)."""
    if at >= len(der):
        return None
    first = der[at]
    if first < 0x80:
        return first, at + 1
    count = first & 0x7F
    if count not in (1, 2) or at + 1 + count > len(der) or der[at + 1] == 0:
        return None
    length = int.from_bytes(der[at + 1 : at + 1 + count], "big")
    if length < 0x80:
        return None
    return length, at + 1 + count


def _rsa_modulus_bits(der: bytes) -> Optional[int]:
    """The modulus size of a DER RSAPublicKey (SEQUENCE of n and e), or None
    when the bytes are not exactly one."""
    if not der or der[0] != 0x30:
        return None
    read = _der_length(der, 1)
    if read is None or read[0] + read[1] != len(der):
        return None
    modulus = _der_integer(der, read[1])
    if modulus is None:
        return None
    exponent = _der_integer(der, modulus[1])
    if exponent is None or exponent[1] != len(der):
        return None
    return _bit_length(modulus[0])


def _on_curve(
    name: str,
    point: Optional[bytes] = None,
    x: Optional[bytes] = None,
    y: Optional[bytes] = None,
) -> bool:
    """Whether an elliptic-curve key is a real point on its curve (P-256,
    P-384 or secp256k1): a compressed `point`, or the `x` and `y` of a JWK. A
    made-up point earns nothing."""
    from cryptography.hazmat.primitives.asymmetric import ec

    curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "secp256k1": ec.SECP256K1}[name]()
    try:
        if point is not None:
            ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
        else:
            ec.EllipticCurvePublicNumbers(
                int.from_bytes(x or b"", "big"), int.from_bytes(y or b"", "big"), curve
            ).public_key()
    except ValueError:
        return False
    return True


def read_multikey(multibase: str) -> Tuple[Optional[str], str]:
    """The name of the key a Multikey holds, or None with "private" or
    "format"."""
    raw: Optional[bytes] = None
    if multibase.startswith("z"):
        raw = _b58_decode(multibase[1:])
    elif multibase.startswith("u"):
        raw = _b64url_decode(multibase[1:])
    if raw is None:
        return None, "format"
    if _is_private_codec(raw):
        return None, "private"
    for form in KEY_FORMATS["multikey"]:
        prefix = _varint(form["codec"])
        if multibase[0] != form["base"] or not raw.startswith(prefix):
            continue
        key = raw[len(prefix) :]
        if form.get("rsa"):
            ok = _rsa_modulus_bits(key) in RSA_MODULUS_BITS
        else:
            ok = len(key) == form["length"]
            if ok and form.get("compressed"):
                ok = key[:1] in (b"\x02", b"\x03") and _on_curve(form["name"], point=key)
            if ok and form.get("edwards"):
                ok = _on_edwards_curve(key)
        return (form["name"], "") if ok else (None, "format")
    return None, "format"


def _read_jwk(jwk: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """The name of the key a JWK holds, or None with "private" or "format"."""
    if any(member in jwk for member in KEY_FORMATS["jwkPrivateMembers"]):
        return None, "private"
    for form in KEY_FORMATS["jwk"]:
        if jwk.get("kty") != form["kty"]:
            continue
        if any(key in form and jwk.get(key) != form[key] for key in ("crv", "alg")):
            continue
        if form.get("rsa"):
            n, e = _b64url_decode(jwk.get("n")), _b64url_decode(jwk.get("e"))
            ok = bool(n) and bool(e) and n[0] != 0 and e[0] != 0
            ok = ok and _bit_length(n) in RSA_MODULUS_BITS
        else:
            parts = {member: _b64url_decode(jwk.get(member)) or b"" for member in form["members"]}
            ok = all(len(parts[member]) == length for member, length in form["members"].items())
            if ok and form["kty"] == "EC":
                ok = _on_curve(form["name"], x=parts["x"], y=parts["y"])
            if ok and form.get("edwards"):
                ok = _on_edwards_curve(parts["x"])
        return (form["name"], "") if ok else (None, "format")
    return None, "format"


def _read_method(vm: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """What one verification method holds: (key label, "") for a key the
    grader reads, (None, "private" or "format") for one it refuses, and
    (None, "") for a method that carries no key at all."""
    jwk = vm.get("publicKeyJwk")
    if isinstance(jwk, dict) and jwk:
        name, problem = _read_jwk(jwk)
        return (f"{name} (JWK)" if name else None), problem
    multibase = vm.get("publicKeyMultibase")
    if vm.get("type") == "Multikey" and isinstance(multibase, str) and multibase:
        name, problem = read_multikey(multibase)
        return (f"{name} (Multikey)" if name else None), problem
    carries = any(
        key.startswith("publicKey") and value not in (None, "", {}, []) for key, value in vm.items()
    )
    return None, "format" if carries else ""


def _key_holder(doc: Dict[str, Any], did: str) -> Tuple[Optional[Tuple[str, str]], str]:
    """The first verification method, in document order, that holds a key
    the grader reads (see KEY_FORMATS), as (name, key label), with the reason
    when there is none: the first method's problem, or that no method holds a
    key. The methods are read as `_methods` reads them: the verificationMethod
    list, then methods embedded in assertionMethod. Post-quantum keys count
    the same as the others. A method that holds a private key never counts."""
    problem = "no JWK or Multikey verification method"
    found_problem = False
    for vm in _all_methods(doc, did):
        name = _method_name(_absolute(vm.get("id"), did), did)
        label, why = _read_method(vm)
        if label:
            return (name, label), ""
        if why and not found_problem:
            found_problem = True
            if why == "private":
                problem = f"verification method {name} holds a private key"
            else:
                problem = f"{UNREADABLE_KEY} (verification method {name})"
    return None, problem


def identity_signals(did: str, document: Any) -> Dict[str, Any]:
    """The two scored signals for one DID, from the document fetched for it:
    whether the DID resolves, and whether its document holds a usable
    verification method. A document that is not this DID's earns neither."""
    doc, reason = resolve_document(document, did)
    signals: Dict[str, Any] = {
        "has_did": doc is not None,
        "has_verification_method": False,
        "did": did if doc is not None else None,
        "method": None,
        "reasons": {"has_did": reason, "has_verification_method": reason},
    }
    if doc is None:
        return signals
    holder, problem = _key_holder(doc, did)
    if holder is None:
        signals["reasons"]["has_verification_method"] = problem
        return signals
    signals["has_verification_method"] = True
    signals["method"] = f"did:web, {holder[1]}"
    signals["reasons"]["has_verification_method"] = f"verification method {holder[0]}"
    return signals


def _b64url_decode(value: Any) -> Optional[bytes]:
    """Unpadded base64url, in its one canonical spelling: text whose last
    character carries bits past the end of the data is refused, as the Rust
    core refuses it, so a key has one spelling."""
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value):
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        return None
    return raw


def _b58_decode(value: str) -> Optional[bytes]:
    from vouch.crypto.multikey import _b58decode

    if len(value) > MAX_BASE58_LEN:
        return None
    try:
        return _b58decode(value)
    except ValueError:
        return None


def _mldsa_claim(vm: Dict[str, Any]) -> Optional[Tuple[bool, str]]:
    """None when `vm` does not present an ML-DSA-44 key at all, otherwise
    (usable, what is wrong with it). A JWK that carries its private key is
    never a usable public key."""
    from vouch.crypto.multikey import MLDSA44_PUB_PREFIX

    multibase = vm.get("publicKeyMultibase")
    if vm.get("type") == "Multikey" and isinstance(multibase, str):
        if multibase.startswith("u"):
            raw = _b64url_decode(multibase[1:])
            if raw is not None and raw[:2] == MLDSA44_PUB_PREFIX:
                size = len(raw) - 2
                return size == MLDSA44_PUBLIC_KEY_LENGTH, (
                    f"is malformed ({size} bytes, expected {MLDSA44_PUBLIC_KEY_LENGTH})"
                )
        elif multibase.startswith("z"):
            raw = _b58_decode(multibase[1:])
            if raw is not None and raw[:2] == MLDSA44_PUB_PREFIX:
                return False, "is written in base58btc (z), write it in base64url (u)"
    jwk = vm.get("publicKeyJwk")
    if isinstance(jwk, dict) and jwk.get("kty") == "AKP" and jwk.get("alg") == "ML-DSA-44":
        if any(member in jwk for member in KEY_FORMATS["jwkPrivateMembers"]):
            return False, "holds a private key"
        raw = _b64url_decode(jwk.get("pub"))
        if raw is None:
            return False, "is malformed (unreadable pub value)"
        return len(raw) == MLDSA44_PUBLIC_KEY_LENGTH, (
            f"is malformed ({len(raw)} bytes, expected {MLDSA44_PUBLIC_KEY_LENGTH})"
        )
    return None


def post_quantum_signal(doc: Any, did: str) -> Tuple[bool, str]:
    """Yes only for a well-formed ML-DSA-44 public key that the DID controls and
    lists in assertionMethod. Text in ids or descriptions never counts."""
    doc, missing = resolve_document(doc, did)
    if doc is None:
        return False, missing
    assertion = _assertion_ids(doc, did)
    problems: List[str] = []
    for vm_id, vm in _methods(doc, did).items():
        claim = _mldsa_claim(vm)
        if claim is None:
            continue
        usable, problem = claim
        short = _method_name(vm_id, did)
        if not usable:
            problems.append(f"ML-DSA-44 key {short} {problem}")
        elif vm.get("controller") != did:
            problems.append(f"ML-DSA-44 key {short} is not controlled by {did}")
        elif vm_id not in assertion:
            problems.append(f"ML-DSA-44 key {short} is not in assertionMethod")
        else:
            return True, f"ML-DSA-44 key {short} in assertionMethod"
    if problems:
        return False, problems[0]
    return False, "no ML-DSA-44 verification method"


def _ed25519_key(doc: Dict[str, Any], did: str, ref: Any) -> Tuple[Optional[bytes], str]:
    """The raw Ed25519 key a proof names, if it is an assertionMethod key of
    this DID document and a real point of large order, checked before any
    signature is verified. Returns (key, short id) or (None, reason)."""
    from vouch.crypto.multikey import ED25519_PUB_PREFIX

    vm_id = _absolute(ref, did)
    if vm_id is None:
        return None, "has a proof that names no verificationMethod"
    short = _shown(_short(vm_id, did)) or "a key with an unprintable id"
    vm = _methods(doc, did).get(vm_id)
    if vm is None:
        return None, f"is signed by {short}, which is not in the DID document"
    if vm.get("controller") != did:
        return None, f"is signed by {short}, which is not controlled by {did}"
    if vm_id not in _assertion_ids(doc, did):
        return None, f"is signed by {short}, which is not in assertionMethod"
    multibase = vm.get("publicKeyMultibase")
    if isinstance(multibase, str) and multibase.startswith("z"):
        raw = _b58_decode(multibase[1:])
        if raw is not None and raw[:2] == ED25519_PUB_PREFIX and _on_edwards_curve(raw[2:]):
            return raw[2:], short
    jwk = vm.get("publicKeyJwk")
    if isinstance(jwk, dict) and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        raw = _b64url_decode(jwk.get("x"))
        if raw is not None and _on_edwards_curve(raw):
            return raw, short
    return None, f"is signed by {short}, which is not an Ed25519 key"


def _parse_time(value: Any) -> Optional[datetime]:
    """Parse an XML Schema dateTime with an explicit offset, to the millisecond."""
    if not isinstance(value, str):
        return None
    m = _TIME_RE.fullmatch(value)
    if not m:
        return None
    year, month, day, hour, minute, second, frac, offset = m.groups()
    try:
        dt = datetime(
            int(year),
            int(month),
            int(day),
            int(hour),
            int(minute),
            int(second),
            int((frac or "0")[:3].ljust(3, "0")) * 1000,
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    if offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        try:
            dt -= sign * timedelta(hours=int(offset[1:3]), minutes=int(offset[4:6]))
        except OverflowError:  # year 1 with a + offset, or 9999 with a - one
            return None
    return dt


def _outside_window(cred: Dict[str, Any], now: datetime) -> Optional[str]:
    """None when `now` falls inside the credential's validity period, else why."""
    start = cred.get("validFrom")
    if start is None:
        start = cred.get("issuanceDate")
    end = cred.get("validUntil")
    if end is None:
        end = cred.get("expirationDate")
    if start is not None:
        begins = _parse_time(start)
        if begins is None:
            return "has an unreadable validFrom"
        if now < begins:
            return f"is not valid until {start}"
    if end is not None:
        ends = _parse_time(end)
        if ends is None:
            return "has an unreadable validUntil"
        if now >= ends:
            return f"expired {end}"
    return None


def _verify_assertion(
    cred: Dict[str, Any], doc: Dict[str, Any], did: str, now: datetime
) -> Tuple[bool, str]:
    """Issued by `did`, inside its validity period, and every eddsa-jcs-2022
    proof verifies against an assertionMethod key of `doc`."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from vouch.crypto import data_integrity

    issuer = cred.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    if issuer != did:
        if isinstance(issuer, str):
            named = _shown(issuer) or "an unprintable issuer"
        else:
            named = "an unnamed issuer"
        return False, f"is issued by {named}, not {did}"
    outside = _outside_window(cred, now)
    if outside:
        return False, outside
    # Both are read differently by different programs, so a signature over
    # them could check out in one grader and not in another.
    if _too_large(cred):
        return False, "holds a number larger than 2^53 - 1"
    if _has_broken_text(cred):
        return False, "holds text that is not valid Unicode"
    proof = cred.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    eddsa = [p for p in proofs if isinstance(p, dict) and p.get("cryptosuite") == EDDSA_CRYPTOSUITE]
    if not eddsa:
        return False, "has no eddsa-jcs-2022 proof"
    # A proof set holds one Ed25519 proof, as the Rust core reads one. Checking
    # many would let one document cost the grader many checks of all of it.
    if len(eddsa) > 1:
        return False, "has more than one eddsa-jcs-2022 proof"
    base = {k: v for k, v in cred.items() if k != "proof"}
    signer = ""
    for item in eddsa:
        if (
            item.get("type") != "DataIntegrityProof"
            or item.get("proofPurpose") != "assertionMethod"
        ):
            return False, "has a proof that is not an assertionMethod DataIntegrityProof"
        # The Rust core tells 1 from 1.0 when it compares the proof's
        # @context with the document's, and JavaScript cannot, so a number
        # there is refused by both graders.
        if "@context" in item and _holds_number(item["@context"]):
            return False, "has a proof whose @context holds a number"
        raw, detail = _ed25519_key(doc, did, item.get("verificationMethod"))
        if raw is None:
            return False, detail
        candidate = dict(base)
        candidate["proof"] = item
        try:
            valid = data_integrity.verify_proof(candidate, Ed25519PublicKey.from_public_bytes(raw))
        except (ValueError, RecursionError):  # a credential nested too deeply to check
            valid = False
        if not valid:
            return False, f"has a proof that does not verify against {detail}"
        signer = signer or detail
    return True, f"is signed by {signer}"


def _encoded_list_problem(encoded: Any) -> str:
    """What is wrong with an encodedList: "" when it is a multibase base64url
    GZIP bitstring of at least 131,072 bits, else the reason. The decompressed
    size is capped, so a small compressed list cannot expand without limit."""
    bad = "has an encodedList that does not decode"
    if not isinstance(encoded, str) or not encoded.startswith("u"):
        return bad
    compressed = _b64url_decode(encoded[1:])
    if not compressed:
        return bad
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        bits = inflater.decompress(compressed, STATUS_LIST_MAX_DECODED_BYTES + 1)
    except zlib.error:
        return bad
    if len(bits) > STATUS_LIST_MAX_DECODED_BYTES or inflater.unconsumed_tail:
        return f"has an encodedList larger than {_kb(STATUS_LIST_MAX_DECODED_BYTES)} once decoded"
    if not inflater.eof:
        return bad
    return "" if len(bits) * 8 >= STATUS_LIST_MIN_BITS else bad


def _status_list_problem(
    lst: Any, doc: Dict[str, Any], did: str, now: datetime
) -> Tuple[bool, str]:
    if not isinstance(lst, dict):
        return False, "is not a JSON object"
    if "BitstringStatusListCredential" not in _types(lst.get("type")):
        return False, "is not a BitstringStatusListCredential"
    subject = lst.get("credentialSubject")
    if not isinstance(subject, dict) or "BitstringStatusList" not in _types(subject.get("type")):
        return False, "has no BitstringStatusList subject"
    list_problem = _encoded_list_problem(subject.get("encodedList"))
    if list_problem:
        return False, list_problem
    ok, why = _verify_assertion(lst, doc, did, now)
    if not ok:
        return False, why
    end = lst.get("validUntil")
    if end is None:
        end = lst.get("expirationDate")
    return True, f"{why}, valid until {end}" if isinstance(end, str) else why


def revocation_signal(doc: Any, did: str, fetch: Fetcher, now: datetime) -> Tuple[bool, str]:
    """Yes only for a `BitstringStatusList` service whose https endpoint returns
    a valid BitstringStatusListCredential issued and signed under this DID."""
    doc, missing = resolve_document(doc, did)
    if doc is None:
        return False, missing
    services = [s for s in _list(doc, "service") if isinstance(s, dict)]
    if not services:
        return False, "no service in the DID document"
    listed = [
        s for s in services if any(t in STATUS_LIST_SERVICE_TYPES for t in _types(s.get("type")))
    ]
    if not listed:
        found = sorted(
            {_shown(t) or "an unprintable type" for s in services for t in _types(s.get("type"))}
        )
        return False, "no BitstringStatusList service (found " + (
            ", ".join(found) or "untyped services"
        ) + ")"
    reason = ""
    for service in listed[:STATUS_LIST_MAX_SERVICES]:
        endpoint = service.get("serviceEndpoint")
        if isinstance(endpoint, list):
            endpoint = next((e for e in endpoint if isinstance(e, str)), None)
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            reason = "BitstringStatusList service has no https endpoint"
            continue
        label = f"status list {_shown(endpoint) or 'with an unprintable URL'}"
        lst = fetch(endpoint)
        if lst is None:
            reason = f"{label} could not be fetched"
            continue
        if lst is TOO_LARGE:
            reason = f"{label} is larger than {_kb(STATUS_LIST_MAX_BYTES)}"
            continue
        if lst is TOO_MANY_VALUES:
            reason = f"{label} holds {_MANY}"
            continue
        ok, why = _status_list_problem(lst, doc, did, now)
        reason = f"{label} {why}"
        if ok:
            return True, reason
    return False, reason


def _too_large(value: Any) -> bool:
    """Whether ``value`` holds a number above 2^53 - 1, or below its negative. Not
    every program reads such a number the same, so nothing is graded on it."""
    left = [value]  # no recursion, so a card may nest as deep as it likes
    while left:
        one = left.pop()
        if isinstance(one, dict):
            left.extend(one.values())
        elif isinstance(one, list):
            left.extend(one)
        elif isinstance(one, (int, float)) and not abs(one) <= 2**53 - 1:
            return True
    return False


def _holds_number(value: Any) -> bool:
    """Whether ``value`` holds a JSON number anywhere (true and false are not
    numbers). No recursion."""
    left = [value]
    while left:
        one = left.pop()
        if isinstance(one, bool):
            continue
        if isinstance(one, (int, float)):
            return True
        if isinstance(one, dict):
            left.extend(one.values())
        elif isinstance(one, list):
            left.extend(one)
    return False


def _has_broken_text(value: Any) -> bool:
    """Whether ``value`` holds a name or a text that is not whole Unicode text
    (a lone surrogate, which JSON's \\u escapes can spell). No recursion, so a
    value may nest as deep as it likes."""
    left = [value]
    while left:
        one = left.pop()
        if isinstance(one, str):
            texts = [one]
        elif isinstance(one, dict):
            texts = [name for name in one if isinstance(name, str)]
            left.extend(one.values())
        else:
            if isinstance(one, list):
                left.extend(one)
            continue
        if any(_LONE_SURROGATE_RE.search(text) for text in texts):
            return True
    return False


def _read_card(card: Dict[str, Any]) -> Dict[str, Any]:
    """The credential on a card, with the target and the digest it must name.
    Or the problem, when the card cannot be read."""
    from vouch.guard._cards import read_card

    if _too_large(card):
        return {"problem": "the card holds a number larger than 2^53 - 1"}
    try:
        return read_card(card)
    except (TypeError, UnicodeError):
        return {"problem": "not valid JSON"}
    except ValueError as exc:
        return {"problem": str(exc)}


def card_identity_signal(card: Any, doc: Any, did: str, now: datetime) -> Tuple[str, str]:
    """ "verified", "declared" or "no", with the reason."""
    if card is TOO_LARGE:
        return "no", f"agent card is larger than {_kb(CARD_MAX_BYTES)}"
    if card is TOO_MANY_VALUES:
        return "no", f"agent card holds {_MANY}"
    if not isinstance(card, dict):
        return "no", "no agent card"
    problem = "carries no vouchCredential"
    read = _read_card(card)
    credential = read.get("credential")
    if "problem" in read:
        problem = f"its vouchCredential cannot be read: {read['problem']}"
    if isinstance(credential, dict):
        resolved, missing = resolve_document(doc, did)
        if doc is None:
            problem = "its vouchCredential cannot be checked without a DID document"
        elif resolved is None:
            problem = f"its vouchCredential cannot be checked: {missing}"
        else:
            ok, why = _verify_assertion(credential, resolved, did, now)
            if ok:
                expected = read["target"]
                subject = credential.get("credentialSubject")
                intent = subject.get("intent") if isinstance(subject, dict) else None
                target = intent.get("target") if isinstance(intent, dict) else None
                if target == expected:
                    digest = intent.get("cardDigest")
                    if digest == read["digest"]:
                        return "verified", f"vouchCredential {why}"
                    why = (
                        "names no cardDigest"
                        if digest is None
                        else "does not match the card, which was changed after it was signed"
                    )
                elif isinstance(target, str):
                    bound = _shown(target) or "an unprintable target"
                    why = f"is bound to {bound}, not {_shown(expected) or 'this card'}"
                else:
                    why = "names no target"
            problem = f"its vouchCredential {why}"
    try:
        text = json.dumps(card)
    except (RecursionError, TypeError, ValueError):  # nested too deeply to search
        return "no", "agent card cannot be read"
    named = _DID_RE.search(text)
    if named is None:
        return "no", "agent card names no DID"
    return "declared", f"agent card names {named.group(0)} but {problem}"


def evidence_signals(
    did: str,
    doc: Any,
    cards: List[Any],
    fetch: Fetcher,
    now: datetime,
) -> Dict[str, Any]:
    """The post-quantum, revocation and agent-card signals for one DID, from
    its DID document, its agent cards, and a fetcher for status lists."""
    pq_ready, pq_reason = post_quantum_signal(doc, did)
    has_revocation, revocation_reason = revocation_signal(doc, did, fetch, now)
    best: Optional[Tuple[str, str]] = None
    for card in cards:
        if card is None:
            continue
        state, why = card_identity_signal(card, doc, did, now)
        if best is None or CARD_STATES.index(state) > CARD_STATES.index(best[0]):
            best = (state, why)
    state, card_reason = best or ("no", "no agent card")
    return {
        "pq_ready": pq_ready,
        "has_revocation": has_revocation,
        "has_card_identity": state == "verified",
        "card_identity": state,
        "reasons": {
            "pq_ready": pq_reason,
            "has_revocation": revocation_reason,
            "card_identity": card_reason,
        },
    }


def did_signals(
    did: str,
    document: Any,
    cards: List[Any],
    fetch: Fetcher,
    now: datetime,
) -> Dict[str, Any]:
    """Every signal for one DID: the scored identity signals and the extra
    evidence signals, from the document fetched for the DID, its agent cards,
    and a fetcher for status lists."""
    signals = empty_signals()
    for part in (
        identity_signals(did, document),
        evidence_signals(did, document, cards, fetch, now),
    ):
        signals["reasons"].update(part["reasons"])
        signals.update({key: value for key, value in part.items() if key != "reasons"})
    return signals


_PLAIN_URL_RE = re.compile(r"[\x21-\x5b\x5d-\x7e]+")


def _url_on_host(url: Any, host: str) -> bool:
    """Whether `url` is an https URL on `host`: printable ASCII with no
    backslash or space, and a netloc that is exactly `host`, with no user
    name, password or port."""
    from urllib.parse import urlsplit

    if not isinstance(url, str) or not _PLAIN_URL_RE.fullmatch(url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "https" and parts.netloc == host


def _did_key_document(did: str) -> Dict[str, Any]:
    """The DID document a did:key stands for: its one key, by itself, in
    assertionMethod."""
    multibase = did[len("did:key:") :]
    vm_id = f"{did}#{multibase}"
    return {
        "id": did,
        "verificationMethod": [
            {"id": vm_id, "type": "Multikey", "controller": did, "publicKeyMultibase": multibase}
        ],
        "assertionMethod": [vm_id],
    }


def declared_did_signals(
    domain: str,
    did: str,
    cards: List[Any],
    fetch_document: Fetcher,
    now: datetime,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """The scored identity signals a DID named in one of `domain`'s agent
    cards earns for that domain, or None with the reason it earns nothing.

    A named DID counts only when it is tied to the domain:

    - a did:web on the domain's own host (a path DID such as
      did:web:<domain>:agents:one), whose document, fetched with
      `fetch_document`, names that DID as its id. A did:web on another host
      is never fetched.
    - a did:key that signed a vouchCredential on one of the domain's agent
      cards: issued by the did:key, about the did:key itself (its
      credentialSubject id), verified against its key, and bound to the
      card's url, an https URL on the domain.

    A DID the card only mentions, anywhere in its text, earns nothing.
    """
    did = did.split("#", 1)[0]
    shown = _shown(did) or "a DID"
    declared = f"agent card declares {did}"
    if did.startswith("did:web:"):
        host = did.split(":")[2]
        if host != domain:
            return None, f"agent card names {shown}, which is not on {domain}"
        found = identity_signals(did, fetch_document(did))
        if not found["has_did"]:
            return None, f"agent card names {shown}, but {found['reasons']['has_did']}"
        signals: Dict[str, Any] = {
            "has_did": True,
            "has_verification_method": found["has_verification_method"],
            "did": did,
            "method": None,
            "reasons": {
                "has_did": declared,
                "has_verification_method": found["reasons"]["has_verification_method"],
            },
        }
        if found["has_verification_method"]:
            signals["method"] = found["method"].replace("did:web,", "did:web (path),", 1)
            signals["reasons"]["has_verification_method"] = declared
        return signals, declared
    if did.startswith("did:key:"):
        name, _ = read_multikey(did[len("did:key:") :])
        if name is None:
            return None, f"agent card names {shown}, whose key the grader can't read"
        key_doc = _did_key_document(did)
        for card in cards:
            if not isinstance(card, dict) or not _url_on_host(card.get("url"), domain):
                continue
            credential = _read_card(card).get("credential")
            subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
            about = subject.get("id") if isinstance(subject, dict) else None
            if about != did:
                continue
            if card_identity_signal(card, key_doc, did, now)[0] == "verified":
                why = f"{declared}, which signed the card's vouchCredential"
                return {
                    "has_did": True,
                    "has_verification_method": True,
                    "did": did,
                    "method": f"did:key, {name}",
                    "reasons": {"has_did": why, "has_verification_method": why},
                }, why
        return None, (
            f"agent card names {shown}, but no agent card of {domain} carries a "
            "vouchCredential it signed"
        )
    return None, f"agent card names {shown}, which is not a did:web or did:key"


# ---------------------------------------------------------------------------
# Network resolution
# ---------------------------------------------------------------------------


def _fetch(
    url: str, timeout: float, max_bytes: int, max_redirects: int, not_json: Any = None
) -> Optional[Any]:
    """Fetch JSON through the SSRF guard. None when the document is missing,
    unsafe to fetch or too slow; TOO_LARGE when it is larger than
    `max_bytes`; TOO_MANY_VALUES when it holds more than MAX_VALUES values;
    `not_json` when its body is not strict JSON (see `parse_json`)."""
    from vouch.net import ssrf

    try:
        body = ssrf.fetch_bytes(
            url,
            timeout=timeout,
            max_bytes=max_bytes,
            max_redirects=max_redirects,
            accept="application/json, application/did+json, application/ld+json",
        )
    except ssrf.TooLargeError:
        return TOO_LARGE
    except (ssrf.SSRFError, ssrf.FetchError):
        return None
    if ssrf._too_many_values(body, MAX_VALUES):
        return TOO_MANY_VALUES
    value = parse_json(body)
    return not_json if value is NOT_JSON else value


def fetch_did_document(did: str, timeout: float = 5) -> Any:
    """The document served for a did:web, fetched with no redirects, as in
    did:web resolution: its JSON value, NOT_JSON when the body is not strict
    JSON, or None when nothing could be fetched. `vouch grade` and the Agent
    Trust Index read every did:web through this, as the web grader does."""
    from vouch.did.web import did_web_to_url

    try:
        url = did_web_to_url(did)
    except ValueError:
        return None
    return _fetch(url, timeout, DID_DOCUMENT_MAX_BYTES, 0, not_json=NOT_JSON)


# A host name the grader looks up: letters, digits, dots and hyphens, ending in
# a top-level name of letters or its punycode (xn--) form. An IP literal never
# matches. The same rule as the web grader's.
_HOST_RE = re.compile(r"[a-z0-9.-]+\.(?:[a-z]{2,}|xn--[a-z0-9-]+)")
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal")
# Each label of a host name: 1 to 63 letters, digits or hyphens, with no
# hyphen at either end.
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# What may be typed: printable ASCII with no spaces, once the spaces around it
# are dropped.
_TYPED_DOMAIN_RE = re.compile(r"[\x21-\x7e]*")


def normalize_domain(raw: Any) -> Optional[str]:
    """The domain to grade from what a person typed, or None.

    Spaces around it, a leading http:// or https://, a path and a port are
    dropped, and it is lowercased. It must be printable ASCII, and what is
    left must be a plain public host name: labels of 1 to 63 letters, digits
    or hyphens with no hyphen at either end, at most 253 characters, no IP
    address, no localhost, .local or .internal name. The web grader reads the
    domain the same way, and test-vectors/grade pins it for both, so
    `vouch grade https://agent.example.com/` and the web form grade the same
    DID.
    """
    read = read_typed(raw)
    return read[0] if read else None


def dropped_note(domain: str) -> str:
    """What the answer says when a port or a path was dropped."""
    return f"graded {domain} (the port and path are not part of this DID)"


def read_typed(raw: Any) -> Optional[Tuple[str, Optional[str]]]:
    """(domain, note) for what a person typed, or None: the domain to grade
    (see `normalize_domain`), and the note to show when a port or a path
    (more than a lone "/") was dropped, else None. The web grader's
    readTyped does the same."""
    if not isinstance(raw, str):
        return None
    typed = raw.strip(" \t\n\r\f\v")
    if not _TYPED_DOMAIN_RE.fullmatch(typed):
        return None
    bare = re.sub(r"^https?://", "", typed.lower())
    host = re.sub(r"/.*$", "", bare)
    domain = re.sub(r":[0-9]+$", "", host)
    if not _is_plain_host(domain):
        return None
    dropped = domain != host or bare not in (host, host + "/")
    return domain, dropped_note(domain) if dropped else None


def _is_plain_host(domain: str) -> bool:
    return (
        len(domain) <= 253
        and _HOST_RE.fullmatch(domain) is not None
        and all(_LABEL_RE.fullmatch(label) for label in domain.split("."))
        and not domain.endswith(_INTERNAL_SUFFIXES)
    )


def inspect_domain(
    domain: str,
    timeout: float = 5,
    *,
    now: Optional[datetime] = None,
    fetch: Optional[Fetcher] = None,
) -> Tuple[Dict[str, Any], List[Any]]:
    """
    Resolve one domain and gather its trust signals (network). Returns the
    signals and the agent cards found, so the Index can look for DIDs a card
    declares. `fetch` replaces the network for every document (tests).
    """
    from vouch.did.web import did_web_to_url

    now = now or datetime.now(timezone.utc)
    # Host names are case-insensitive, so the DID is built from the lowercase
    # host; a percent-escape (a port's %3A) keeps its uppercase form.
    domain = re.sub(r"%[0-9a-f]{2}", lambda m: m.group(0).upper(), domain.lower())
    did = f"did:web:{domain}"
    if fetch is None:

        def doc_fetch(url: str) -> Any:
            # No redirects, as in did:web resolution.
            return _fetch(url, timeout, DID_DOCUMENT_MAX_BYTES, 0, not_json=NOT_JSON)

        def list_fetch(url: str) -> Any:
            return _fetch(url, timeout, STATUS_LIST_MAX_BYTES, MAX_REDIRECTS)

        def card_fetch(url: str) -> Any:
            return _fetch(url, timeout, CARD_MAX_BYTES, MAX_REDIRECTS)

    else:
        doc_fetch = list_fetch = card_fetch = fetch

    document = doc_fetch(did_web_to_url(did))
    cards = [card_fetch(f"https://{domain}{path}") for path in CARD_PATHS]
    return did_signals(did, document, cards, list_fetch, now), cards


def resolve_signals(
    domain: str,
    timeout: float = 5,
    *,
    now: Optional[datetime] = None,
    fetch: Optional[Fetcher] = None,
) -> Dict[str, Any]:
    """
    Resolve one domain and gather trust signals (network). Mirrors the Index's
    per-domain resolution: did:web identity, key type, post-quantum readiness,
    a revocation status list, and agent-card identity, each with its reason.
    """
    return inspect_domain(domain, timeout, now=now, fetch=fetch)[0]


def grade_domain(
    domain: str,
    timeout: float = 5,
    *,
    now: Optional[datetime] = None,
    fetch: Optional[Fetcher] = None,
) -> GradeReport:
    """Resolve a domain live and grade it."""
    return grade_signals(resolve_signals(domain, timeout, now=now, fetch=fetch), domain=domain)


def badge_svg(report: GradeReport, label: str = "agent trust") -> str:
    """A shields-style SVG badge showing the grade. Embed it in a README or page."""
    grade = report.grade
    color = GRADE_COLORS.get(grade, "#9ca3af")
    value = f"{grade} ({report.score})"
    # Rough width estimates so the two halves fit their text.
    label_w = 7 * len(label) + 16
    value_w = 7 * len(value) + 16
    total = label_w + value_w
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{label}: {value}">'
        f'<rect width="{total}" height="20" rx="3" fill="#555"/>'
        f'<rect x="{label_w}" width="{value_w}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{label_w}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{label_w / 2:.0f}" y="14" text-anchor="middle">{label}</text>'
        f'<text x="{label_w + value_w / 2:.0f}" y="14" text-anchor="middle">{value}</text>'
        f"</g></svg>"
    )
