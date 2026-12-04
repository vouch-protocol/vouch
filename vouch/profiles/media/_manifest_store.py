# vouch/profiles/media/_manifest_store.py
"""Read and check the claim signer's certificate in a C2PA manifest store.

The c2pa reader checks a manifest's signature but does not hand back the
certificate it checked it with. A Vouch Protocol identity is tied to that
certificate, so a verifier has to find it in the manifest store itself, and
has to be sure it is the certificate whose key made the signature.

A manifest store is a JUMBF box tree. Each box starts with a 4-byte size and
a 4-byte type. A superbox (type ``jumb``) holds a description box (``jumd``)
with a 16-byte type UUID and a label, then its content boxes. The store is
labelled ``c2pa``; each manifest in it is labelled with its URN; each manifest
holds a claim superbox (``c2pa.claim`` or ``c2pa.claim.v2``) and a superbox
labelled ``c2pa.signature`` whose ``cbor`` box is a COSE_Sign1 signature over
the claim. The signing certificate chain sits in the signed (protected) COSE
header under label 33 (``x5chain``), leaf certificate first.

:func:`claim_signer_certificate` checks the box types, refuses header labels
other readers could read a different chain from, and checks the COSE
signature over the claim with the leaf certificate's key before handing the
leaf back. :func:`extract_manifest_store` finds the store embedded in a PNG,
JPEG or RIFF (WAV, WebP) file.

Everything here is strict: anything unexpected raises ``ValueError`` and the
caller treats the certificate as unknown.
"""

import struct
from typing import Any, Dict, List, Optional, Tuple

_JUMB = b"jumb"
_JUMD = b"jumd"
_CBOR = b"cbor"
_STORE_LABEL = "c2pa"
_SIGNATURE_LABEL = "c2pa.signature"
_CLAIM_LABELS = ("c2pa.claim", "c2pa.claim.v2")
_COSE_SIGN1_TAG = 18
_X5CHAIN = 33
_COSE_ALG = 1
_MAX_CBOR_DEPTH = 16

# JUMBF type UUIDs: a four-character code followed by this fixed tail.
_UUID_TAIL = bytes.fromhex("00110010800000aa00389b71")
_STORE_UUID = b"c2pa" + _UUID_TAIL
_MANIFEST_UUID = b"c2ma" + _UUID_TAIL
_CLAIM_UUID = b"c2cl" + _UUID_TAIL
_SIGNATURE_UUID = b"c2cs" + _UUID_TAIL

# Text labels C2PA itself puts in the unsigned (unprotected) COSE header:
# padding, time-stamp tokens and certificate status. Nothing else with a text
# label is accepted, and the certificate chain never comes from there.
_UNPROTECTED_TEXT_LABELS = ("pad", "pad2", "sigTst", "sigTst2", "rVals")

Box = Tuple[bytes, int, int]


def claim_signer_certificate(store: bytes, manifest_label: str) -> bytes:
    """The DER leaf certificate that signed the manifest ``manifest_label``.

    The leaf is returned only when its key made the manifest's COSE signature
    over the manifest's claim, with the algorithm the signed header names.

    Args:
        store: The manifest store bytes (JUMBF).
        manifest_label: The label of the manifest, for example the active
            manifest's ``urn:c2pa:...`` label.

    Returns:
        The leaf certificate, DER encoded, exactly as it sits in the signature.

    Raises:
        ValueError: the store is malformed, a box has the wrong type, the
            manifest is missing or appears more than once, its signature
            headers carry an unexpected label, they do not carry exactly one
            certificate chain in the signed header, the algorithm is not
            supported, or the signature does not check out with the leaf.
    """
    top = _boxes(store, 0, len(store))
    if len(top) != 1 or top[0][0] != _JUMB:
        raise ValueError("the manifest store is not a single JUMBF superbox")
    if _description(store, top[0]) != (_STORE_UUID, _STORE_LABEL):
        raise ValueError("the manifest store is not a c2pa manifest store")
    _label, manifests = _superbox(store, top[0])
    found = [box for box in manifests if _label_of(store, box) == manifest_label]
    if len(found) != 1:
        raise ValueError("the manifest is not in the store exactly once")
    if _description(store, found[0])[0] != _MANIFEST_UUID:
        raise ValueError("the manifest is not a standard C2PA manifest")
    _label, parts = _superbox(store, found[0])
    claim = _only_cbor_content(store, parts, _CLAIM_LABELS, _CLAIM_UUID, "claim")
    signature = _only_cbor_content(store, parts, (_SIGNATURE_LABEL,), _SIGNATURE_UUID, "signature")
    return _verified_leaf(cbor_decode(signature), claim)


def _only_cbor_content(
    store: bytes, parts: List[Box], labels: Tuple[str, ...], uuid: bytes, what: str
) -> bytes:
    """The payload of the single ``cbor`` box inside the one superbox of the
    manifest labelled with one of ``labels``, which must have type ``uuid``."""
    boxes = [box for box in parts if _label_of(store, box) in labels]
    if len(boxes) != 1:
        raise ValueError(f"the manifest does not have exactly one {what}")
    if _description(store, boxes[0])[0] != uuid:
        raise ValueError(f"the manifest {what} box has the wrong type")
    _label, content = _superbox(store, boxes[0])
    cbor_boxes = [box for box in content if box[0] == _CBOR]
    if len(cbor_boxes) != 1 or len(content) != 1:
        raise ValueError(f"the manifest {what} is not a single CBOR box")
    _kind, start, end = cbor_boxes[0]
    return store[start:end]


def _boxes(buf: bytes, start: int, end: int) -> List[Box]:
    """The boxes laid end to end in ``buf[start:end]``, as (type, start, end)
    of each box's payload."""
    out: List[Box] = []
    pos = start
    while pos < end:
        if end - pos < 8:
            raise ValueError("a JUMBF box is truncated")
        size, kind = struct.unpack(">I4s", buf[pos : pos + 8])
        header = 8
        if size == 1:
            if end - pos < 16:
                raise ValueError("a JUMBF box is truncated")
            size = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header or size > end - pos:
            raise ValueError("a JUMBF box has a bad size")
        out.append((kind, pos + header, pos + size))
        pos += size
    return out


def _description(buf: bytes, box: Box) -> Tuple[bytes, Optional[str]]:
    """The type UUID and label of a ``jumb`` superbox."""
    kind, start, end = box
    if kind != _JUMB:
        raise ValueError("expected a JUMBF superbox")
    children = _boxes(buf, start, end)
    if not children or children[0][0] != _JUMD:
        raise ValueError("a JUMBF superbox has no description box")
    _kind, d_start, d_end = children[0]
    description = buf[d_start:d_end]
    # 16-byte type UUID, one toggles byte, then the label when bit 1 is set.
    if len(description) < 17:
        raise ValueError("a JUMBF description box is truncated")
    label: Optional[str] = None
    if description[16] & 0x02:
        nul = description.find(b"\x00", 17)
        if nul < 0:
            raise ValueError("a JUMBF label is not terminated")
        label = description[17:nul].decode("utf-8")
    return description[:16], label


def _superbox(buf: bytes, box: Box) -> Tuple[Optional[str], List[Box]]:
    """The label of a ``jumb`` superbox and its content boxes."""
    _uuid, label = _description(buf, box)
    return label, _boxes(buf, box[1], box[2])[1:]


def _label_of(buf: bytes, box: Box) -> Optional[str]:
    if box[0] != _JUMB:
        return None
    return _description(buf, box)[1]


def _verified_leaf(cose: Any, claim: bytes) -> bytes:
    """The leaf certificate of a COSE_Sign1 signature over ``claim``, once the
    signature checks out with that certificate's key."""
    if isinstance(cose, CborTag):
        if cose.tag != _COSE_SIGN1_TAG:
            raise ValueError("the manifest signature is not a COSE_Sign1 signature")
        cose = cose.value
    if not isinstance(cose, list) or len(cose) != 4:
        raise ValueError("the manifest signature is not a COSE_Sign1 signature")
    protected_raw, unprotected, payload, signature = cose
    if not isinstance(protected_raw, bytes) or not isinstance(unprotected, dict):
        raise ValueError("the manifest signature headers are malformed")
    if payload is not None:
        raise ValueError("the manifest signature does not have a detached payload")
    if not isinstance(signature, bytes) or not signature:
        raise ValueError("the manifest signature is malformed")
    protected = cbor_decode(protected_raw) if protected_raw else {}
    if not isinstance(protected, dict):
        raise ValueError("the manifest signature headers are malformed")
    for key in protected:
        if isinstance(key, bool) or not isinstance(key, int):
            raise ValueError(
                "the manifest signature's signed header has a label that is not a number"
            )
    for key in unprotected:
        if key == _X5CHAIN or key == "x5chain":
            raise ValueError(
                "the manifest signature carries a certificate chain outside its signed header"
            )
        if isinstance(key, bool) or not (isinstance(key, int) or key in _UNPROTECTED_TEXT_LABELS):
            raise ValueError("the manifest signature's unsigned header has an unexpected label")
    leaf = _leaf_of(protected.get(_X5CHAIN))
    alg = protected.get(_COSE_ALG)
    if isinstance(alg, bool) or not isinstance(alg, int):
        raise ValueError("the manifest signature does not name its algorithm")
    to_be_signed = _cbor_encode(["Signature1", protected_raw, b"", claim])
    _check_signature(leaf, alg, signature, to_be_signed)
    return leaf


def _leaf_of(chain: Any) -> bytes:
    if isinstance(chain, bytes) and chain:
        return chain
    if (
        isinstance(chain, list)
        and chain
        and all(isinstance(cert, bytes) and cert for cert in chain)
    ):
        return chain[0]
    raise ValueError("the manifest signature has no certificate chain in its signed header")


# COSE algorithm number -> (key kind, hash name, curve name, raw signature size).
_ALGORITHMS: Dict[int, Tuple[str, Optional[str], Optional[str], int]] = {
    -8: ("ed25519", None, None, 64),  # EdDSA (C2PA allows Ed25519 only)
    -7: ("ecdsa", "sha256", "secp256r1", 64),  # ES256
    -35: ("ecdsa", "sha384", "secp384r1", 96),  # ES384
    -36: ("ecdsa", "sha512", "secp521r1", 132),  # ES512
    -37: ("rsa-pss", "sha256", None, 0),  # PS256
    -38: ("rsa-pss", "sha384", None, 0),  # PS384
    -39: ("rsa-pss", "sha512", None, 0),  # PS512
}


def _check_signature(leaf_der: bytes, alg: int, signature: bytes, data: bytes) -> None:
    """Check ``signature`` over ``data`` with the key in ``leaf_der``.

    Raises:
        ValueError: the algorithm is not supported, the key does not fit it,
            or the signature does not check out.
    """
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    spec = _ALGORITHMS.get(alg)
    if spec is None:
        raise ValueError("the manifest signature uses an algorithm this verifier does not support")
    kind, hash_name, curve_name, size = spec
    try:
        public_key = x509.load_der_x509_certificate(leaf_der).public_key()
    except Exception as e:  # noqa: BLE001 - any parse failure means an unknown signer
        raise ValueError("the signing certificate could not be read") from e
    digest = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
    try:
        if kind == "ed25519":
            if not isinstance(public_key, Ed25519PublicKey) or len(signature) != size:
                raise ValueError("the signing certificate's key does not fit the algorithm")
            public_key.verify(signature, data)
        elif kind == "ecdsa":
            if (
                not isinstance(public_key, ec.EllipticCurvePublicKey)
                or public_key.curve.name != curve_name
                or len(signature) != size
            ):
                raise ValueError("the signing certificate's key does not fit the algorithm")
            half = size // 2
            der = encode_dss_signature(
                int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big")
            )
            public_key.verify(der, data, ec.ECDSA(digest[str(hash_name)]()))
        else:
            if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
                raise ValueError("the signing certificate's key does not fit the algorithm")
            algorithm = digest[str(hash_name)]()
            public_key.verify(
                signature,
                data,
                padding.PSS(mgf=padding.MGF1(algorithm), salt_length=algorithm.digest_size),
                algorithm,
            )
    except InvalidSignature as e:
        raise ValueError(
            "the manifest signature does not check out with the certificate it carries"
        ) from e


def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * width):
            return bytes([major << 5 | info]) + value.to_bytes(width, "big")
    raise ValueError("a CBOR length is too large")


def _cbor_encode(value: Any) -> bytes:
    """Encode text, bytes and arrays of them (enough for a COSE Sig_structure)."""
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(_cbor_encode(item) for item in value)
    raise ValueError("this CBOR encoder only handles text, bytes and arrays")


# -----------------------------------------------------------------------------
# Finding the store in a file
# -----------------------------------------------------------------------------

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def extract_manifest_store(data: bytes, mime_type: str) -> Optional[bytes]:
    """The C2PA manifest store embedded in a PNG, JPEG, WAV or WebP file.

    Args:
        data: The file's bytes.
        mime_type: Its media type.

    Returns:
        The store bytes, or None when this module does not read that file type.

    Raises:
        ValueError: the file is malformed, has no store, or has more than one.
    """
    if mime_type == "image/png":
        return _png_store(data)
    if mime_type == "image/jpeg":
        return _jpeg_store(data)
    if mime_type in ("audio/wav", "audio/wave", "audio/x-wav", "audio/vnd.wave", "image/webp"):
        return _riff_store(data)
    return None


def _one_store(found: List[bytes]) -> bytes:
    if not found:
        raise ValueError("the file has no embedded C2PA manifest store")
    if len(found) > 1:
        raise ValueError("the file has more than one C2PA manifest store")
    return found[0]


def _png_store(data: bytes) -> bytes:
    if not data.startswith(_PNG_SIGNATURE):
        raise ValueError("the file is not a PNG image")
    pos, found = len(_PNG_SIGNATURE), []
    while pos < len(data):
        if len(data) - pos < 12:
            raise ValueError("a PNG chunk is truncated")
        length, kind = struct.unpack(">I4s", data[pos : pos + 8])
        if length > len(data) - pos - 12:
            raise ValueError("a PNG chunk is truncated")
        if kind == b"caBX":
            found.append(data[pos + 8 : pos + 8 + length])
        pos += 12 + length
        if kind == b"IEND":
            break
    return _one_store(found)


def _riff_store(data: bytes) -> bytes:
    if len(data) < 12 or data[:4] != b"RIFF":
        raise ValueError("the file is not a RIFF file")
    end = min(len(data), 8 + struct.unpack("<I", data[4:8])[0])
    pos, found = 12, []
    while pos < end:
        if end - pos < 8:
            raise ValueError("a RIFF chunk is truncated")
        kind, length = struct.unpack("<4sI", data[pos : pos + 8])
        if length > end - pos - 8:
            raise ValueError("a RIFF chunk is truncated")
        if kind == b"C2PA":
            found.append(data[pos + 8 : pos + 8 + length])
        pos += 8 + length + (length & 1)
    return _one_store(found)


def _jpeg_store(data: bytes) -> bytes:
    """Reassemble the JUMBF store from a JPEG's APP11 segments.

    Each APP11 segment carries "JP", a 2-byte box instance number, a 4-byte
    packet sequence number (from 1), then the box. Continuation packets repeat
    the box header, which is dropped when the packets are joined.
    """
    if not data.startswith(b"\xff\xd8"):
        raise ValueError("the file is not a JPEG image")
    pos = 2
    packets: Dict[bytes, List[Tuple[int, bytes]]] = {}
    while pos < len(data):
        if data[pos] != 0xFF:
            raise ValueError("a JPEG marker is malformed")
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            raise ValueError("a JPEG marker is truncated")
        marker = data[pos]
        pos += 1
        if marker in (0xD9, 0xDA):  # end of image, start of scan
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if len(data) - pos < 2:
            raise ValueError("a JPEG segment is truncated")
        length = struct.unpack(">H", data[pos : pos + 2])[0]
        if length < 2 or length > len(data) - pos:
            raise ValueError("a JPEG segment is truncated")
        segment = data[pos + 2 : pos + length]
        pos += length
        if marker == 0xEB and len(segment) >= 8 and segment[:2] == b"JP":
            instance = segment[2:4]
            sequence = struct.unpack(">I", segment[4:8])[0]
            packets.setdefault(instance, []).append((sequence, segment[8:]))
    found = []
    for parts in packets.values():
        first = parts[0][1]
        if len(first) < 40 or first[4:8] != _JUMB or first[12:16] != _JUMD:
            continue
        if first[16:32] != _STORE_UUID:
            continue
        if [sequence for sequence, _ in parts] != list(range(1, len(parts) + 1)):
            raise ValueError("the JPEG C2PA segments are out of order")
        size = struct.unpack(">I", first[:4])[0]
        joined = bytearray(first)
        for _sequence, part in parts[1:]:
            if part[:8] != first[:8]:
                raise ValueError("a JPEG C2PA segment does not continue the store")
            joined += part[8:]
        if len(joined) != size:
            raise ValueError("the JPEG C2PA segments do not add up to the store")
        found.append(bytes(joined))
    return _one_store(found)


class CborTag:
    """A CBOR tagged value."""

    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value: Any) -> None:
        self.tag = tag
        self.value = value


def cbor_decode(data: bytes) -> Any:
    """Decode one CBOR item that fills ``data`` exactly.

    Only definite lengths are accepted. Map keys must be integers, text or
    bytes, and may not repeat.

    Raises:
        ValueError: the bytes are not one well-formed CBOR item.
    """
    value, pos = _cbor_item(data, 0, 0)
    if pos != len(data):
        raise ValueError("CBOR data has trailing bytes")
    return value


def _cbor_item(data: bytes, pos: int, depth: int) -> Tuple[Any, int]:
    if depth > _MAX_CBOR_DEPTH:
        raise ValueError("CBOR data is nested too deeply")
    if pos >= len(data):
        raise ValueError("CBOR data is truncated")
    initial = data[pos]
    pos += 1
    major, info = initial >> 5, initial & 0x1F
    if major == 7:
        return _cbor_simple(data, pos, info)
    if info < 24:
        arg = info
    elif info <= 27:
        width = 1 << (info - 24)
        if len(data) - pos < width:
            raise ValueError("CBOR data is truncated")
        arg = int.from_bytes(data[pos : pos + width], "big")
        pos += width
    else:
        raise ValueError("CBOR indefinite or reserved lengths are not accepted")
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if arg > len(data) - pos:
            raise ValueError("CBOR data is truncated")
        raw = data[pos : pos + arg]
        return (raw if major == 2 else raw.decode("utf-8")), pos + arg
    if major == 4:
        if arg > len(data) - pos:
            raise ValueError("CBOR data is truncated")
        items: List[Any] = []
        for _ in range(arg):
            item, pos = _cbor_item(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        if arg * 2 > len(data) - pos:
            raise ValueError("CBOR data is truncated")
        out: Dict[Any, Any] = {}
        for _ in range(arg):
            key, pos = _cbor_item(data, pos, depth + 1)
            if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
                raise ValueError("a CBOR map key is not an integer, text or bytes")
            if key in out:
                raise ValueError("a CBOR map key repeats")
            out[key], pos = _cbor_item(data, pos, depth + 1)
        return out, pos
    value, pos = _cbor_item(data, pos, depth + 1)
    return CborTag(arg, value), pos


def _cbor_simple(data: bytes, pos: int, info: int) -> Tuple[Any, int]:
    if info == 20:
        return False, pos
    if info == 21:
        return True, pos
    if info in (22, 23):
        return None, pos
    formats = {25: ">e", 26: ">f", 27: ">d"}
    if info in formats:
        width = struct.calcsize(formats[info])
        if len(data) - pos < width:
            raise ValueError("CBOR data is truncated")
        return struct.unpack(formats[info], data[pos : pos + width])[0], pos + width
    raise ValueError("a CBOR simple value is not accepted")
