"""The core's proof and key rules (``proof_rules``), for vouch.crypto.

The signing input, the proof shape, the proofValue encodings, the strict
Ed25519 rules, Multikey decoding and every proof verification run in the Rust
core. This module sends one request and turns a refusal into the Python
error the API has always raised: ``WeakKeyError`` for a key or signature the
strict Ed25519 rules refuse, ``ValueError`` for anything else.
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple

from vouch import _corecall


def b64(raw: Any) -> str:
    """Bytes (any bytes-like value) as standard base64 text, the form the core
    reads bytes in. A number or text is not bytes: TypeError."""
    if isinstance(raw, (int, str)) or raw is None:
        raise TypeError(f"expected bytes, not {type(raw).__name__}")
    return base64.b64encode(bytes(raw)).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


# The rules that only read and compare text (a key, a DID document, base58).
# Only these may see a lone surrogate written as another character: a signing
# input or a proof check over a document with one has no UTF-8 form and is
# refused, so two different documents never share a signing input.
_READING_OPS = frozenset(
    {
        "base58Decode",
        "multikeyDecode",
        "keyFrom",
        "documentKey",
        "methodKey",
        "documentPublishes",
        "decodeProofValue",
        "secretMultikeyDecode",
    }
)

# Lone surrogates go over as private-use characters of plane 16, one for each
# surrogate (2,048 of them), in the first block of 2,048 the request does not
# already use, so two texts are equal after the change exactly when they
# were before.
_SURROGATES = 0x800
_PLANE16 = 0x100000


def _stand_ins(value: Any) -> Tuple[Any, Optional[int]]:
    """``value`` with every lone surrogate (text with no UTF-8 form, so no
    form the core can read) written as a private-use character the request
    does not otherwise use, and the base of that block; ``(value, None)``
    when there is no lone surrogate. Every rule refuses both characters
    alike, and text compares equal exactly as it did."""
    texts: List[str] = []

    def collect(v: Any) -> None:
        if isinstance(v, str):
            if not v.isascii():
                texts.append(v)
        elif isinstance(v, dict):
            for k, x in v.items():
                collect(k)
                collect(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                collect(x)

    try:
        collect(value)
    except RecursionError:
        return value, None
    joined = "".join(texts)
    if not any("\ud800" <= c <= "\udfff" for c in joined):
        return value, None
    used = {(ord(c) - _PLANE16) // _SURROGATES for c in joined if ord(c) >= _PLANE16}
    free = [b for b in range(0x10000 // _SURROGATES) if b not in used]
    if not free:
        raise ValueError("the text is not valid Unicode")
    base = _PLANE16 + free[0] * _SURROGATES

    def fix(v: Any) -> Any:
        if isinstance(v, str):
            if v.isascii():
                return v
            return "".join(
                chr(base + ord(c) - 0xD800) if "\ud800" <= c <= "\udfff" else c for c in v
            )
        if isinstance(v, dict):
            return {fix(k): fix(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [fix(x) for x in v]
        return v

    return fix(value), base


def _restore(text: str, base: int, quoted_too: bool = True) -> str:
    """Text from the core with each stand-in back as the surrogate it stood
    for: as written, and in a refusal also as quoted (``\\U0010xxxx`` for
    ``\\udxxx``)."""
    import re

    def back(code: int) -> str:
        return chr(0xD800 + code - base)

    out = "".join(back(ord(c)) if base <= ord(c) < base + _SURROGATES else c for c in text)
    if not quoted_too:
        return out

    def quoted(m: "re.Match[str]") -> str:
        code = int(m.group(1), 16)
        if base <= code < base + _SURROGATES:
            return "\\u%04x" % (0xD800 + code - base)
        return m.group(0)

    return re.sub(r"(?<!\\)\\U([0-9a-f]{8})", quoted, out)


# How the core's strict Ed25519 rules start a refusal of a key or signature
# (vouch_core::proof_json): "Ed25519 public key is a small-order point", say.
_WEAK = ("Ed25519 public key ", "Ed25519 signature ")


def proof_rules(op: str, **request: Any) -> Dict[str, Any]:
    """Run one proof rule in the core.

    Raises:
      WeakKeyError: the strict Ed25519 rules refuse a key or signature.
      ValueError: any other refusal, with the reference's text.
      TypeError: the request has no JSON form.
    """
    request = dict(request, op=op)
    # A whole number outside the 64-bit range gets the core's refusal here,
    # whatever its size: Python will not write one of thousands of digits. A
    # document about to be signed may not hold a float that is such a whole
    # number either, as in JavaScript and Go: RFC 8785 writes it with every
    # digit. A record that already holds one keeps verifying.
    _corecall.check_whole_numbers(request, floats=op == "prepare")
    base = None
    if op in _READING_OPS:
        request, base = _stand_ins(request)
    try:
        answer = _corecall.call_secret("proof_rules", request)
    except _corecall.CoreError as exc:
        text = str(exc)
        if base is not None:
            # The core saw a stand-in where the caller wrote a lone
            # surrogate: quote the character the caller wrote.
            text = _restore(text, base)
        if text.startswith(_WEAK):
            from vouch.crypto.ed25519_check import WeakKeyError

            raise WeakKeyError(text) from None
        message = text
        if message.startswith("json: "):
            # The document has no canonical form (the reference's JCS says so).
            message = "JCS: " + message
        raise ValueError(message) from None
    if base is not None:
        answer = _restored(answer, base)
    return answer


def _restored(value: Any, base: int) -> Any:
    """An answer with every text in it restored (see :func:`_restore`)."""
    if isinstance(value, str):
        return _restore(value, base, quoted_too=False)
    if isinstance(value, dict):
        return {_restored(k, base): _restored(x, base) for k, x in value.items()}
    if isinstance(value, list):
        return [_restored(x, base) for x in value]
    return value
