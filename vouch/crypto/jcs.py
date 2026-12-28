"""
JSON Canonicalization Scheme (JCS), RFC 8785.

Produces a deterministic, byte-identical canonical form of any JSON value across
languages and runtimes. Required by the Data Integrity `eddsa-jcs-2022`
cryptosuite for Vouch Credentials (Specification §7.1).

The canonical form is written by the Rust core (``vouch._core``), the same
code every Vouch Protocol SDK uses, so every language signs the same bytes:

- object members are sorted by the UTF-16 code units of their names;
- text is written as UTF-8 with only the escapes RFC 8785 allows;
- numbers are written as ECMAScript writes them (``1e-7``, ``1e+21``); whole
  numbers inside the 64-bit range are written exactly, and larger ones as
  the nearest double, as every other language reads them (a signed document
  holds only whole numbers inside that range: see
  :func:`vouch.crypto.data_integrity.build_proof`);
- NaN and Infinity are refused, and so is an object key that is not text.

Parity against the official RFC 8785 section 3.2 test vectors is enforced in
tests/test_jcs.py and by the shared vectors in test-vectors/jcs.
"""

from __future__ import annotations

from typing import Any

from vouch._corecall import canonical_text


def canonicalize(value: Any) -> bytes:
    """Return the canonical JCS UTF-8 byte representation of `value`.

    Raises:
      TypeError: a value or object key has no JSON form.
      ValueError: a number is NaN, infinite, or too large to write.
    """
    return canonical_text(value).encode("utf-8")


def canonicalize_str(value: Any) -> str:
    """Return the canonical JCS string representation of `value` (no encoding)."""
    return canonical_text(value)
