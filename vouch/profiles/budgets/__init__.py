"""
Budget-validator credential and a reference payment verifier (Specification §15).

A budget credential binds an agent to spending limits: per transaction, per day,
per month, and per counterparty. The reference verifier enforces those limits
against a running total, and can check that an external signed payment mandate
(for example an AP2-style mandate, or an x402 payment requirement) stays within
the agent's budget before any money moves.

The day's and the month's total belong to the issuer, the agent, the currency
and the scopes, not to one credential, so a renewed budget carries them on. They
are kept in a limit store (:mod:`vouch.limit_store`). By default that is one
memory store for the whole process. Give the verifier a ``FileLimitStore``, or
a store of your own, to keep them across a restart or between processes.

This is the open primitive plus a reference verifier. The hosted
spend-authorization gateway, metering, and billing are out of scope here.
"""

from __future__ import annotations

import base64
import hashlib
import re
import stringprep
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from decimal import Context, Decimal, Inexact, InvalidOperation, Overflow
from typing import Any, Dict, List, Optional, Tuple

from vouch import limit_store, timefmt
from vouch.crypto import data_integrity, jcs
from vouch.crypto.record_proofs import (
    POST_QUANTUM_REASONS,
    check_rule,
    sign_record,
    signature_problem,
    signer_keys,
)
from vouch._lifetime import check_valid_seconds

CONTEXT = "https://vouch-protocol.com/budget/v1"
VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
BUDGET_CREDENTIAL_TYPE = "VouchBudgetCredential"

DEFAULT_SCOPE = "payments"
"""The scope ``build_budget_credential`` grants when none is given, and the
scope a payment check asks for when the caller names none."""


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


def build_budget_credential(
    signer: Any,
    *,
    subject_did: str,
    currency: str,
    per_transaction: Optional[float] = None,
    daily: Optional[float] = None,
    monthly: Optional[float] = None,
    per_counterparty: Optional[Dict[str, float]] = None,
    scope: Optional[List[str]] = None,
    valid_seconds: int = 86400,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed budget credential delegating spending limits to an agent.

    The issuer (signer) is the principal granting the budget; subject_did is the
    agent the budget applies to. All limits are optional; only the ones present
    are enforced. Amounts are in the given currency's minor or major units, the
    verifier just compares numbers, so be consistent. Every amount must be a
    finite number above zero; anything else is refused here. A whole number too
    long for a JSON number is written as text, so it is signed digit for digit.

    A cap in ``per_counterparty`` limits that counterparty only. Anyone it does
    not name can be paid up to the other limits, so set a ``daily`` limit too.
    The caps count for the life of this one credential. The day's and the
    month's total carry on when the budget is renewed.

    ``scope`` lists what the budget may be spent on (default ``["payments"]``).
    Every payment check names the scope it needs, and a scope the credential
    does not list is refused.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    check_valid_seconds(valid_seconds)
    if not isinstance(currency, str) or not currency:
        raise ValueError("a budget credential needs a currency")
    for label, value in (
        ("per_transaction", per_transaction),
        ("daily", daily),
        ("monthly", monthly),
    ):
        if value is not None:
            _amount(value, label)
    for cp, value in (per_counterparty or {}).items():
        _amount(value, f"per_counterparty[{cp}]")
    if isinstance(scope, str):
        raise ValueError("scope must be a list of strings, not a string")
    granted = list(scope) if scope else [DEFAULT_SCOPE]
    if not all(isinstance(item, str) and item for item in granted):
        raise ValueError("scope must be a list of non-empty strings")
    now = datetime.now(timezone.utc)
    budget: Dict[str, Any] = {"currency": currency}
    if per_transaction is not None:
        budget["perTransaction"] = _for_signing(per_transaction)
    if daily is not None:
        budget["daily"] = _for_signing(daily)
    if monthly is not None:
        budget["monthly"] = _for_signing(monthly)
    if per_counterparty:
        budget["perCounterparty"] = {
            name: _for_signing(cap) for name, cap in per_counterparty.items()
        }

    credential = {
        "@context": [VC_CONTEXT_V2, CONTEXT],
        "type": ["VerifiableCredential", BUDGET_CREDENTIAL_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(now),
        "validUntil": _iso(now + timedelta(seconds=valid_seconds)),
        "credentialSubject": {
            "id": subject_did,
            "budget": budget,
            "scope": granted,
        },
    }
    return sign_record(signer, credential, post_quantum=post_quantum)


_MAX_AMOUNT = Decimal(10) ** 30

_MAX_DIGITS = 64
"""The most significant digits an amount may carry (a string amount is at most 64 characters)."""

_MAX_PLACES = 30
"""The most decimal places an amount may carry, after trailing zeros are dropped."""

_TALLY = Context(prec=80, traps=[Inexact, InvalidOperation, Overflow])
"""The context running tallies are added in. Amounts are below 10**30 with at most
30 decimal places, so a sum is exact with 80 digits until a tally passes 10**50;
past that the addition raises instead of rounding."""

_AMOUNT_TEXT = re.compile(r"[0-9]+(?:\.[0-9]*)?|\.[0-9]+")
"""An amount written as text: the digits 0 to 9 and at most one point, so every
reader sees the same number."""


def _amount(value: Any, name: str = "amount") -> Decimal:
    """Parse an amount into an exact Decimal. Finite, above zero, not a bool.

    Floats go through their shortest repr, so 0.1 is 0.1 and binary rounding
    cannot leak into the tally. Text holds the digits 0 to 9 and at most one
    point, such as "40.25". An amount must be below 10**30, carry at most
    64 significant digits and at most 30 decimal places (trailing zeros do not
    count), so a running tally stays exact (see ``_TALLY``). Raises ValueError
    on anything else.
    """
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number, not a bool")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, (int, float)):
        try:
            d = Decimal(repr(value)) if isinstance(value, float) else Decimal(value)
        except (InvalidOperation, ValueError, OverflowError):
            raise ValueError(f"{name} is not a number")
    elif isinstance(value, str):
        text = value.strip(" \t\r\n")
        if len(text) > 64 or not _AMOUNT_TEXT.fullmatch(text):
            raise ValueError(f"{name} is not a number")
        try:
            d = Decimal(text)
        except (InvalidOperation, ValueError):
            raise ValueError(f"{name} is not a number")
    else:
        raise ValueError(f"{name} must be a number")
    if not d.is_finite():
        raise ValueError(f"{name} must be finite")
    if d <= 0:
        raise ValueError(f"{name} must be above zero")
    if d >= _MAX_AMOUNT or len(d.as_tuple().digits) > _MAX_DIGITS:
        raise ValueError(f"{name} is out of range")
    if _decimal_places(d) > _MAX_PLACES:
        raise ValueError(f"{name} is out of range")
    return d


def _signed_amount(value: Any, name: str = "amount") -> Decimal:
    """:func:`_amount` for a value inside a signed record. A number is read as the
    text that was signed: JSON writes whole numbers past 64 bits as the nearest
    double, so those are read as that double."""
    amount = _amount(value, name)
    if isinstance(value, int) and not _fits_json(value):
        return _amount(Decimal(jcs.canonicalize_str(value)), name)
    return amount


def _fits_json(value: int) -> bool:
    """True when a JSON number holds this whole number digit for digit. A
    whole number outside the 64-bit range has no exact JSON reading, so the
    core refuses to sign it as a number (see vouch._corecall)."""
    if not -(2**63) <= value < 2**64:
        return False
    try:
        return Decimal(jcs.canonicalize_str(value)) == value
    except (ArithmeticError, TypeError, ValueError):
        return False


def _for_signing(value: Any) -> Any:
    """``value``, or its digits as text when a JSON number would not hold them all."""
    if isinstance(value, int) and not _fits_json(value):
        return str(value)
    return value


def _decimal_places(d: Decimal) -> int:
    """How many decimal places ``d`` needs once its trailing zeros are dropped."""
    _, digits, exponent = d.as_tuple()
    if not isinstance(exponent, int):
        return 0
    zeros = 0
    for digit in reversed(digits):
        if digit:
            break
        zeros += 1
    return max(0, -(exponent + zeros))


def _tally_add(total: Decimal, amount: Decimal) -> Decimal:
    """Add to a running tally exactly, or raise ValueError when it cannot be exact."""
    try:
        return _TALLY.add(total, amount)
    except (Inexact, InvalidOperation, Overflow) as exc:
        raise ValueError("the running tally is out of range") from exc


# Default_Ignorable_Code_Point ranges (Unicode DerivedCoreProperties) that are
# not in category Cf: fillers, variation selectors and reserved ignorables.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)

# Control, format, surrogate, and line and paragraph separator characters.
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

# Characters that show as empty space but are neither whitespace nor default
# ignorable: the Braille blank, the Hangul fillers, the Khitan small script
# filler and the musical null notehead.
_BLANK_LOOKALIKES = frozenset({0x2800, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x16FE4, 0x1D159})

_MAX_PAYEE_LENGTH = 1024
"""The longest counterparty name accepted, in characters, checked before normalising."""

# The full stops IDNA treats as label separators, after NFKC (which already
# maps U+FF0E to "." and U+FF61 to U+3002).
_IDEOGRAPHIC_STOPS = re.compile("[\u3002\uff0e\uff61]")


def _refused_char(ch: str) -> bool:
    """True for a character a counterparty name may not contain.

    Format and control characters, other default-ignorable code points, the
    characters IDNA 2003 maps to nothing (stringprep table B.1), what nameprep
    prohibits (stringprep tables C.1.2 to C.9), and characters that show as
    empty space without being whitespace (``_BLANK_LOOKALIKES``: U+2800,
    U+115F, U+1160, U+3164, U+FFA0, U+16FE4, U+1D159). Each one either renders
    as nothing or does not belong in a name, so it could make two names that
    look the same compare as different.
    """
    code = ord(ch)
    if code in _BLANK_LOOKALIKES:
        return True
    if unicodedata.category(ch) in _REFUSED_CATEGORIES:
        return True
    if any(low <= code <= high for low, high in _DEFAULT_IGNORABLE):
        return True
    return (
        stringprep.in_table_b1(ch)
        or stringprep.in_table_c12(ch)
        or stringprep.in_table_c22(ch)
        or stringprep.in_table_c3(ch)
        or stringprep.in_table_c4(ch)
        or stringprep.in_table_c5(ch)
        or stringprep.in_table_c6(ch)
        or stringprep.in_table_c7(ch)
        or stringprep.in_table_c8(ch)
        or stringprep.in_table_c9(ch)
    )


# A name made only of labels separated by dots, with none of the characters
# that mark a DID, a URL, an email address or a port, is read as a domain name.
_NOT_DOMAIN_CHARS = frozenset(":/@\\?#[]")


# Code point blocks of the Latin, Greek and Cyrillic scripts (ASCII included).
# A combining mark after a letter from one of these changes how a familiar
# letter looks without changing what it is, so it is refused there.
_MARK_REFUSED_BASES = (
    (0x0000, 0x02FF),  # ASCII, Latin-1, Latin Extended-A/B, IPA, spacing modifiers
    (0x0370, 0x03FF),  # Greek and Coptic
    (0x0400, 0x052F),  # Cyrillic and Cyrillic Supplement
    (0x1C80, 0x1C8F),  # Cyrillic Extended-C
    (0x1D00, 0x1DBF),  # Phonetic Extensions
    (0x1E00, 0x1FFF),  # Latin Extended Additional, Greek Extended
    (0x2C60, 0x2C7F),  # Latin Extended-C
    (0x2DE0, 0x2DFF),  # Cyrillic Extended-A
    (0xA640, 0xA69F),  # Cyrillic Extended-B
    (0xA720, 0xA7FF),  # Latin Extended-D
    (0xAB30, 0xAB6F),  # Latin Extended-E
    (0xFF00, 0xFFEF),  # halfwidth and fullwidth forms
)
_MAX_MARK_RUN = 3


def _misplaced_mark(text: str) -> bool:
    """
    True when a combining mark (Unicode category M) sits where it can disguise a name.

    That is a mark that starts the name, one in a run of more than three marks,
    or one that follows a Latin, Greek, Cyrillic or ASCII character, a digit,
    or a character of no script (punctuation, a symbol, a space). Marks that
    scripts such as Devanagari, Bengali, Tamil or Thai use to write vowels and
    signs follow letters of those scripts, so they are allowed.
    """
    base = None
    run = 0
    for ch in text:
        if unicodedata.category(ch).startswith("M"):
            run += 1
            if base is None or run > _MAX_MARK_RUN:
                return True
            code = ord(base)
            if any(low <= code <= high for low, high in _MARK_REFUSED_BASES):
                return True
            if unicodedata.category(base)[0] in "NPSZC":
                return True
        else:
            base = ch
            run = 0
    return False


def _label_ok(label: str) -> bool:
    """True when a Unicode label holds no whitespace, combining mark or refused character."""
    if not label:
        return False
    for ch in label:
        if ch.isspace() or _refused_char(ch):
            return False
    return not _misplaced_mark(label)


def _ace_name(text: str) -> Optional[str]:
    """
    A domain-like name with each label in its ASCII (ACE) form, or None to refuse it.

    Each label goes through the standard library ``idna`` codec. A label that
    fails to convert, that is empty, or whose ACE form does not decode back to
    a label that converts to the same ACE form (an undecodable ``xn--`` label,
    for one) is refused. So is a label whose Unicode form holds whitespace, a
    combining mark or a refused character, whichever spelling it came in.
    """
    out: List[str] = []
    for label in text.split("."):
        if not label:
            return None
        try:
            ace = label.encode("idna").decode("ascii").lower()
            unicode_label = ace.encode("ascii").decode("idna")
            again = unicode_label.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return None
        if again != ace or not _label_ok(unicode_label):
            return None
        out.append(ace)
    return ".".join(out)


def _norm_cp(name: Any) -> Optional[str]:
    """Normalise a counterparty name, or refuse it.

    A name longer than 1024 characters is refused before any of this, so a
    huge name costs nothing to turn away. The name is NFKC-normalised,
    case-folded with the IDNA 2003 nameprep case mapping from Python's standard
    library (stringprep table B.2), and NFKC-normalised again. The ideographic
    full stops become ".", and trailing dots and surrounding whitespace are
    trimmed, however many there are. So compatibility forms (fullwidth
    letters, ligatures), case variants, "acme。com", "acme.com." and
    "acme.com.." all compare equal to "acme.com".

    A name holding an invisible or formatting character (Unicode category Cf,
    another default-ignorable code point such as a soft hyphen or a zero-width
    joiner, a control character, or anything nameprep prohibits) is refused:
    the result is None, never the name with the character silently removed.
    So is a name holding a blank lookalike: a character that shows as empty
    space but is not whitespace, such as the Braille blank U+2800 or a Hangul
    filler (the full list is in ``_refused_char``).

    A name with whitespace anywhere inside it ("acme .com", or a no-break
    space) is refused, and so is a name with a misplaced combining mark
    (Unicode category M), checked both as given and after NFKC: a mark after
    a Latin, Greek, Cyrillic or ASCII character, a digit, punctuation or a
    symbol ("acme" plus U+0301, U+0338, U+1D17B), a mark that starts the
    name, or a run of more than three marks. Such a mark changes how a
    familiar character looks without changing what it is. Marks that
    Devanagari, Thai and other scripts use to write vowels and signs follow
    letters of those scripts and are allowed, so "भारत" is a payee name. A
    precomposed letter ("é") is a letter, not a mark.

    A domain-like name (labels separated by dots, with no ``:``, ``/``, ``@``
    and similar characters, so DIDs and URLs are not domain-like) is keyed by
    its ASCII form: each label goes through the standard library ``idna``
    codec, so "bücher.example" and "xn--bcher-kva.example" share one cap. A
    label that does not convert, or whose ``xn--`` form does not decode and
    convert back to itself, is refused, as is an empty label ("acme..com").

    A name with URL, DID or email punctuation is parsed (``_structured_name``):
    a URL, a host with a port or a trailing "/", and a did:web DID share the
    cap of their host ("https://acme.com" and "acme.com:443" are "acme.com"),
    and a name that does not parse ("@acme.com", "[acme.com]") is refused.

    Letters from different scripts that look alike (a Latin "a" and a Cyrillic
    "а") are different characters and stay different names, so a cap keyed by a
    name does not cover a lookalike in another script. Key caps by DID where
    that matters. Returns None for anything that is not a non-empty string.
    """
    if not isinstance(name, str) or len(name) > _MAX_PAYEE_LENGTH:
        return None
    if _misplaced_mark(name):
        return None
    text = unicodedata.normalize("NFKC", name)
    if any(_refused_char(ch) for ch in text):
        return None
    text = "".join(stringprep.map_table_b2(ch) for ch in text.casefold())
    text = unicodedata.normalize("NFKC", text)
    if any(_refused_char(ch) for ch in text):
        return None
    text = _IDEOGRAPHIC_STOPS.sub(".", text).strip()
    while text.endswith("."):
        text = text.rstrip(".").strip()
    if not text:
        return None
    if any(ch.isspace() for ch in text):
        return None
    if _misplaced_mark(text):
        return None
    if any(ch in _NOT_DOMAIN_CHARS for ch in text):
        return _structured_name(text)
    if "." in text:
        return _ace_name(text)
    return text


# Characters of a DID's method-specific id (with ":"), after casefolding.
_DID_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_%:ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _host_key(host: str) -> Optional[str]:
    """A host name as its ACE form, or None when it is not a domain name."""
    if not host or "." not in host or any(ch in _NOT_DOMAIN_CHARS for ch in host):
        return None
    return _ace_name(host)


def _structured_name(text: str) -> Optional[str]:
    """The key of a payee name that holds URL, DID or email punctuation
    (already normalised and case-folded), or None to refuse it.

    One payee must never get two caps by spelling: a URL, a host with a port
    or a trailing "/", "?" or "#", and a did:web DID without a path are keyed
    by their host's ASCII form, the same key as the bare domain
    ("https://acme.com", "acme.com:443", "acme.com/" and "did:web:acme.com"
    all share the cap of "acme.com"). A did:web DID with a path is keyed by
    host and path ("acme.com/users/bob"). An email address is keyed as
    local part "@" host. Any other DID is kept as given when it uses only DID
    characters. Anything else ("@acme.com", "acme.com@", "[acme.com]",
    "acme.com\\", a URL with a user or another scheme) is refused."""
    import urllib.parse

    if text.startswith("did:"):
        if text.startswith("did:web:"):
            parts = text[len("did:web:") :].split(":")
            host, _, port = urllib.parse.unquote(parts[0]).partition(":")
            if port and not port.isdigit():
                return None
            key = _host_key(host)
            path = parts[1:]
            if key is None or any(
                not segment or any(ch not in _DID_ID_CHARS for ch in segment) for segment in path
            ):
                return None
            return key if not path else key + "/" + "/".join(path)
        if all(ch in _DID_ID_CHARS for ch in text):
            return text
        return None
    if any(ch in "\\[]" for ch in text):
        return None
    if "://" in text:
        try:
            parts = urllib.parse.urlsplit(text)
            port = parts.port
        except ValueError:
            return None
        if parts.scheme not in ("http", "https") or "@" in parts.netloc or port == 0:
            return None
        return _host_key(parts.hostname or "")
    if text.count("@") == 1 and not any(ch in ":/?#" for ch in text):
        local, _, host = text.partition("@")
        key = _host_key(host)
        if not local or key is None:
            return None
        return local + "@" + key
    if "@" in text:
        return None
    # A host with a port, or with a trailing path, query or fragment.
    try:
        parts = urllib.parse.urlsplit("//" + text)
        port = parts.port
    except ValueError:
        return None
    if port == 0 or (":" in parts.netloc and port is None):
        return None
    return _host_key(parts.hostname or "")


def _label(value: Any) -> Optional[str]:
    """A caller-supplied value short and plain enough to repeat in a reason, else None."""
    if isinstance(value, str) and 0 < len(value) <= 64 and value.isprintable():
        return value
    return None


def _public_key(key: Any) -> Any:
    """Accept an Ed25519 key object, Multikey string or JWK, like the rest of the library."""
    from vouch.verifier import _coerce_ed25519_public_key

    return _coerce_ed25519_public_key(key)


def _proof_is_the_issuers(proof: Any, issuer: str, key: Any) -> bool:
    """True when each ``proof`` names a key of ``issuer`` and, for a did:key issuer,
    ``key`` (the key that checked the proof) is the key that DID names."""
    from vouch.crypto import multikey
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.signer import did_key_mismatch

    proofs = proof if isinstance(proof, list) else [proof]
    if not all(data_integrity.proof_names_issuer(p, issuer) for p in proofs):
        return False
    try:
        own = multikey.encode_ed25519_public(raw_public_key(key))
    except (TypeError, ValueError):
        return False
    return did_key_mismatch(issuer, own) is None


@dataclass
class BudgetVerdict:
    allowed: bool
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons)}


def _next_month(moment: datetime) -> datetime:
    """Midnight on the first day of the month after ``moment``."""
    first = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return (first + timedelta(days=32)).replace(day=1)


def _payee_key(name: str) -> str:
    """The name a payee has in the record: a digest, so the store shows no names."""
    digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


_TOTAL_TEXT = re.compile(r"[0-9]+(?:\.[0-9]+)?")


def _total(text: Any) -> Decimal:
    """A total as :class:`_Totals` wrote it. Raises ValueError on anything else."""
    if not isinstance(text, str) or len(text) > 100 or not _TOTAL_TEXT.fullmatch(text):
        raise ValueError("not a total")
    return Decimal(text)


def _moment(text: Any) -> datetime:
    """A time as :class:`_Totals` wrote it. Raises ValueError on anything else."""
    moment = timefmt.parse_protocol_time(text)
    if _iso(moment) != text:
        raise ValueError("not a time")
    return moment


class _Totals:
    """What the record of one budget says: the latest time a payment counted at,
    the total of that day and of that month, and the total of each capped payee
    under each live credential.

    The day and month never go back. A moment before the latest one counts on
    the latest one's day.
    """

    def __init__(self, key: str, text: Optional[str], now: datetime) -> None:
        # Whole seconds, as the record writes them, so that what is judged
        # here is what the next reader sees.
        now = now.replace(microsecond=0)
        self.key = key
        self.count = 0
        self.at = now
        self.day = self.month = Decimal(0)
        #: How long the store has to keep the record, or None for good.
        self.keep_until: Optional[datetime] = now
        #: credential digest -> {"spent": {payee key: total}, "until": time or None}
        self.caps: Dict[str, Dict[str, Any]] = {}
        if text is None:
            return
        record = limit_store._read_record(text, key)
        try:
            if set(record) != {"caps", "day", "format", "keepUntil", "key", "latest", "month", "n"}:
                raise ValueError("unknown members")
            latest = _moment(record["latest"])
            at = max(now, latest)
            day, month = _total(record["day"]), _total(record["month"])
            keep = record["keepUntil"]
            self.keep_until = None if keep is None else _moment(keep)
            for digest, held in record["caps"].items():
                if set(held) != {"spent", "until"}:
                    raise ValueError("unknown members")
                until = held["until"]
                if until is not None and _moment(until) < at:
                    continue  # that credential has ended, so its caps make room
                for spent in held["spent"].values():
                    _total(spent)
                self.caps[digest] = held
            if day > month:
                raise ValueError("a day holds more than its month")
        except (AttributeError, TypeError, ValueError):
            raise limit_store.LimitRecordError(
                "the record of this budget is not one Vouch Protocol wrote"
            ) from None
        self.count = record["n"]
        self.at = at
        if self.at.date() == latest.date():
            self.day = day
        if (self.at.year, self.at.month) == (latest.year, latest.month):
            self.month = month

    def paid(self, digest: str, payee: str) -> Decimal:
        """What a capped payee got under one credential."""
        held = self.caps.get(digest)
        return _total(held["spent"].get(_payee_key(payee), "0")) if held else Decimal(0)

    def add(self, amount: Decimal, digest: str, payee: Optional[str], ends: Any) -> None:
        """Count a payment. ``payee`` is None for one without a cap, and ``ends``
        is when the credential ends. Raises ValueError, changing nothing, when a
        total would leave the range it can be kept exact in."""
        day, month = _tally_add(self.day, amount), _tally_add(self.month, amount)
        if payee is not None:
            paid = _tally_add(self.paid(digest, payee), amount)
            until = None if ends is None else _iso(ends)
            held = self.caps.setdefault(digest, {"spent": {}, "until": until})
            held["spent"][_payee_key(payee)] = format(paid, "f")
        self.day, self.month = day, month

    def written(self, ends: Optional[datetime]) -> "Tuple[str, Optional[float]]":
        """The record's new text, and how long the store has to keep it: to the
        end of the month in which the budget ends, and a day more."""
        keep = self.keep_until
        try:
            if ends is None or keep is None:
                keep = None
            else:
                keep = max(keep, _next_month(max(ends, self.at)) + timedelta(days=1))
        except OverflowError:  # past the year 9999
            keep = None
        fields = {
            "caps": self.caps,
            "day": format(self.day, "f"),
            "keepUntil": None if keep is None else _iso(keep),
            "latest": _iso(self.at),
            "month": format(self.month, "f"),
        }
        text = limit_store._write_record(self.key, self.count + 1, fields)
        return text, None if keep is None else keep.timestamp()


class BudgetVerifier:
    """
    Enforces a budget credential against a running total of spend per day, per
    month and per counterparty.

    The verifier needs the principal's public key and the DID of the agent that
    is paying. It checks the credential's proof, that the credential's subject
    is that agent, and (on every payment) that the credential is inside its
    validFrom / validUntil window. A credential that fails any of these denies
    every payment with the reason. Amounts are exact (Decimal).

    To spend, call ``check_and_record``: it checks and records in one step, so
    two concurrent payments cannot both pass the same remaining headroom.
    Calling ``check_payment`` and then ``record_payment`` separately leaves a
    race and is only for dry runs.

    The totals are kept in ``store``, not in this object. The total of the day
    and of the month belong to the issuer, the agent, the currency and the
    scopes, so every verifier for those shares them, a renewed budget included.
    To keep two budgets for one agent apart, give each its own scope. A cap on
    one counterparty counts for the life of one credential. With no ``store``,
    all verifiers in this process share one in memory, and the totals end with
    the process. The memory store is for one process: where several processes
    pay for one agent, give each the same
    :class:`vouch.limit_store.FileLimitStore`. A service that takes budgets
    from principals it does not already know should pass ``issuer_did``, or
    give each principal's verifiers a store of their own, so one principal
    cannot fill the store that the others use.

    Because the store keeps the totals, a new verifier starts from what was
    already spent. Code that puts earlier payments back with
    ``record_payment`` each time it makes a verifier would count them twice:
    take that out, or give that verifier ``store=MemoryLimitStore()`` (from
    ``vouch.limit_store``).

    A total the store cannot give is a refusal: ``limit_store_unavailable``,
    ``limit_store_busy``, ``limit_record_unreadable`` or ``limit_record_full``.
    One record holds the totals of one agent, with the caps of each of its live
    budgets, in 1 MiB at most. That is room for several thousand live budgets
    with capped counterparties. Past it, a payment that needs more room is
    refused with ``limit_record_full`` until older budgets end.

    The day never goes back. After a payment counted on one day, a clock set to
    an earlier day still counts on the later one, and a budget ends by the
    later of the clock and the last payment counted. A payment refused for
    that also carries ``clock_behind_last_payment:<time>``. It passes once the
    clock reaches that time. If the clock was ahead by mistake,
    :meth:`reset_totals` starts the totals again.

    A cap on one counterparty does not limit the others, so set a daily limit
    too.

    Every check names the scope the payment needs (``scope``, default
    ``"payments"``) and is refused with ``scope_not_granted:<scope>`` when the
    credential's ``scope`` list does not include it.

    The totals are found by the issuer the credential names, so the credential
    has to be that issuer's own. Its proof must name a key of its issuer, and a
    ``did:key`` issuer must be the key that checked the proof. Anything else is
    refused with ``budget_issuer_mismatch``. For any other kind of DID, pass
    as ``public_key`` the key you looked up for the credential's own issuer,
    and name that issuer in ``issuer_did``.

    With the issuer's ML-DSA key in ``mldsa_public_key``, the budget must carry
    both proofs, or it is refused with
    ``budget_credential_post_quantum_required``. With no such key it is refused
    with ``budget_credential_mldsa_key_missing``. ``public_key`` may also be the
    issuer's own identity, which holds both keys.

    Args:
        credential: The signed budget credential.
        public_key: The key of the credential's issuer (Ed25519 key object,
            Multikey string or JWK).
        mldsa_public_key: The issuer's ML-DSA key (raw bytes or a "u"
            Multikey), pinned or from its DID document.
        require_post_quantum: Both proofs are needed. False checks the
            Ed25519 one alone, for a record made with an older version.
        agent_did: The DID of the agent making the payments.
        store: Where the totals are kept (see :class:`vouch.limit_store.LimitStore`).
            Default: one memory store for the whole process.
        issuer_did: The DID of the principal whose key ``public_key`` is. A
            credential that names another issuer is refused with
            ``budget_issuer_mismatch``. Default: not checked.
    """

    def __init__(
        self,
        credential: Dict[str, Any],
        *,
        public_key: Any,
        agent_did: str,
        store: Optional[limit_store.LimitStore] = None,
        issuer_did: Optional[str] = None,
        mldsa_public_key: Any = None,
        require_post_quantum: bool = True,
    ) -> None:
        if issuer_did is not None and (not isinstance(issuer_did, str) or not issuer_did):
            raise ValueError("issuer_did must be a DID, or left out")
        self._issuer_did = issuer_did
        self._require_post_quantum = check_rule(require_post_quantum)
        issuer = credential.get("issuer") if isinstance(credential, dict) else None
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        public_key, self._mldsa = signer_keys(public_key, mldsa_public_key, issuer)
        self._store = limit_store._store_or_default(store)
        self._key = ""
        self._digest = ""
        self._credential_failures: List[str] = []
        self.budget: Dict[str, Any] = {}
        self.currency: Optional[str] = None
        self._limits: Dict[str, Decimal] = {}
        self._cp_caps: Dict[str, Decimal] = {}
        self._valid_from: Any = None
        self._valid_until: Any = None
        self._scopes: List[str] = []
        self._init_credential(credential, public_key, agent_did)
        self._ends = self._end()
        if self._credential_failures:
            # Every payment is refused, and nothing it says touches a shared total.
            self._store = limit_store.MemoryLimitStore()
        else:
            self._name_totals(credential, agent_did)

    def _name_totals(self, credential: Dict[str, Any], agent_did: str) -> None:
        """The key the totals are kept under, from the signed fields, and the
        digest the caps on counterparties are kept under."""
        issuer = credential.get("issuer")
        named = {
            "agent": agent_did,
            "currency": self.currency,
            "issuer": issuer.get("id") if isinstance(issuer, dict) else issuer,
            "scope": sorted(set(self._scopes)),
        }
        self._key = limit_store._key("budget", named)
        digest = b"\x12\x20" + data_integrity.content_digest(credential)
        self._digest = "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    def _end(self) -> Optional[datetime]:
        """When the credential ends, rounded up to a whole second, or None."""
        try:
            end = timefmt.parse_protocol_time(self._valid_until)
            return end if not end.microsecond else end.replace(microsecond=0) + timedelta(seconds=1)
        except (timefmt.ProtocolTimeError, OverflowError):
            return None

    def _init_credential(self, credential: Any, public_key: Any, agent_did: Any) -> None:
        f = self._credential_failures
        if not isinstance(credential, dict):
            f.append("budget_credential_malformed")
            return
        subject = credential.get("credentialSubject")
        budget = subject.get("budget") if isinstance(subject, dict) else None
        if not isinstance(budget, dict):
            f.append("budget_credential_malformed")
            return
        self.budget = budget
        self.currency = budget.get("currency") if isinstance(budget.get("currency"), str) else None
        if not self.currency:
            f.append("budget_currency_missing")

        # proof, with a mandatory key
        key = _public_key(public_key) if public_key is not None else None
        issuer = credential.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        problem = None
        if key is None:
            f.append("budget_public_key_missing_or_unusable")
        else:
            try:
                problem = signature_problem(
                    credential,
                    issuer,
                    key,
                    mldsa_public_key=self._mldsa,
                    require_post_quantum=self._require_post_quantum,
                )
            except (ValueError, TypeError, RecursionError) as exc:
                problem = f"proof_error:{type(exc).__name__}"
            if problem not in (None, "proof_not_by_party"):
                known = problem in POST_QUANTUM_REASONS or problem.startswith("proof_error:")
                known = known or problem == "proof_invalid"
                f.append(f"budget_credential_{problem if known else 'proof_error:ValueError'}")
        verified = key is not None and problem is None

        # The totals are found by the issuer's name, so the proof has to be the
        # issuer's own.
        if not isinstance(issuer, str) or not issuer:
            f.append("budget_issuer_missing")
        elif self._issuer_did is not None and issuer != self._issuer_did:
            f.append("budget_issuer_mismatch")
        elif problem == "proof_not_by_party" or (
            verified and not _proof_is_the_issuers(credential.get("proof"), issuer, key)
        ):
            f.append("budget_issuer_mismatch")

        # subject bound to the paying agent
        if not isinstance(agent_did, str) or not agent_did:
            f.append("agent_did_missing")
        elif subject.get("id") != agent_did:
            f.append("budget_subject_mismatch")

        self._valid_from = credential.get("validFrom")
        self._valid_until = credential.get("validUntil")
        if self._valid_from is None and self._valid_until is None:
            f.append("budget_credential_has_no_validity_window")

        # scope: what the budget may be spent on
        scopes = subject.get("scope")
        if (
            not isinstance(scopes, list)
            or not scopes
            or not all(isinstance(item, str) and item for item in scopes)
        ):
            f.append("budget_scope_malformed")
        else:
            self._scopes = list(scopes)

        # limits
        for name in ("perTransaction", "daily", "monthly"):
            if budget.get(name) is not None:
                try:
                    self._limits[name] = _signed_amount(budget[name], name)
                except ValueError:
                    f.append(f"budget_limit_malformed:{name}")
        caps = budget.get("perCounterparty") or {}
        if not isinstance(caps, dict):
            f.append("budget_limit_malformed:perCounterparty")
            caps = {}
        for cp, value in caps.items():
            norm = _norm_cp(cp)
            if norm is None:
                f.append("budget_limit_malformed:perCounterparty")
                continue
            try:
                cap = _signed_amount(value, "perCounterparty")
            except ValueError:
                f.append("budget_limit_malformed:perCounterparty")
                continue
            self._cp_caps[norm] = min(cap, self._cp_caps.get(norm, cap))

    def _window_failures(self, now: datetime) -> List[str]:
        try:
            state = timefmt.window_state(now, self._valid_from, self._valid_until)
        except (timefmt.ProtocolTimeError, TypeError, ValueError):
            return ["budget_credential_window_malformed"]
        if state != "ok":
            return [f"budget_credential_{state}"]
        return []

    def _evaluate(
        self,
        amount: Any,
        counterparty: Optional[str],
        currency: Optional[str],
        now: datetime,
        scope: Any,
        totals: Optional[_Totals],
    ) -> "Tuple[BudgetVerdict, Optional[Decimal], Optional[str]]":
        """Judge one payment. ``totals`` is None when the store did not say, and
        then only what needs no total is checked."""
        reasons: List[str] = list(self._credential_failures)
        try:
            amt: Optional[Decimal] = _amount(amount)
        except ValueError:
            amt = None
            reasons.append("amount_invalid")
        if reasons and amt is None:
            return BudgetVerdict(False, reasons), None, None
        window = self._window_failures(now)
        # True when the refusal comes from a payment counted at a later time
        # than this computer's clock shows.
        behind = False
        if not window and totals is not None and totals.at > now:
            # It started by this computer's clock. It ends by the later time.
            window = self._window_failures(totals.at)
            behind = bool(window)
        reasons += window

        if currency is None:
            reasons.append("currency_missing")
        elif self.currency is not None and currency != self.currency:
            reasons.append("currency_mismatch")

        if not isinstance(scope, str) or not scope:
            reasons.append("scope_invalid")
        elif not self._credential_failures and scope not in self._scopes:
            shown = _label(scope)
            reasons.append(f"scope_not_granted:{shown}" if shown else "scope_not_granted")

        norm_cp = _norm_cp(counterparty) if counterparty is not None else None
        if counterparty is not None and norm_cp is None:
            reasons.append("counterparty_invalid")
        if self._cp_caps and norm_cp is None and counterparty is None:
            reasons.append("counterparty_required")

        if amt is not None:
            per_tx = self._limits.get("perTransaction")
            if per_tx is not None and amt > per_tx:
                reasons.append(f"over_per_transaction:{amt}>{per_tx}")
        if amt is not None and totals is not None:
            cap = self._cp_caps.get(norm_cp) if norm_cp is not None else None
            spent_cp = totals.paid(self._digest, norm_cp) if cap is not None else Decimal(0)
            try:
                day_total = _tally_add(totals.day, amt)
                month_total = _tally_add(totals.month, amt)
                cp_total = _tally_add(spent_cp, amt)
            except ValueError:
                reasons.append("tally_out_of_range")
                return BudgetVerdict(False, reasons), amt, norm_cp
            at = totals.at
            daily = self._limits.get("daily")
            if daily is not None and day_total > daily:
                reasons.append(f"over_daily:{totals.day}+{amt}>{daily}")
                behind = behind or at.date() != now.date()
            monthly = self._limits.get("monthly")
            if monthly is not None and month_total > monthly:
                reasons.append(f"over_monthly:{totals.month}+{amt}>{monthly}")
                behind = behind or (at.year, at.month) != (now.year, now.month)
            if cap is not None and cp_total > cap:
                reasons.append(f"over_counterparty:{norm_cp}:{spent_cp}+{amt}>{cap}")
        if behind and totals is not None:
            reasons.append(f"clock_behind_last_payment:{_iso(totals.at)}")
        return BudgetVerdict(allowed=not reasons, reasons=reasons), amt, norm_cp

    def _refused_by_store(
        self,
        amount: Any,
        counterparty: Optional[str],
        currency: Optional[str],
        now: datetime,
        scope: Any,
        error: limit_store.LimitStoreError,
    ) -> BudgetVerdict:
        """The verdict when the totals are not known: always a refusal."""
        verdict = self._evaluate(amount, counterparty, currency, now, scope, None)[0]
        return BudgetVerdict(False, verdict.reasons + [error.reason])

    def _add(self, totals: _Totals, amt: Decimal, norm_cp: Optional[str]) -> Any:
        """Count a payment, and give back what the store has to write."""
        capped = norm_cp if norm_cp in self._cp_caps else None
        totals.add(amt, self._digest, capped, self._ends)
        return totals.written(self._ends)

    def check_payment(
        self,
        amount: Any,
        *,
        counterparty: Optional[str] = None,
        currency: Optional[str] = None,
        now: Optional[datetime] = None,
        scope: str = DEFAULT_SCOPE,
    ) -> BudgetVerdict:
        """Check a proposed payment against the budget. Does not record it.

        A currency is required, and one that differs from the budget's is
        refused with ``currency_mismatch``. A counterparty is required when the
        budget has per-counterparty caps. Counterparty names are normalised
        before they are compared (see ``_norm_cp``), and a name holding an
        invisible or formatting character is refused with
        ``counterparty_invalid``. ``scope`` is what the payment is for; it must
        be in the credential's scope list (``scope_not_granted:<scope>``, with
        the scope left out when it is long or not printable). For real spending
        use ``check_and_record``.
        """
        moment = timefmt.resolve_now(now)
        payment = (amount, counterparty, currency, moment, scope)
        try:
            totals = _Totals(self._key, limit_store._read(self._store, self._key), moment)
        except limit_store.LimitStoreError as e:
            return self._refused_by_store(*payment, e)
        return self._evaluate(*payment, totals)[0]

    def record_payment(
        self,
        amount: Any,
        *,
        counterparty: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> None:
        """Record a completed payment in the running total.

        The time of the payment (``now``, or the current time) has to fall
        inside the budget's validFrom / validUntil window, because every
        budget that shares the totals counts on from that time.

        Raises ValueError for an amount that is not a finite number above zero
        (a refund can not lower the total) or a time outside the window, and
        :class:`vouch.limit_store.LimitStoreError` when the store did not take
        it.
        """
        amt = _amount(amount)
        moment = timefmt.resolve_now(now)
        if not self._credential_failures:
            outside = self._window_failures(moment)
            if outside:
                raise ValueError(
                    f"the payment's time {_iso(moment)} is outside this budget ({outside[0]})"
                )
        norm_cp = _norm_cp(counterparty) if counterparty is not None else None

        def add(text: Optional[str]) -> Any:
            written, keep = self._add(_Totals(self._key, text, moment), amt, norm_cp)
            return written, keep, None

        limit_store._change(self._store, self._key, add)

    def reset_totals(self, *, now: Optional[datetime] = None) -> None:
        """Start the totals again at zero, from the current time: the day's,
        the month's and each counterparty's, for every budget that shares them
        with this one.

        This is for the person who runs the verifier. Use it when the
        computer's clock was ahead by mistake and a payment was counted at
        that time (``clock_behind_last_payment``), or when the record cannot
        be read (``limit_record_unreadable``). It forgets what was spent, so
        put that back with ``record_payment`` where you know it.

        The time (``now``, or the current time) has to fall inside the
        budget's validFrom / validUntil window, as for ``record_payment``.

        Raises:
          ValueError: the credential failed its checks, so it has no totals,
            or the time is outside the window.
          vouch.limit_store.LimitStoreError: the store did not take it.
        """
        if self._credential_failures:
            raise ValueError("this budget credential failed its checks, so it has no totals")
        moment = timefmt.resolve_now(now)
        outside = self._window_failures(moment)
        if outside:
            raise ValueError(f"the time {_iso(moment)} is outside this budget ({outside[0]})")

        def again(text: Optional[str]) -> Any:
            if text is None:
                return None, None, None
            fresh = _Totals(self._key, None, moment)
            try:
                held = _Totals(self._key, text, moment)
                fresh.count, fresh.keep_until = held.count, held.keep_until
            except limit_store.LimitRecordError:
                # A record that cannot be read is replaced as well. Its number
                # is not known, so the new one counts on from the time in
                # seconds: more than any number a record gets one change at a
                # time.
                fresh.count = max(0, int(fresh.at.timestamp()))
            written, keep = fresh.written(self._ends)
            return written, keep, None

        limit_store._change(self._store, self._key, again)

    def check_and_record(
        self,
        amount: Any,
        *,
        counterparty: Optional[str] = None,
        currency: Optional[str] = None,
        now: Optional[datetime] = None,
        scope: str = DEFAULT_SCOPE,
    ) -> BudgetVerdict:
        """Check a payment and, if allowed, record it, in one step.

        The new total is written only if the total it was checked against is
        still there. When another payment was counted first, this one is checked
        again on the new total. A payment is allowed only once it is counted, so
        a crash can leave too much counted, never too little. The current time
        is resolved once, so the check and the record fall in the same day and
        month even across a boundary.
        """
        moment = timefmt.resolve_now(now)
        payment = (amount, counterparty, currency, moment, scope)

        def spend(text: Optional[str]) -> Any:
            totals = _Totals(self._key, text, moment)
            verdict, amt, norm_cp = self._evaluate(*payment, totals)
            if not verdict.allowed or amt is None:
                return None, None, verdict
            written, keep = self._add(totals, amt, norm_cp)
            return written, keep, verdict

        try:
            return limit_store._change(self._store, self._key, spend)
        except limit_store.LimitStoreError as e:
            return self._refused_by_store(*payment, e)


def _mandate_counterparty(mandate: Dict[str, Any]) -> "tuple[Any, Optional[str]]":
    """
    The counterparty a mandate names, as a string, or a refusal reason.

    ``payee`` (or, when absent, ``counterparty``) must be a string, or an object
    whose ``id`` is a string. Anything else is ``counterparty_invalid``, so a
    number or an object cannot slip past the per-counterparty caps. When both
    fields are present they must name the same counterparty.
    """
    names = []
    for key in ("payee", "counterparty"):
        if key not in mandate or mandate[key] is None:
            continue
        value = mandate[key]
        if isinstance(value, dict):
            value = value.get("id")
        if not isinstance(value, str) or _norm_cp(value) is None:
            return None, "counterparty_invalid"
        names.append(value)
    if not names:
        return None, None
    if len({_norm_cp(name) for name in names}) > 1:
        return None, "counterparty_ambiguous"
    return names[0], None


def verify_mandate_within_budget(
    budget_credential: Dict[str, Any],
    mandate: Dict[str, Any],
    *,
    budget_public_key: Any,
    agent_did: str,
    now: Optional[datetime] = None,
    scope: str = DEFAULT_SCOPE,
    budget_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> BudgetVerdict:
    """
    Check that an external signed payment mandate fits inside the agent's budget.

    The mandate is a transport-neutral dict carrying `amount` and `currency`,
    and optionally `payee`. It maps onto an AP2-style payment mandate or an x402
    payment requirement. The budget credential's proof is always verified
    (`budget_public_key` is required: Ed25519 key object, Multikey or JWK; for
    `budget_mldsa_public_key` and `require_post_quantum` see
    :class:`BudgetVerifier`), its
    validity window is checked against now, and its subject must be the paying
    agent.

    `agent_did` is required and must be the agent the caller authenticated (for
    example the DID whose signature it verified on the request). The mandate's
    own `payer` or `agent` field is never trusted on its own: when present it
    must equal `agent_did`, or the check is refused with `mandate_payer_mismatch`.

    A `payee` that is not a string (or an object with a string `id`) is refused
    with `counterparty_invalid`. `scope` is what the payment is for and must be
    in the budget's scope list. A whole-number `amount` has to be one a JSON
    number holds digit for digit. Send a longer one as text, such as
    `"10000000000000000500000000"`; as a number it is refused with
    `amount_invalid`. A malformed mandate is a denial with a reason,
    never an exception. This checks one payment against the per-transaction and
    per-counterparty limits; it does not consult a running tally (use
    BudgetVerifier.check_and_record for that).
    """
    if not isinstance(mandate, dict):
        return BudgetVerdict(allowed=False, reasons=["mandate_malformed"])
    verifier = BudgetVerifier(
        budget_credential,
        public_key=budget_public_key,
        mldsa_public_key=budget_mldsa_public_key,
        require_post_quantum=require_post_quantum,
        agent_did=agent_did,
        store=limit_store.MemoryLimitStore(),  # one payment, on its own
    )
    prefix = list(verifier._credential_failures)
    for key in ("payer", "agent"):
        if key in mandate and mandate[key] is not None and mandate[key] != agent_did:
            return BudgetVerdict(allowed=False, reasons=prefix + ["mandate_payer_mismatch"])
    amount = mandate.get("amount")
    if amount is None:
        return BudgetVerdict(allowed=False, reasons=prefix + ["mandate_missing_amount"])
    payee, failure = _mandate_counterparty(mandate)
    if failure is not None:
        return BudgetVerdict(allowed=False, reasons=prefix + [failure])
    if isinstance(amount, int) and not isinstance(amount, bool) and not _fits_json(amount):
        # A mandate travels as JSON, and a JSON number does not hold this many
        # digits. As text it is exact for every reader.
        return BudgetVerdict(allowed=False, reasons=prefix + ["amount_invalid"])
    return verifier.check_payment(
        amount,
        counterparty=payee,
        currency=mandate.get("currency"),
        now=now,
        scope=scope,
    )
