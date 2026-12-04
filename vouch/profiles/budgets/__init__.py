"""
Budget-validator credential and a reference payment verifier (Specification §15).

A budget credential binds an agent to spending limits: per transaction, per day,
per month, and per counterparty. The reference verifier enforces those limits
against a running tally, and can check that an external signed payment mandate
(for example an AP2-style mandate, or an x402 payment requirement) stays within
the agent's budget before any money moves.

This is the open primitive plus a reference verifier. The hosted
spend-authorization gateway, metering, and billing are out of scope here.
"""

from __future__ import annotations

import re
import stringprep
import threading
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from decimal import Context, Decimal, Inexact, InvalidOperation, Overflow
from typing import Any, Dict, List, Optional

from vouch.crypto import data_integrity
from vouch import timefmt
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


def _raw_priv(signer: Any):
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise ValueError("budget credential signing requires a Signer with an Ed25519 key")
    return raw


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
) -> Dict[str, Any]:
    """
    Build a signed budget credential delegating spending limits to an agent.

    The issuer (signer) is the principal granting the budget; subject_did is the
    agent the budget applies to. All limits are optional; only the ones present
    are enforced. Amounts are in the given currency's minor or major units, the
    verifier just compares numbers, so be consistent. Every amount must be a
    finite number above zero; anything else is refused here.

    ``scope`` lists what the budget may be spent on (default ``["payments"]``).
    Every payment check names the scope it needs, and a scope the credential
    does not list is refused.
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
        budget["perTransaction"] = per_transaction
    if daily is not None:
        budget["daily"] = daily
    if monthly is not None:
        budget["monthly"] = monthly
    if per_counterparty:
        budget["perCounterparty"] = dict(per_counterparty)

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
    credential["proof"] = data_integrity.build_proof(
        credential, _raw_priv(signer), signer.verification_method_id()
    )
    return credential


_MAX_AMOUNT = Decimal(10) ** 30

_MAX_DIGITS = 64
"""The most significant digits an amount may carry (a string amount is at most 64 characters)."""

_MAX_PLACES = 30
"""The most decimal places an amount may carry, after trailing zeros are dropped."""

_TALLY = Context(prec=80, traps=[Inexact, InvalidOperation, Overflow])
"""The context running tallies are added in. Amounts are below 10**30 with at most
30 decimal places, so a sum is exact with 80 digits until a tally passes 10**50;
past that the addition raises instead of rounding."""


def _amount(value: Any, name: str = "amount") -> Decimal:
    """Parse an amount into an exact Decimal. Finite, above zero, not a bool.

    Floats go through their shortest repr, so 0.1 is 0.1 and binary rounding
    cannot leak into the tally. An amount must be below 10**30, carry at most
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
        text = value.strip()
        if not text or len(text) > 64:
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


@dataclass
class BudgetVerdict:
    allowed: bool
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons)}


class BudgetVerifier:
    """
    Enforces a budget credential against a running tally of spend. In-memory
    reference: tracks spend per day, per month, per counterparty.

    The verifier needs the principal's public key and the DID of the agent that
    is paying. It checks the credential's proof, that the credential's subject
    is that agent, and (on every payment) that the credential is inside its
    validFrom / validUntil window. A credential that fails any of these denies
    every payment with the reason. Amounts are exact (Decimal).

    To spend, call ``check_and_record``: it checks and records under one lock,
    so two concurrent payments cannot both pass the same remaining headroom.
    Calling ``check_payment`` and then ``record_payment`` separately leaves a
    race and is only for dry runs. The tally lives in this process only.

    Every check names the scope the payment needs (``scope``, default
    ``"payments"``) and is refused with ``scope_not_granted:<scope>`` when the
    credential's ``scope`` list does not include it.

    Args:
        credential: The signed budget credential.
        public_key: The issuer's key (Ed25519 key object, Multikey string or JWK).
        agent_did: The DID of the agent making the payments.
    """

    def __init__(self, credential: Dict[str, Any], *, public_key: Any, agent_did: str) -> None:
        self._lock = threading.RLock()
        self._by_day: Dict[str, Decimal] = {}
        self._by_month: Dict[str, Decimal] = {}
        self._by_counterparty: Dict[str, Decimal] = {}
        self._credential_failures: List[str] = []
        self.budget: Dict[str, Any] = {}
        self.currency: Optional[str] = None
        self._limits: Dict[str, Decimal] = {}
        self._cp_caps: Dict[str, Decimal] = {}
        self._valid_from: Any = None
        self._valid_until: Any = None
        self._scopes: List[str] = []
        self._init_credential(credential, public_key, agent_did)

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
        if key is None:
            f.append("budget_public_key_missing_or_unusable")
        else:
            try:
                if not data_integrity.verify_proof(credential, key):
                    f.append("budget_credential_proof_invalid")
            except Exception as exc:
                f.append(f"budget_credential_proof_error:{type(exc).__name__}")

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
                    self._limits[name] = _amount(budget[name], name)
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
                cap = _amount(value, "perCounterparty")
            except ValueError:
                f.append("budget_limit_malformed:perCounterparty")
                continue
            self._cp_caps[norm] = min(cap, self._cp_caps.get(norm, cap))

    @staticmethod
    def _day_key(now: datetime) -> str:
        return now.astimezone(timezone.utc).strftime("%Y-%m-%d")

    @staticmethod
    def _month_key(now: datetime) -> str:
        return now.astimezone(timezone.utc).strftime("%Y-%m")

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
        scope: Any = DEFAULT_SCOPE,
    ) -> "tuple[BudgetVerdict, Optional[Decimal], Optional[str]]":
        reasons: List[str] = list(self._credential_failures)
        try:
            amt: Optional[Decimal] = _amount(amount)
        except ValueError:
            amt = None
            reasons.append("amount_invalid")
        if reasons and amt is None:
            return BudgetVerdict(False, reasons), None, None
        reasons += self._window_failures(now)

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
            spent_day = self._by_day.get(self._day_key(now), Decimal(0))
            spent_month = self._by_month.get(self._month_key(now), Decimal(0))
            spent_cp = (
                self._by_counterparty.get(norm_cp, Decimal(0)) if norm_cp is not None else None
            )
            try:
                day_total = _tally_add(spent_day, amt)
                month_total = _tally_add(spent_month, amt)
                cp_total = _tally_add(spent_cp, amt) if spent_cp is not None else None
            except ValueError:
                reasons.append("tally_out_of_range")
                return BudgetVerdict(False, reasons), amt, norm_cp
            daily = self._limits.get("daily")
            if daily is not None and day_total > daily:
                reasons.append(f"over_daily:{spent_day}+{amt}>{daily}")
            monthly = self._limits.get("monthly")
            if monthly is not None and month_total > monthly:
                reasons.append(f"over_monthly:{spent_month}+{amt}>{monthly}")
            if norm_cp is not None and norm_cp in self._cp_caps and cp_total is not None:
                limit = self._cp_caps[norm_cp]
                if cp_total > limit:
                    reasons.append(f"over_counterparty:{norm_cp}:{spent_cp}+{amt}>{limit}")
        return BudgetVerdict(allowed=not reasons, reasons=reasons), amt, norm_cp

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
        with self._lock:
            return self._evaluate(amount, counterparty, currency, moment, scope)[0]

    def record_payment(
        self,
        amount: Any,
        *,
        counterparty: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> None:
        """Record a completed payment in the running tally.

        Raises ValueError for an amount that is not a finite number above zero
        (a refund can not lower the tally).
        """
        amt = _amount(amount)
        now = timefmt.resolve_now(now)
        norm_cp = _norm_cp(counterparty) if counterparty is not None else None
        with self._lock:
            self._add(amt, norm_cp, now)

    def _add(self, amt: Decimal, norm_cp: Optional[str], now: datetime) -> None:
        """Add a payment to the tallies exactly. Raises ValueError, changing nothing,
        when a tally would leave the range it can be kept exact in."""
        dk, mk = self._day_key(now), self._month_key(now)
        day = _tally_add(self._by_day.get(dk, Decimal(0)), amt)
        month = _tally_add(self._by_month.get(mk, Decimal(0)), amt)
        counterparty = (
            _tally_add(self._by_counterparty.get(norm_cp, Decimal(0)), amt)
            if norm_cp is not None
            else None
        )
        self._by_day[dk] = day
        self._by_month[mk] = month
        if norm_cp is not None and counterparty is not None:
            self._by_counterparty[norm_cp] = counterparty

    def check_and_record(
        self,
        amount: Any,
        *,
        counterparty: Optional[str] = None,
        currency: Optional[str] = None,
        now: Optional[datetime] = None,
        scope: str = DEFAULT_SCOPE,
    ) -> BudgetVerdict:
        """Check a payment and, if allowed, record it, atomically under one lock.

        The current time is resolved once, so the check and the record fall in
        the same day and month even across a boundary.
        """
        moment = timefmt.resolve_now(now)
        with self._lock:
            verdict, amt, norm_cp = self._evaluate(amount, counterparty, currency, moment, scope)
            if verdict.allowed and amt is not None:
                self._add(amt, norm_cp, moment)
            return verdict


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
) -> BudgetVerdict:
    """
    Check that an external signed payment mandate fits inside the agent's budget.

    The mandate is a transport-neutral dict carrying `amount` and `currency`,
    and optionally `payee`. It maps onto an AP2-style payment mandate or an x402
    payment requirement. The budget credential's proof is always verified
    (`budget_public_key` is required: Ed25519 key object, Multikey or JWK), its
    validity window is checked against now, and its subject must be the paying
    agent.

    `agent_did` is required and must be the agent the caller authenticated (for
    example the DID whose signature it verified on the request). The mandate's
    own `payer` or `agent` field is never trusted on its own: when present it
    must equal `agent_did`, or the check is refused with `mandate_payer_mismatch`.

    A `payee` that is not a string (or an object with a string `id`) is refused
    with `counterparty_invalid`. `scope` is what the payment is for and must be
    in the budget's scope list. A malformed mandate is a denial with a reason,
    never an exception. This checks one payment against the per-transaction and
    per-counterparty limits; it does not consult a running tally (use
    BudgetVerifier.check_and_record for that).
    """
    if not isinstance(mandate, dict):
        return BudgetVerdict(allowed=False, reasons=["mandate_malformed"])
    verifier = BudgetVerifier(budget_credential, public_key=budget_public_key, agent_did=agent_did)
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
    return verifier.check_payment(
        amount,
        counterparty=payee,
        currency=mandate.get("currency"),
        now=now,
        scope=scope,
    )
