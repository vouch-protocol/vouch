"""Independent implementation of IETF AAT -02 (JWS profile).

Implements ``draft-niyikiza-oauth-attenuating-agent-tokens-02`` (published
26 October 2026):

- Strict JSON decoding that rejects duplicate object keys, lone UTF-16
  surrogates, and excessive nesting depth, while preserving exact JSON number
  lexemes for Section 3.2 integer checks (no fraction or exponent) and
  Section 3.4 IEEE 754 JCS number admissibility checks.
- Offline minting (:func:`mint_root_token`), attenuation (:func:`derive_token`),
  and Proof-of-Possession signing (:func:`sign_pop_jwt`) using RFC 9864
  ``Ed25519`` JWS compact serialization and RFC 8785 JCS via Vouch Protocol's
  ``vouch.crypto.jcs``.
- Complete Section 8 chain and PoP verification (:func:`verify_presentation`),
  reporting both the verdict (``"PERMIT"`` or ``"DENY"``) and the exact
  Section 8 step that stopped a denied presentation.

Zero external dependency on ``tenuo`` is required; this module uses only the
Python standard library, ``cryptography``, and ``vouch.crypto.jcs``.
"""

from __future__ import annotations

import base64
import dataclasses
import decimal
import hashlib
import heapq
import json
import math
import re
import threading
import time
import uuid
from decimal import Decimal
from typing import (
    Any,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    MutableSet,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import jcs

__all__ = [
    "AAT_SPEC",
    "AAT_TYP",
    "AAT_POP_TYP",
    "AAT_AUTH_DETAIL_TYPE",
    "JWK_THUMBPRINT_URI_PREFIX",
    "DEFAULT_ALLOWED_ALGS",
    "DEFAULT_MAX_IAT_SKEW",
    "DEFAULT_MAX_TOKEN_LIFETIME",
    "DEFAULT_MAX_DELEGATION_DEPTH",
    "DEFAULT_MAX_CONSTRAINT_DEPTH",
    "DEFAULT_MAX_TOKEN_SIZE",
    "DEFAULT_MAX_CHAIN_SIZE",
    "DEFAULT_POP_WINDOW",
    "DEFAULT_MAX_POP_JTIS",
    "DEFAULT_MAX_POP_JTIS_PER_HOLDER",
    "DEFAULT_MAX_POP_JTIS_PER_TREE",
    "MAX_JSON_DEPTH",
    "PopReplayStore",
    "JsonNumber",
    "TrustAnchor",
    "VerificationParams",
    "VerificationPolicy",
    "VerifiedJwsToken",
    "AatJwsResult",
    "parse_strict_json",
    "is_admissible_number",
    "ed25519_public_jwk",
    "jwk_thumbprint",
    "jwk_thumbprint_uri",
    "mint_root_token",
    "derive_token",
    "sign_pop_jwt",
    "verify_root_token",
    "verify_presentation",
]

AAT_SPEC = "draft-niyikiza-oauth-attenuating-agent-tokens-02"
AAT_TYP = "aat+jwt"
AAT_POP_TYP = "aat-pop+jwt"
AAT_AUTH_DETAIL_TYPE = "attenuating_agent_token"
JWK_THUMBPRINT_URI_PREFIX = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

DEFAULT_ALLOWED_ALGS = frozenset({"Ed25519"})
DEFAULT_MAX_IAT_SKEW = 30
DEFAULT_MAX_TOKEN_LIFETIME = 90 * 24 * 3600  # 7776000 seconds (90 days)
DEFAULT_MAX_DELEGATION_DEPTH = 8
DEFAULT_MAX_CONSTRAINT_DEPTH = 32
DEFAULT_MAX_TOKEN_SIZE = 65536
DEFAULT_MAX_CHAIN_SIZE = 262144
DEFAULT_POP_WINDOW = 30
DEFAULT_MAX_POP_JTIS = 100_000
DEFAULT_MAX_POP_JTIS_PER_HOLDER = 1_000
DEFAULT_MAX_POP_JTIS_PER_TREE = 10_000
SHARE_FULL_PREFIX = "PoP share full"
MAX_JSON_DEPTH = 128

# Any exact finite IEEE-754 double decimal expansion has at most ~1075 digits
# (2^-1074 has 767 significant digits and 1074 fractional digits).
_MAX_SIGNIFICANT_LEXEME_CHARS = 1200

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
# RFC 3986 scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), followed by ":"
_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:\S+$")
_PRIVATE_JWK_PARAMS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_UNDERSTOOD_CRIT_HEADERS: Set[str] = set()
_CORE_CONSTRAINT_TYPES = frozenset(
    {
        "exact",
        "range",
        "one_of",
        "not_one_of",
        "contains",
        "subset",
        "wildcard",
        "all",
        "any",
    }
)
_DEFAULT_REPLAY_LOCK = threading.Lock()


class PopReplayStore(MutableSet[str]):
    """The PoP ``jti`` values seen, each kept only while its PoP could still
    be accepted. At most ``max_entries`` are kept at once, at most
    ``max_per_tree`` for one delegation tree (all tokens derived from one
    root token: its ``iss`` and ``jti``), and at most ``max_per_holder`` for
    one holder (the key a leaf token names in ``cnf.jwk``).

    A PoP is accepted only while its ``iat`` is within the PoP window of the
    current time, so a ``jti`` is forgotten once that window has passed. A
    PoP dated at or before the newest ``iat`` forgotten so far is refused,
    because its ``jti`` may have been forgotten. When the store, a tree's
    share or a holder's share is full of PoPs that could still be accepted,
    a new one there is refused: nothing still needed is ever forgotten to
    make room. Making fresh keys and delegating to them never gets past the
    tree's share, so PoPs under other root tokens go on.

    The store is kept in memory: a restart, or a second worker process,
    starts with an empty one. Give every worker the same object (one
    process), or put the bridge behind one process that keeps it.

    It works as a plain set too (``in``, ``add``, ``discard``, ``len``); a
    ``jti`` added that way is kept until it is discarded.
    """

    def __init__(
        self,
        max_entries: int = DEFAULT_MAX_POP_JTIS,
        max_per_holder: int = DEFAULT_MAX_POP_JTIS_PER_HOLDER,
        max_per_tree: int = DEFAULT_MAX_POP_JTIS_PER_TREE,
    ) -> None:
        for name, value in (
            ("max_entries", max_entries),
            ("max_per_holder", max_per_holder),
            ("max_per_tree", max_per_tree),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive whole number")
        self.max_entries = max_entries
        self.max_per_holder = max_per_holder
        self.max_per_tree = max_per_tree
        # jti -> the iat of its PoP (None: added as a plain set member).
        self._iat: Dict[str, Optional[int]] = {}
        # jti -> the shares it counts against, and how many each share has.
        self._shares_of: Dict[str, Tuple[Tuple[str, str], ...]] = {}
        self._count: Dict[Tuple[str, str], int] = {}
        # (iat, jti), oldest first, for the jti values that expire.
        self._order: List[Tuple[int, str]] = []
        self._forgotten_upto: Optional[int] = None
        self._lock = threading.Lock()

    def __contains__(self, jti: object) -> bool:
        with self._lock:
            return jti in self._iat

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            return iter(list(self._iat))

    def __len__(self) -> int:
        with self._lock:
            return len(self._iat)

    def add(self, jti: str) -> None:
        with self._lock:
            self._iat[jti] = None

    def discard(self, jti: str) -> None:
        with self._lock:
            self._drop(jti)

    def held_by(self, holder: str) -> int:
        """How many PoPs of ``holder`` are kept."""
        with self._lock:
            return self._count.get(("holder", holder), 0)

    def held_in_tree(self, tree: str) -> int:
        """How many PoPs under the root token ``tree`` (``tree_of``) are kept."""
        with self._lock:
            return self._count.get(("tree", tree), 0)

    @staticmethod
    def tree_of(root_iss: str, root_jti: str) -> str:
        """The name of the delegation tree under one root token."""
        return json.dumps([root_iss, root_jti], separators=(",", ":"))

    def _drop(self, jti: str) -> None:
        self._iat.pop(jti, None)
        for share in self._shares_of.pop(jti, ()):
            left = self._count[share] - 1
            if left:
                self._count[share] = left
            else:
                del self._count[share]

    def _forget_expired(self, moment: int, window: int) -> None:
        while self._order and self._order[0][0] + window < moment:
            iat, jti = heapq.heappop(self._order)
            if self._iat.get(jti, -1) == iat:
                self._drop(jti)
            if self._forgotten_upto is None or iat > self._forgotten_upto:
                self._forgotten_upto = iat

    def check(
        self, jti: str, iat: int, moment: int, window: int, holder: str = "", tree: str = ""
    ) -> Optional[str]:
        """Why a PoP with this ``jti`` and ``iat``, of ``holder`` under the
        root token ``tree``, must be refused at ``moment`` (unix seconds), or
        None when it may be accepted. Nothing is recorded."""
        with self._lock:
            return self._check_locked(jti, iat, moment, window, holder, tree)

    def _check_locked(
        self, jti: str, iat: int, moment: int, window: int, holder: str, tree: str
    ) -> Optional[str]:
        self._forget_expired(moment, window)
        if jti in self._iat:
            return f"replayed PoP jti: {jti!r}"
        if self._forgotten_upto is not None and iat <= self._forgotten_upto:
            return "PoP is too old to be checked for replay"
        if self._count.get(("holder", holder), 0) >= self.max_per_holder:
            return self._full(
                f"this holder's share ({self.max_per_holder} PoPs)", "max_per_holder", window
            )
        if self._count.get(("tree", tree), 0) >= self.max_per_tree:
            return self._full(
                f"the share of the tokens under this root token ({self.max_per_tree} PoPs)",
                "max_per_tree",
                window,
            )
        if len(self._iat) >= self.max_entries:
            return self._full(f"the replay store ({self.max_entries} PoPs)", "max_entries", window)
        return None

    @staticmethod
    def _full(what: str, setting: str, window: int) -> str:
        return (
            f"{SHARE_FULL_PREFIX}: {what} is full of PoPs still in their window. This is "
            f"no replay: send a new PoP again within about {window * 2} seconds, as the "
            f"older ones expire. To allow more, raise PopReplayStore({setting}=...)."
        )

    @staticmethod
    def is_full(reason: Optional[str]) -> bool:
        """Whether a refusal from ``check`` or ``remember`` says a share is
        full (try again soon), not that the PoP was replayed or too old."""
        return isinstance(reason, str) and reason.startswith(SHARE_FULL_PREFIX)

    def remember(
        self, jti: str, iat: int, moment: int, window: int, holder: str = "", tree: str = ""
    ) -> Optional[str]:
        """Check the PoP as ``check`` does and, when it may be accepted,
        record its ``jti`` against ``holder`` and ``tree`` until its PoP
        window has passed. Returns the reason for a refusal, or None."""
        with self._lock:
            reason = self._check_locked(jti, iat, moment, window, holder, tree)
            if reason is None:
                shares = (("holder", holder), ("tree", tree))
                self._iat[jti] = iat
                self._shares_of[jti] = shares
                for share in shares:
                    self._count[share] = self._count.get(share, 0) + 1
                heapq.heappush(self._order, (iat, jti))
            return reason


# ---------------------------------------------------------------------------
# Strict JSON parsing & exact number handling (Section 3.2 & Section 3.4)
# ---------------------------------------------------------------------------


class _StrictJsonError(ValueError):
    """Raised on malformed JSON, duplicate object member names, surrogates, or deep nesting."""


@dataclasses.dataclass(frozen=True)
class JsonNumber:
    """A JSON number preserving its exact source lexeme."""

    raw: str

    @property
    def is_plain_integer_syntax(self) -> bool:
        """Section 3.2: JSON number with no fraction or exponent part."""
        return "." not in self.raw and "e" not in self.raw and "E" not in self.raw

    def to_int(self) -> int:
        if not self.is_plain_integer_syntax:
            raise ValueError(f"not a plain JSON integer: {self.raw!r}")
        return int(self.raw)

    def to_float(self) -> float:
        return float(self.raw)

    def to_decimal(self) -> Decimal:
        if _is_zero_lexeme(self.raw):
            return Decimal(0)
        return Decimal(self.raw)


def _require_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def _reject_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise _StrictJsonError(f"duplicate JSON object member: {key!r}")
        out[key] = val
    return out


def _reject_constant(token: str) -> Any:
    raise _StrictJsonError(f"invalid JSON constant: {token!r}")


def _validate_parsed_tree_iterative(root: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively reject lone UTF-16 surrogates and excessive JSON nesting depth."""
    stack: List[Tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise _StrictJsonError(f"JSON nesting exceeds limit ({max_depth})")
        if isinstance(node, str):
            try:
                node.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise _StrictJsonError(f"lone UTF-16 surrogate in JSON string: {exc}") from exc
        elif isinstance(node, dict):
            for k, v in node.items():
                try:
                    k.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise _StrictJsonError(f"lone UTF-16 surrogate in JSON key: {exc}") from exc
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))


def parse_strict_json(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON rejecting duplicate keys, surrogates, and excessive nesting."""
    if not isinstance(text, str):
        raise _StrictJsonError("JSON input must be a string")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _StrictJsonError(f"invalid UTF-8 string: {exc}") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_int=JsonNumber,
            parse_float=JsonNumber,
            parse_constant=_reject_constant,
        )
    except _StrictJsonError:
        raise
    except RecursionError as exc:
        raise _StrictJsonError("JSON nesting exceeds parser limit") from exc
    except Exception as exc:  # noqa: BLE001
        raise _StrictJsonError(f"malformed JSON: {exc}") from exc

    _validate_parsed_tree_iterative(parsed, max_depth=max_depth)
    return parsed


def _is_zero_lexeme(raw: str) -> bool:
    """Return True if a JSON number lexeme mathematically equals zero."""
    mantissa = raw.split("e", 1)[0].split("E", 1)[0]
    for ch in mantissa:
        if ch in "123456789":
            return False
    return True


def _trim_number_lexeme(raw: str) -> str:
    """Normalize redundant leading/trailing fractional zeros without altering value."""
    sign = ""
    body = raw
    if body.startswith("-"):
        sign = "-"
        body = body[1:]
    exp_part = ""
    for sep in ("e", "E"):
        if sep in body:
            body, exp_rest = body.split(sep, 1)
            exp_part = "e" + exp_rest
            break
    if "." in body:
        int_part, frac_part = body.split(".", 1)
        frac_part = frac_part.rstrip("0")
        body = f"{int_part}.{frac_part}" if frac_part else int_part
    return f"{sign}{body}{exp_part}"


def is_admissible_number(value: Any) -> bool:
    """Section 3.4: True iff JCS(float64(n)) has the same mathematical value as n."""
    if isinstance(value, bool):
        return False
    if isinstance(value, JsonNumber):
        raw = value.raw
    elif isinstance(value, int):
        # No exact finite IEEE-754 float64 exceeds 2**1024; avoids Python's
        # 4300-digit int-to-str conversion limit on huge integers.
        if value.bit_length() > 1024:
            return False
        raw = str(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            return False
        raw = str(value)
    else:
        return False

    if _is_zero_lexeme(raw):
        return True

    trimmed = _trim_number_lexeme(raw)
    if len(trimmed) > _MAX_SIGNIFICANT_LEXEME_CHARS:
        # No exact finite IEEE-754 double decimal expansion exceeds ~1075 chars.
        return False

    try:
        as_float = float(trimmed)
    except (ValueError, OverflowError):
        return False
    if not math.isfinite(as_float) or as_float == 0.0:
        return False

    try:
        jcs_text = jcs.canonicalize_str(as_float)
        with decimal.localcontext() as ctx:
            ctx.prec = max(len(trimmed) + 40, 120)
            ctx.Emax = 10000
            ctx.Emin = -10000
            return Decimal(trimmed) == Decimal(jcs_text)
    except Exception:  # noqa: BLE001
        return False


def _all_numbers_admissible(value: Any) -> bool:
    """Iterative check that every number in ``value`` is Section 3.4 admissible."""
    stack: List[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, bool) or node is None or isinstance(node, str):
            continue
        if isinstance(node, (JsonNumber, int, float)):
            if not is_admissible_number(node):
                return False
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
        else:
            return False
    return True


def _validate_dict_string_keys(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively ensure every mapping key in ``value`` is a valid UTF-8 ``str``."""
    stack: List[Tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"arguments nesting exceeds limit ({max_depth})")
        if isinstance(node, Mapping):
            for k, v in node.items():
                if not isinstance(k, str):
                    raise ValueError(
                        f"argument object keys must be strings, got {type(k).__name__}"
                    )
                try:
                    k.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"invalid UTF-8 key: {exc}") from exc
                stack.append((v, depth + 1))
        elif isinstance(node, (list, tuple)):
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            try:
                node.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"invalid UTF-8 string: {exc}") from exc


def _to_jcs_value(value: Any) -> Any:
    """Iteratively convert strict-parsed JSON values to plain objects for RFC 8785 JCS."""
    if isinstance(value, JsonNumber):
        f = value.to_float()
        if not math.isfinite(f):
            raise ValueError("non-finite number")
        return 0 if f == 0.0 else f
    if not isinstance(value, (list, dict)):
        return value

    root_out: Any = [] if isinstance(value, list) else {}
    stack: List[Tuple[Any, Any]] = [(value, root_out)]
    while stack:
        src, dst = stack.pop()
        if isinstance(src, list):
            for item in src:
                if isinstance(item, JsonNumber):
                    f = item.to_float()
                    if not math.isfinite(f):
                        raise ValueError("non-finite number")
                    dst.append(0 if f == 0.0 else f)
                elif isinstance(item, list):
                    child: List[Any] = []
                    dst.append(child)
                    stack.append((item, child))
                elif isinstance(item, dict):
                    child_d: Dict[str, Any] = {}
                    dst.append(child_d)
                    stack.append((item, child_d))
                else:
                    dst.append(item)
        else:
            for k, v in src.items():
                if isinstance(v, JsonNumber):
                    f = v.to_float()
                    if not math.isfinite(f):
                        raise ValueError("non-finite number")
                    dst[k] = 0 if f == 0.0 else f
                elif isinstance(v, list):
                    child_l: List[Any] = []
                    dst[k] = child_l
                    stack.append((v, child_l))
                elif isinstance(v, dict):
                    child_m: Dict[str, Any] = {}
                    dst[k] = child_m
                    stack.append((v, child_m))
                else:
                    dst[k] = v
    return root_out


def _jcs_bytes(value: Any) -> bytes:
    return jcs.canonicalize(_to_jcs_value(value))


def _as_exact_int(value: Any) -> Optional[int]:
    """Return int if ``value`` is a JSON integer without fraction/exponent (Section 3.2)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, JsonNumber):
        if not value.is_plain_integer_syntax:
            return None
        try:
            return value.to_int()
        except ValueError:
            return None
    if isinstance(value, int):
        return value
    return None


def _as_number_decimal(value: Any) -> Optional[Decimal]:
    if isinstance(value, bool):
        return None
    if isinstance(value, JsonNumber):
        if not is_admissible_number(value):
            return None
        if _is_zero_lexeme(value.raw):
            return Decimal(0)
        try:
            return Decimal(_trim_number_lexeme(value.raw))
        except Exception:  # noqa: BLE001
            return None
    if isinstance(value, (int, float)):
        if not is_admissible_number(value):
            return None
        return Decimal(str(value))
    return None


def _unwrap_number(num: JsonNumber) -> Any:
    if num.is_plain_integer_syntax:
        try:
            return num.to_int()
        except ValueError:
            # Exceeds Python's int_max_str_digits (4300); keep raw lexeme safely.
            return num.raw
    try:
        return num.to_float()
    except (ValueError, OverflowError):
        return num.raw


def _unwrap_plain(value: Any) -> Any:
    """Iteratively convert a strict-parsed tree to plain Python primitives."""
    if isinstance(value, JsonNumber):
        return _unwrap_number(value)
    if not isinstance(value, (list, dict)):
        return value

    root_out: Any = [] if isinstance(value, list) else {}
    stack: List[Tuple[Any, Any]] = [(value, root_out)]
    while stack:
        src, dst = stack.pop()
        if isinstance(src, list):
            for item in src:
                if isinstance(item, JsonNumber):
                    dst.append(_unwrap_number(item))
                elif isinstance(item, list):
                    child_l: List[Any] = []
                    dst.append(child_l)
                    stack.append((item, child_l))
                elif isinstance(item, dict):
                    child_d: Dict[str, Any] = {}
                    dst.append(child_d)
                    stack.append((item, child_d))
                else:
                    dst.append(item)
        else:
            for k, v in src.items():
                if isinstance(v, JsonNumber):
                    dst[k] = _unwrap_number(v)
                elif isinstance(v, list):
                    child_l2: List[Any] = []
                    dst[k] = child_l2
                    stack.append((v, child_l2))
                elif isinstance(v, dict):
                    child_d2: Dict[str, Any] = {}
                    dst[k] = child_d2
                    stack.append((v, child_d2))
                else:
                    dst[k] = v
    return root_out


# ---------------------------------------------------------------------------
# Base64url, JWK, and cryptographic helpers
# ---------------------------------------------------------------------------


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text or not _B64URL_RE.match(text):
        raise ValueError("invalid base64url characters")
    if len(text) % 4 == 1:
        raise ValueError("invalid base64url length")
    pad = "=" * ((4 - len(text) % 4) % 4)
    raw = base64.urlsafe_b64decode((text + pad).encode("ascii"))
    if _b64u_encode(raw) != text:
        raise ValueError("non-canonical base64url padding bits")
    return raw


def _sha256_b64u(data: bytes) -> str:
    return _b64u_encode(hashlib.sha256(data).digest())


def ed25519_public_jwk(key: Union[Ed25519PrivateKey, Ed25519PublicKey]) -> Dict[str, str]:
    """Export an Ed25519 key as an RFC 8037 OKP public JWK."""
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u_encode(raw)}


def _validate_public_jwk(jwk: Any) -> Tuple[Optional[Ed25519PublicKey], Optional[str]]:
    """Validate a public JWK (no private parameters) and load an Ed25519 key."""
    if not isinstance(jwk, dict):
        return None, "cnf.jwk must be a JSON object"
    if any(param in jwk for param in _PRIVATE_JWK_PARAMS):
        return None, "cnf.jwk must not contain private key parameters"
    kty = jwk.get("kty")
    crv = jwk.get("crv")
    x = jwk.get("x")
    if kty != "OKP" or crv != "Ed25519" or not isinstance(x, str):
        return None, "unsupported or malformed public JWK"
    try:
        raw = _b64u_decode(x)
    except ValueError as exc:
        return None, f"malformed JWK x coordinate: {exc}"
    if len(raw) != 32:
        return None, "Ed25519 JWK x coordinate must decode to 32 bytes"
    try:
        pub = Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:  # noqa: BLE001
        return None, f"invalid Ed25519 public key: {exc}"
    return pub, None


def _alg_matches_jwk(alg: str, jwk: Mapping[str, Any]) -> bool:
    if alg == "Ed25519":
        return jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519"
    return False


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 SHA-256 JWK Thumbprint (base64url without padding)."""
    kty = jwk.get("kty")
    if kty == "OKP":
        members = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif kty == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "RSA":
        members = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise ValueError(f"unsupported JWK kty for thumbprint: {kty!r}")
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _sha256_b64u(canonical)


def jwk_thumbprint_uri(jwk: Mapping[str, Any]) -> str:
    """RFC 9278 SHA-256 JWK Thumbprint URI."""
    return JWK_THUMBPRINT_URI_PREFIX + jwk_thumbprint(jwk)


def _split_jws_compact(token: str) -> Tuple[str, str, str, bytes]:
    if not isinstance(token, str):
        raise ValueError("JWS must be a string")
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise ValueError(
            "JWS compact serialization requires 3 dot-separated parts with non-empty header and payload"
        )
    h_b64, p_b64, s_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    return h_b64, p_b64, s_b64, signing_input


def _parse_jws_header(
    header_b64: str,
    *,
    expected_typ: str,
    allowed_algs: Iterable[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        raw_bytes = _b64u_decode(header_b64)
        header = parse_strict_json(raw_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return None, f"malformed JWS protected header: {exc}"
    if not isinstance(header, dict):
        return None, "JWS protected header must be a JSON object"

    alg = header.get("alg")
    if not isinstance(alg, str) or alg == "none" or alg not in allowed_algs:
        return None, f"disallowed or missing JWS alg: {alg!r}"

    typ = header.get("typ")
    if typ != expected_typ:
        return None, f"expected JWS typ {expected_typ!r}, got {typ!r}"

    if "kid" in header:
        kid = header["kid"]
        if not isinstance(kid, str) or not kid:
            return None, "JWS kid header must be a non-empty string"

    if "crit" in header:
        crit = header["crit"]
        if (
            not isinstance(crit, list)
            or not crit
            or not all(isinstance(item, str) and bool(item) for item in crit)
        ):
            return None, "crit header must be a non-empty array of strings"
        if len(set(crit)) != len(crit):
            return None, "crit header contains duplicate entries"
        for item in crit:
            if item not in _UNDERSTOOD_CRIT_HEADERS or item not in header:
                return None, f"unsupported crit header parameter: {item!r}"

    return header, None


def _verify_ed25519_jws(pub: Ed25519PublicKey, signing_input: bytes, sig_b64: str) -> bool:
    try:
        sig = _b64u_decode(sig_b64)
    except ValueError:
        return False
    if len(sig) != 64:
        return False
    try:
        pub.verify(sig, signing_input)
        return True
    except InvalidSignature:
        return False


def _sign_ed25519_jws(
    priv: Ed25519PrivateKey,
    *,
    typ: str,
    payload: Mapping[str, Any],
    extra_headers: Optional[Mapping[str, Any]] = None,
) -> str:
    header: Dict[str, Any] = {"alg": "Ed25519", "typ": typ}
    if extra_headers:
        header.update(extra_headers)
    h_b64 = _b64u_encode(jcs.canonicalize(header))
    p_b64 = _b64u_encode(jcs.canonicalize(dict(payload)))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    s_b64 = _b64u_encode(priv.sign(signing_input))
    return f"{h_b64}.{p_b64}.{s_b64}"


# ---------------------------------------------------------------------------
# Constraint validation, evaluation, and subsumption (Section 3.3, 3.4, 4.5)
# ---------------------------------------------------------------------------


def _normalize_constraint_map(cmap: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Section 3.3: an empty constraint map is equivalent to ``{"*": wildcard}``."""
    if not cmap:
        return {"*": {"constraint_type": "wildcard"}}
    return dict(cmap)


def _validate_constraint(
    constraint: Any,
    *,
    max_depth: int,
    depth: int = 1,
    allow_optional: bool = True,
    key_name: Optional[str] = None,
) -> Optional[str]:
    """Validate well-formedness and depth of one constraint (Section 3.4)."""
    if depth > max_depth:
        return f"constraint depth exceeds MAX_CONSTRAINT_DEPTH ({max_depth})"
    if not isinstance(constraint, dict):
        return "constraint must be a JSON object"

    ctype = constraint.get("constraint_type")
    if not isinstance(ctype, str) or ctype not in _CORE_CONSTRAINT_TYPES:
        return f"unrecognized or missing constraint_type: {ctype!r}"

    if key_name == "*":
        if ctype != "wildcard":
            return '"*" entry must use constraint_type "wildcard"'
        if "optional" in constraint:
            return '"*" entry must not carry "optional"'

    if "optional" in constraint:
        if not allow_optional:
            return '"optional" is only permitted on top-level constraint map entries'
        if not isinstance(constraint["optional"], bool):
            return '"optional" must be a boolean'

    allowed_extra: Set[str]
    if ctype == "exact":
        allowed_extra = {"value"}
    elif ctype == "range":
        allowed_extra = {"min", "max", "min_inclusive", "max_inclusive"}
    elif ctype == "one_of":
        allowed_extra = {"values"}
    elif ctype == "not_one_of":
        allowed_extra = {"excluded"}
    elif ctype == "contains":
        allowed_extra = {"required"}
    elif ctype == "subset":
        allowed_extra = {"allowed"}
    elif ctype == "wildcard":
        allowed_extra = set()
    else:  # all / any
        allowed_extra = {"constraints"}

    permitted_keys = (
        allowed_extra | {"constraint_type"} | ({"optional"} if allow_optional else set())
    )
    unknown = set(constraint.keys()) - permitted_keys
    if unknown:
        return f"unexpected members in {ctype!r} constraint: {sorted(unknown)}"

    if ctype == "exact":
        if "value" not in constraint:
            return 'exact constraint requires "value"'
        val = constraint["value"]
        if isinstance(val, (list, dict)):
            return 'exact "value" must be a scalar (string, number, boolean, or null)'
        if not _all_numbers_admissible(val):
            return 'exact "value" contains an inadmissible number'
        return None

    if ctype == "range":
        has_min = "min" in constraint
        has_max = "max" in constraint
        if "min_inclusive" in constraint:
            if not has_min:
                return '"min_inclusive" requires "min"'
            if not isinstance(constraint["min_inclusive"], bool):
                return '"min_inclusive" must be a boolean'
        if "max_inclusive" in constraint:
            if not has_max:
                return '"max_inclusive" requires "max"'
            if not isinstance(constraint["max_inclusive"], bool):
                return '"max_inclusive" must be a boolean'
        min_dec: Optional[Decimal] = None
        max_dec: Optional[Decimal] = None
        if has_min:
            min_dec = _as_number_decimal(constraint["min"])
            if min_dec is None:
                return 'range "min" must be an admissible number'
        if has_max:
            max_dec = _as_number_decimal(constraint["max"])
            if max_dec is None:
                return 'range "max" must be an admissible number'
        if min_dec is not None and max_dec is not None and min_dec > max_dec:
            return 'range "min" must not be greater than "max"'
        return None

    if ctype == "one_of":
        vals = constraint.get("values")
        if not isinstance(vals, list) or not vals:
            return 'one_of "values" must be a non-empty array'
        if not _all_numbers_admissible(vals):
            return 'one_of "values" contains an inadmissible number'
        return None

    if ctype == "not_one_of":
        vals = constraint.get("excluded")
        if not isinstance(vals, list):
            return 'not_one_of "excluded" must be an array'
        if not _all_numbers_admissible(vals):
            return 'not_one_of "excluded" contains an inadmissible number'
        return None

    if ctype == "contains":
        vals = constraint.get("required")
        if not isinstance(vals, list):
            return 'contains "required" must be an array'
        if not _all_numbers_admissible(vals):
            return 'contains "required" contains an inadmissible number'
        return None

    if ctype == "subset":
        vals = constraint.get("allowed")
        if not isinstance(vals, list):
            return 'subset "allowed" must be an array'
        if not _all_numbers_admissible(vals):
            return 'subset "allowed" contains an inadmissible number'
        return None

    if ctype == "wildcard":
        return None

    # all / any
    clauses = constraint.get("constraints")
    if not isinstance(clauses, list) or not clauses:
        return f'{ctype} "constraints" must be a non-empty array'
    for sub in clauses:
        err = _validate_constraint(sub, max_depth=max_depth, depth=depth + 1, allow_optional=False)
        if err is not None:
            return err
    return None


def _validate_tools_constraints(tools: Mapping[str, Any], *, max_depth: int) -> Optional[str]:
    if not isinstance(tools, Mapping):
        return "tools must be a JSON object"
    for tool_name, cmap in tools.items():
        if not isinstance(tool_name, str):
            return "tool names must be strings"
        if not isinstance(cmap, dict):
            return f"constraint map for tool {tool_name!r} must be a JSON object"
        for arg_name, constraint in cmap.items():
            if not isinstance(arg_name, str):
                return f"tool {tool_name!r}: argument names must be strings"
            err = _validate_constraint(
                constraint,
                max_depth=max_depth,
                depth=1,
                allow_optional=True,
                key_name=arg_name,
            )
            if err is not None:
                return f"tool {tool_name!r} arg {arg_name!r}: {err}"
    return None


def _range_accepts_decimal(constraint: Mapping[str, Any], val: Decimal) -> bool:
    if "min" in constraint:
        lo = _as_number_decimal(constraint["min"])
        if lo is None:
            return False
        lo_inc = constraint.get("min_inclusive", True)
        if lo_inc:
            if val < lo:
                return False
        else:
            if val <= lo:
                return False
    if "max" in constraint:
        hi = _as_number_decimal(constraint["max"])
        if hi is None:
            return False
        hi_inc = constraint.get("max_inclusive", True)
        if hi_inc:
            if val > hi:
                return False
        else:
            if val >= hi:
                return False
    return True


def _check_constraint(constraint: Mapping[str, Any], value: Any) -> bool:
    """Evaluate a core constraint's ``check`` predicate (Section 3.4)."""
    ctype = constraint["constraint_type"]
    if ctype == "wildcard":
        return True
    if ctype == "exact":
        return _jcs_bytes(value) == _jcs_bytes(constraint["value"])
    if ctype == "range":
        val_dec = _as_number_decimal(value)
        if val_dec is None:
            return False
        return _range_accepts_decimal(constraint, val_dec)
    if ctype == "one_of":
        target = _jcs_bytes(value)
        return any(_jcs_bytes(item) == target for item in constraint["values"])
    if ctype == "not_one_of":
        target = _jcs_bytes(value)
        return all(_jcs_bytes(item) != target for item in constraint["excluded"])
    if ctype == "contains":
        if not isinstance(value, list):
            return False
        arg_set = {_jcs_bytes(item) for item in value}
        req_set = {_jcs_bytes(item) for item in constraint["required"]}
        return req_set.issubset(arg_set)
    if ctype == "subset":
        if not isinstance(value, list):
            return False
        arg_set = {_jcs_bytes(item) for item in value}
        allowed_set = {_jcs_bytes(item) for item in constraint["allowed"]}
        return arg_set.issubset(allowed_set)
    if ctype == "all":
        return all(_check_constraint(sub, value) for sub in constraint["constraints"])
    if ctype == "any":
        return any(_check_constraint(sub, value) for sub in constraint["constraints"])
    return False


def _subsumes(parent: Mapping[str, Any], derived: Mapping[str, Any]) -> bool:
    """Section 4.5 normative subsumption table (``derived <= parent``)."""
    pt = parent["constraint_type"]
    dt = derived["constraint_type"]

    if pt == "wildcard":
        return True

    if pt == "exact":
        if dt != "exact":
            return False
        return _jcs_bytes(parent["value"]) == _jcs_bytes(derived["value"])

    if pt == "range":
        if dt == "exact":
            val_dec = _as_number_decimal(derived["value"])
            if val_dec is None:
                return False
            return _range_accepts_decimal(parent, val_dec)
        if dt == "range":
            if "min" in parent:
                if "min" not in derived:
                    return False
                p_min = _as_number_decimal(parent["min"])
                d_min = _as_number_decimal(derived["min"])
                if p_min is None or d_min is None:
                    return False
                if d_min < p_min:
                    return False
                if d_min == p_min:
                    p_inc = parent.get("min_inclusive", True)
                    d_inc = derived.get("min_inclusive", True)
                    if d_inc and not p_inc:
                        return False
            if "max" in parent:
                if "max" not in derived:
                    return False
                p_max = _as_number_decimal(parent["max"])
                d_max = _as_number_decimal(derived["max"])
                if p_max is None or d_max is None:
                    return False
                if d_max > p_max:
                    return False
                if d_max == p_max:
                    p_inc = parent.get("max_inclusive", True)
                    d_inc = derived.get("max_inclusive", True)
                    if d_inc and not p_inc:
                        return False
            return True
        return False

    if pt == "one_of":
        parent_set = {_jcs_bytes(v) for v in parent["values"]}
        if dt == "one_of":
            derived_vals = derived["values"]
            if not derived_vals:
                return False
            derived_set = {_jcs_bytes(v) for v in derived_vals}
            return derived_set.issubset(parent_set)
        if dt == "exact":
            return _jcs_bytes(derived["value"]) in parent_set
        return False

    if pt == "not_one_of":
        if dt != "not_one_of":
            return False
        parent_set = {_jcs_bytes(v) for v in parent["excluded"]}
        derived_set = {_jcs_bytes(v) for v in derived["excluded"]}
        return parent_set.issubset(derived_set)

    if pt == "contains":
        if dt != "contains":
            return False
        parent_set = {_jcs_bytes(v) for v in parent["required"]}
        derived_set = {_jcs_bytes(v) for v in derived["required"]}
        return parent_set.issubset(derived_set)

    if pt == "subset":
        if dt != "subset":
            return False
        parent_set = {_jcs_bytes(v) for v in parent["allowed"]}
        derived_set = {_jcs_bytes(v) for v in derived["allowed"]}
        return derived_set.issubset(parent_set)

    if pt == "all":
        if dt != "all":
            return False
        p_clauses = parent["constraints"]
        d_clauses = derived["constraints"]
        if not p_clauses or not d_clauses:
            return False
        return all(any(_subsumes(cp, cd) for cd in d_clauses) for cp in p_clauses)

    if pt == "any":
        if dt != "any":
            return False
        p_clauses = parent["constraints"]
        d_clauses = derived["constraints"]
        if not p_clauses or not d_clauses:
            return False
        return all(any(_subsumes(cp, cd) for cp in p_clauses) for cd in d_clauses)

    return False


def _check_capability_monotonicity(
    parent_tools: Mapping[str, Any],
    child_tools: Mapping[str, Any],
) -> Optional[Tuple[str, str]]:
    """Section 4.5 / Step 4p check. Returns ``(step, reason)`` on failure else None."""
    for t_name, c_raw_map in child_tools.items():
        if t_name not in parent_tools:
            return "4p1", f"child adds unauthorized tool {t_name!r}"

        p_map = _normalize_constraint_map(parent_tools[t_name])
        c_map = _normalize_constraint_map(c_raw_map)
        p_has_star = "*" in p_map
        c_has_star = "*" in c_map

        if c_has_star and not p_has_star:
            return "4p2", f"child adds '*' to tool {t_name!r}"
        for k in c_map:
            if k == "*":
                continue
            if k not in p_map and not p_has_star:
                return "4p2", f"child adds unnamed key {k!r} to closed tool {t_name!r}"
        for k, p_c in p_map.items():
            if k == "*":
                continue
            if k not in c_map:
                p_opt = bool(p_c.get("optional", False))
                if not p_opt or c_has_star:
                    return (
                        "4p2",
                        f"child omits key {k!r} on tool {t_name!r} without permitted narrowing",
                    )

        for k in c_map:
            if k == "*":
                continue
            if k in p_map:
                p_opt = bool(p_map[k].get("optional", False))
                c_opt = bool(c_map[k].get("optional", False))
                if not p_opt and c_opt:
                    return "4p3", f"child weakens required key {k!r} to optional"

        for k, c_c in c_map.items():
            if k == "*":
                p_c = p_map["*"]
            else:
                p_c = p_map[k] if k in p_map else p_map["*"]
            if not _subsumes(p_c, c_c):
                return "4p4", f"child constraint for {t_name!r}.{k!r} does not attenuate parent"

    return None


# ---------------------------------------------------------------------------
# Public data structures
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TrustAnchor:
    """A configured root issuer URI and its public JWK."""

    iss: str
    jwk: Dict[str, Any]
    kid: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class VerificationParams:
    """Enforcement-point limits and defaults for Section 8 verification."""

    max_iat_skew: int = DEFAULT_MAX_IAT_SKEW
    max_token_lifetime: int = DEFAULT_MAX_TOKEN_LIFETIME
    max_delegation_depth: int = DEFAULT_MAX_DELEGATION_DEPTH
    max_constraint_depth: int = DEFAULT_MAX_CONSTRAINT_DEPTH
    max_token_size: int = DEFAULT_MAX_TOKEN_SIZE
    max_chain_size: int = DEFAULT_MAX_CHAIN_SIZE
    pop_window: int = DEFAULT_POP_WINDOW
    audience: Optional[str] = None
    allowed_algs: frozenset[str] = DEFAULT_ALLOWED_ALGS


@dataclasses.dataclass(frozen=True)
class VerificationPolicy:
    """Per-invocation enforcement policy options (Section 7.2, 7.3, 9.5).

    ``track_pop_jti`` is on by default: a PoP whose ``jti`` was accepted
    before is refused (step 7i). :func:`verify_presentation` then needs a
    ``replay_store`` (a :class:`PopReplayStore` keeps each ``jti`` only
    while its PoP could still be accepted). Turn it off only for a one-off
    check that keeps no state.
    """

    require_chain_aud: bool = False
    require_pop_aud: bool = False
    nonce: Optional[str] = None
    accepted_nonces: Optional[frozenset[str]] = None
    track_pop_jti: bool = True


@dataclasses.dataclass(frozen=True)
class VerifiedJwsToken:
    """One verified AAT token in a root-to-leaf chain."""

    compact: str
    signing_input: bytes
    header: Dict[str, Any]
    claims: Dict[str, Any]
    tools: Dict[str, Dict[str, Any]]

    @property
    def jti(self) -> str:
        return str(self.claims["jti"])

    @property
    def iss(self) -> str:
        return str(self.claims["iss"])

    @property
    def iat(self) -> int:
        return int(self.claims["iat"])

    @property
    def exp(self) -> int:
        return int(self.claims["exp"])

    @property
    def del_depth(self) -> int:
        return int(self.claims["del_depth"])

    @property
    def del_max_depth(self) -> int:
        return int(self.claims["del_max_depth"])

    @property
    def cnf_jwk(self) -> Dict[str, Any]:
        return dict(self.claims["cnf"]["jwk"])

    @property
    def signing_input_hash(self) -> str:
        return _sha256_b64u(self.signing_input)


@dataclasses.dataclass(frozen=True)
class AatJwsResult:
    """Outcome of Section 8 verification."""

    verdict: str  # "PERMIT" or "DENY"
    step: Optional[str] = None
    reason: Optional[str] = None
    chain: Tuple[VerifiedJwsToken, ...] = ()
    pop_claims: Optional[Dict[str, Any]] = None

    @property
    def allowed(self) -> bool:
        return self.verdict == "PERMIT"

    @property
    def root(self) -> Optional[VerifiedJwsToken]:
        return self.chain[0] if self.chain else None

    @property
    def leaf(self) -> Optional[VerifiedJwsToken]:
        return self.chain[-1] if self.chain else None


# ---------------------------------------------------------------------------
# Token minting, derivation, and PoP signing (Section 6 & Section 7)
# ---------------------------------------------------------------------------


def _validate_aud_arg(aud: Optional[Union[str, Sequence[str]]]) -> Optional[Union[str, List[str]]]:
    if aud is None:
        return None
    if isinstance(aud, str):
        if not aud:
            raise ValueError("aud must not be an empty string")
        return aud
    if isinstance(aud, Sequence) and not isinstance(aud, (bytes, bytearray)):
        items = list(aud)
        if not items or not all(isinstance(a, str) and bool(a) for a in items):
            raise ValueError("aud array must contain non-empty strings")
        return items
    raise ValueError("aud must be a string or sequence of strings")


def _strict_tools_copy(tools: Mapping[str, Mapping[str, Any]]) -> Dict[str, Any]:
    if not isinstance(tools, Mapping):
        raise ValueError("tools must be a mapping")
    _validate_dict_string_keys(tools)
    try:
        parsed = parse_strict_json(json.dumps(dict(tools), allow_nan=False))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"tools is not valid JSON: {exc}") from exc
    err = _validate_tools_constraints(parsed, max_depth=DEFAULT_MAX_CONSTRAINT_DEPTH)
    if err is not None:
        raise ValueError(f"invalid tools constraint map: {err}")
    return parsed


def mint_root_token(
    root_private_key: Ed25519PrivateKey,
    *,
    iss: str,
    holder_jwk: Mapping[str, Any],
    tools: Mapping[str, Mapping[str, Any]],
    iat: Optional[int] = None,
    exp: Optional[int] = None,
    ttl_seconds: int = 3600,
    del_max_depth: int = 3,
    aud: Optional[Union[str, Sequence[str]]] = None,
    jti: Optional[str] = None,
    extra_claims: Optional[Mapping[str, Any]] = None,
    extra_auth_details: Optional[Sequence[Mapping[str, Any]]] = None,
) -> str:
    """Mint a Section 3 / Section 6.1.3 AAT -02 root token (``alg: Ed25519``)."""
    if not _is_uri(iss):
        raise ValueError(f"iss must be a valid URI: {iss!r}")

    issued = int(time.time()) if iat is None else _require_int("iat", iat)
    if exp is None:
        ttl = _require_int("ttl_seconds", ttl_seconds)
        expires = issued + ttl
    else:
        expires = _require_int("exp", exp)
    if expires <= issued:
        raise ValueError("exp must be strictly greater than iat")

    max_depth = _require_int("del_max_depth", del_max_depth)
    if max_depth < 0 or max_depth > DEFAULT_MAX_DELEGATION_DEPTH:
        raise ValueError(f"del_max_depth must be between 0 and {DEFAULT_MAX_DELEGATION_DEPTH}")

    pub_ok, err = _validate_public_jwk(dict(holder_jwk))
    if pub_ok is None:
        raise ValueError(f"invalid holder_jwk: {err}")

    _strict_tools_copy(tools)
    norm_aud = _validate_aud_arg(aud)

    if jti is not None and (not isinstance(jti, str) or not jti):
        raise ValueError("jti must be a non-empty string")

    auth_details: List[Dict[str, Any]] = [{"type": AAT_AUTH_DETAIL_TYPE, "tools": dict(tools)}]
    if extra_auth_details:
        for entry in extra_auth_details:
            if not isinstance(entry, Mapping):
                raise ValueError("extra_auth_details entries must be mappings")
            if entry.get("type") == AAT_AUTH_DETAIL_TYPE:
                raise ValueError(
                    "root token must contain exactly one attenuating_agent_token entry"
                )
            auth_details.append(dict(entry))

    payload: Dict[str, Any] = {
        "jti": jti or str(uuid.uuid4()),
        "iss": iss,
        "iat": issued,
        "exp": expires,
        "del_depth": 0,
        "del_max_depth": max_depth,
        "cnf": {"jwk": dict(holder_jwk)},
        "authorization_details": auth_details,
    }
    if norm_aud is not None:
        payload["aud"] = norm_aud
    if extra_claims:
        if "par_hash" in extra_claims:
            raise ValueError("root token must not carry par_hash")
        for k, v in extra_claims.items():
            if k not in payload:
                payload[k] = v

    return _sign_ed25519_jws(root_private_key, typ=AAT_TYP, payload=payload)


def derive_token(
    parent_compact: str,
    parent_holder_private_key: Ed25519PrivateKey,
    *,
    holder_jwk: Mapping[str, Any],
    tools: Mapping[str, Mapping[str, Any]],
    iat: Optional[int] = None,
    exp: Optional[int] = None,
    del_max_depth: Optional[int] = None,
    aud: Optional[Union[str, Sequence[str]]] = None,
    jti: Optional[str] = None,
    extra_claims: Optional[Mapping[str, Any]] = None,
    enforce_attenuation: bool = True,
) -> str:
    """Derive a narrowed Section 6.2 AAT -02 child token offline.

    By default ``enforce_attenuation=True`` refuses to mint any child token that
    widens its parent's tools or constraints (Section 4.5).
    """
    _, p_b64, _, parent_signing_input = _split_jws_compact(parent_compact)
    parent_claims = parse_strict_json(_b64u_decode(p_b64).decode("utf-8"))
    if not isinstance(parent_claims, dict):
        raise ValueError("parent payload must be a JSON object")

    parent_depth = _as_exact_int(parent_claims.get("del_depth"))
    parent_max_depth = _as_exact_int(parent_claims.get("del_max_depth"))
    parent_iat = _as_exact_int(parent_claims.get("iat"))
    parent_exp = _as_exact_int(parent_claims.get("exp"))
    if parent_depth is None or parent_max_depth is None or parent_iat is None or parent_exp is None:
        raise ValueError("parent token missing required depth or time claims")

    child_depth = parent_depth + 1
    if child_depth > parent_max_depth:
        raise ValueError(f"cannot derive past parent del_max_depth ({parent_max_depth})")

    child_max_depth = (
        parent_max_depth if del_max_depth is None else _require_int("del_max_depth", del_max_depth)
    )
    if child_max_depth < child_depth or child_max_depth > parent_max_depth:
        raise ValueError(
            "child del_max_depth must be between child del_depth and parent del_max_depth"
        )

    issued = max(int(time.time()), parent_iat) if iat is None else _require_int("iat", iat)
    if issued < parent_iat:
        raise ValueError("child iat must not precede parent iat")
    expires = parent_exp if exp is None else _require_int("exp", exp)
    if expires > parent_exp or expires <= issued:
        raise ValueError("child exp must satisfy child.iat < child.exp <= parent.exp")

    parent_cnf = parent_claims.get("cnf")
    if not isinstance(parent_cnf, dict) or not isinstance(parent_cnf.get("jwk"), dict):
        raise ValueError("parent token missing cnf.jwk")
    parent_jwk = parent_cnf["jwk"]
    parent_pub, p_jwk_err = _validate_public_jwk(parent_jwk)
    if parent_pub is None:
        raise ValueError(f"invalid parent cnf.jwk: {p_jwk_err}")

    expected_signer_jwk = ed25519_public_jwk(parent_holder_private_key)
    if (
        expected_signer_jwk["x"] != parent_jwk.get("x")
        or expected_signer_jwk["kty"] != parent_jwk.get("kty")
        or expected_signer_jwk["crv"] != parent_jwk.get("crv")
    ):
        raise ValueError("parent_holder_private_key does not match parent.cnf.jwk")

    pub_ok, err = _validate_public_jwk(dict(holder_jwk))
    if pub_ok is None:
        raise ValueError(f"invalid holder_jwk: {err}")

    parsed_child_tools = _strict_tools_copy(tools)
    if enforce_attenuation:
        parent_tools, p_ad_err = _extract_aat_detail(parent_claims.get("authorization_details"))
        if parent_tools is None:
            raise ValueError(f"parent authorization_details invalid: {p_ad_err}")
        p_c_err = _validate_tools_constraints(parent_tools, max_depth=DEFAULT_MAX_CONSTRAINT_DEPTH)
        if p_c_err is not None:
            raise ValueError(f"parent constraints invalid: {p_c_err}")
        mono_err = _check_capability_monotonicity(parent_tools, parsed_child_tools)
        if mono_err is not None:
            step, reason = mono_err
            raise ValueError(f"derived token widens parent ({step}): {reason}")

    norm_aud = _validate_aud_arg(aud)
    if jti is not None and (not isinstance(jti, str) or not jti):
        raise ValueError("jti must be a non-empty string")

    payload: Dict[str, Any] = {
        "jti": jti or str(uuid.uuid4()),
        "iss": jwk_thumbprint_uri(parent_jwk),
        "iat": issued,
        "exp": expires,
        "del_depth": child_depth,
        "del_max_depth": child_max_depth,
        "par_hash": _sha256_b64u(parent_signing_input),
        "cnf": {"jwk": dict(holder_jwk)},
        "authorization_details": [{"type": AAT_AUTH_DETAIL_TYPE, "tools": dict(tools)}],
    }
    if norm_aud is not None:
        payload["aud"] = norm_aud
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in payload:
                payload[k] = v

    return _sign_ed25519_jws(parent_holder_private_key, typ=AAT_TYP, payload=payload)


def sign_pop_jwt(
    leaf_compact: str,
    leaf_holder_private_key: Ed25519PrivateKey,
    *,
    tool: str,
    args: Mapping[str, Any],
    iat: Optional[int] = None,
    aat_aud: Optional[str] = None,
    nonce: Optional[str] = None,
    jti: Optional[str] = None,
) -> str:
    """Sign a Section 7.2 AAT -02 PoP JWT (``typ: aat-pop+jwt``)."""
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool must be a non-empty string")
    if not isinstance(args, Mapping):
        raise ValueError("args must be a mapping")
    _validate_dict_string_keys(args)
    try:
        parsed_args = parse_strict_json(json.dumps(dict(args), allow_nan=False))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"args is not valid JSON: {exc}") from exc
    if not _all_numbers_admissible(parsed_args):
        raise ValueError("args contains an inadmissible number (Section 3.4)")

    _, p_b64, _, leaf_signing_input = _split_jws_compact(leaf_compact)
    leaf_claims = parse_strict_json(_b64u_decode(p_b64).decode("utf-8"))
    if not isinstance(leaf_claims, dict) or not isinstance(leaf_claims.get("jti"), str):
        raise ValueError("leaf token missing string jti")
    leaf_cnf = leaf_claims.get("cnf")
    if not isinstance(leaf_cnf, dict) or not isinstance(leaf_cnf.get("jwk"), dict):
        raise ValueError("leaf token missing cnf.jwk")
    leaf_jwk = leaf_cnf["jwk"]
    expected_signer_jwk = ed25519_public_jwk(leaf_holder_private_key)
    if (
        expected_signer_jwk["x"] != leaf_jwk.get("x")
        or expected_signer_jwk["kty"] != leaf_jwk.get("kty")
        or expected_signer_jwk["crv"] != leaf_jwk.get("crv")
    ):
        raise ValueError("leaf_holder_private_key does not match leaf.cnf.jwk")

    issued = int(time.time()) if iat is None else _require_int("iat", iat)
    if jti is not None and (not isinstance(jti, str) or not jti):
        raise ValueError("jti must be a non-empty string")
    if aat_aud is not None and (not isinstance(aat_aud, str) or not aat_aud):
        raise ValueError("aat_aud must be a non-empty string")
    if nonce is not None and (not isinstance(nonce, str) or not nonce):
        raise ValueError("nonce must be a non-empty string")

    payload: Dict[str, Any] = {
        "jti": jti or str(uuid.uuid4()),
        "iat": issued,
        "aat_id": leaf_claims["jti"],
        "aat_hash": _sha256_b64u(leaf_signing_input),
        "aat_tool": tool,
        "hta": dict(args),
    }
    if aat_aud is not None:
        payload["aat_aud"] = aat_aud
    if nonce is not None:
        payload["nonce"] = nonce

    return _sign_ed25519_jws(leaf_holder_private_key, typ=AAT_POP_TYP, payload=payload)


# ---------------------------------------------------------------------------
# Section 8 Chain Verification Algorithm
# ---------------------------------------------------------------------------


def _extract_untrusted_jti(compact: str) -> Optional[str]:
    """Step 2c: minimal extraction of top-level string ``jti`` before sig verify."""
    try:
        _, p_b64, _, _ = _split_jws_compact(compact)
        raw = _b64u_decode(p_b64).decode("utf-8")
        obj = json.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(obj, dict):
        return None
    jti = obj.get("jti")
    if not isinstance(jti, str):
        return None
    return jti


def _extract_aat_detail(
    auth_details: Any,
    *,
    require_non_empty: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not isinstance(auth_details, list):
        return None, "authorization_details must be an array"
    if require_non_empty and not auth_details:
        return None, "authorization_details must be non-empty"
    aat_entries: List[Dict[str, Any]] = []
    for entry in auth_details:
        if isinstance(entry, dict) and entry.get("type") == AAT_AUTH_DETAIL_TYPE:
            aat_entries.append(entry)
    if len(aat_entries) != 1:
        return (
            None,
            f"expected exactly 1 {AAT_AUTH_DETAIL_TYPE!r} entry, found {len(aat_entries)}",
        )
    entry = aat_entries[0]
    tools = entry.get("tools")
    if not isinstance(tools, dict):
        return None, "attenuating_agent_token entry must have a JSON object 'tools' member"
    if not all(isinstance(v, dict) for v in tools.values()):
        return None, "every entry in 'tools' must be a JSON object"
    return tools, None


def _is_uri(value: Any) -> bool:
    return isinstance(value, str) and bool(_URI_RE.match(value))


def _verify_root_step(
    root_compact: str,
    *,
    trust_anchors: Sequence[TrustAnchor],
    moment: int,
    cfg: VerificationParams,
) -> Tuple[
    Optional[VerifiedJwsToken],
    Optional[Dict[str, Any]],
    Optional[Dict[str, Any]],
    Optional[Ed25519PublicKey],
    Optional[Dict[str, Any]],
    Optional[Tuple[str, str]],
]:
    """Run Section 8 Step 3 on one root token.

    Returns ``(verified_token, raw_claims, raw_tools, holder_pub, holder_jwk, err)``.
    """
    try:
        r_h_b64, r_p_b64, r_s_b64, r_signing_input = _split_jws_compact(root_compact)
    except ValueError as exc:
        return None, None, None, None, None, ("3a", f"malformed root JWS: {exc}")

    root_header, h_err = _parse_jws_header(
        r_h_b64, expected_typ=AAT_TYP, allowed_algs=cfg.allowed_algs
    )
    if root_header is None:
        return None, None, None, None, None, ("3a", h_err or "invalid root header")

    root_alg = root_header["alg"]
    root_kid = root_header.get("kid")

    alg_compatible: List[Tuple[TrustAnchor, Ed25519PublicKey]] = []
    for anchor in trust_anchors:
        if not _alg_matches_jwk(root_alg, anchor.jwk):
            continue
        pub, jwk_err = _validate_public_jwk(anchor.jwk)
        if pub is not None and jwk_err is None:
            alg_compatible.append((anchor, pub))

    if not alg_compatible:
        return (
            None,
            None,
            None,
            None,
            None,
            ("3a", f"no trust anchor key compatible with alg {root_alg!r}"),
        )

    if isinstance(root_kid, str):
        candidate_anchors = [
            (a, pub) for a, pub in alg_compatible if a.kid is None or a.kid == root_kid
        ]
        if not candidate_anchors:
            return (
                None,
                None,
                None,
                None,
                None,
                ("3b", f"no trust anchor matches kid {root_kid!r}"),
            )
    else:
        candidate_anchors = alg_compatible

    # Step 3b: Verify signature against ALL matching anchors (handles same-key multi-iss).
    verifying_anchors = [
        anchor
        for anchor, pub in candidate_anchors
        if _verify_ed25519_jws(pub, r_signing_input, r_s_b64)
    ]
    if not verifying_anchors:
        return (
            None,
            None,
            None,
            None,
            None,
            ("3b", "root token signature failed against all trust anchors"),
        )

    try:
        root_claims = parse_strict_json(_b64u_decode(r_p_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return None, None, None, None, None, ("3b", f"root claims failed strict JSON parse: {exc}")
    if not isinstance(root_claims, dict):
        return None, None, None, None, None, ("3b", "root payload must be a JSON object")

    root_iat = _as_exact_int(root_claims.get("iat"))
    root_exp = _as_exact_int(root_claims.get("exp"))
    if root_iat is None or root_exp is None:
        return (
            None,
            None,
            None,
            None,
            None,
            ("3b", "root.iat and root.exp must be plain JSON integers"),
        )

    # Step 3c
    root_depth = _as_exact_int(root_claims.get("del_depth"))
    if root_depth is None or root_depth != 0:
        return None, None, None, None, None, ("3c", "root.del_depth must be integer 0")

    # Step 3d
    if "par_hash" in root_claims:
        return None, None, None, None, None, ("3d", "root token must not contain par_hash")

    # Steps 3e-3h
    if not (root_exp > moment):
        return None, None, None, None, None, ("3e", "root token has expired")
    if not (root_iat <= moment + cfg.max_iat_skew):
        return None, None, None, None, None, ("3f", "root.iat exceeds MAX_IAT_SKEW")
    if not (root_exp > root_iat):
        return None, None, None, None, None, ("3g", "root.exp must be greater than root.iat")
    if not (root_exp <= root_iat + cfg.max_token_lifetime):
        return (
            None,
            None,
            None,
            None,
            None,
            ("3h", "root token lifetime exceeds MAX_TOKEN_LIFETIME"),
        )

    # Step 3i
    root_max_depth = _as_exact_int(root_claims.get("del_max_depth"))
    if root_max_depth is None or root_max_depth < 0 or root_max_depth > cfg.max_delegation_depth:
        return (
            None,
            None,
            None,
            None,
            None,
            ("3i", "root.del_max_depth missing, negative, or exceeds MAX_DELEGATION_DEPTH"),
        )

    # Step 3j
    root_jti = root_claims.get("jti")
    if not isinstance(root_jti, str) or not root_jti:
        return None, None, None, None, None, ("3j", "root.jti must be a non-empty string")

    # Step 3k
    root_iss = root_claims.get("iss")
    if not _is_uri(root_iss) or not any(root_iss == a.iss for a in verifying_anchors):
        return (
            None,
            None,
            None,
            None,
            None,
            ("3k", "root.iss must be a URI equal to a verifying trust anchor iss"),
        )

    # Step 3l
    root_cnf = root_claims.get("cnf")
    if not isinstance(root_cnf, dict) or "jwk" not in root_cnf:
        return None, None, None, None, None, ("3l", "root.cnf.jwk is missing")
    root_holder_pub, root_jwk_err = _validate_public_jwk(root_cnf["jwk"])
    if root_holder_pub is None:
        return None, None, None, None, None, ("3l", root_jwk_err or "invalid root.cnf.jwk")

    # Step 3m
    root_tools, r_ad_err = _extract_aat_detail(
        root_claims.get("authorization_details"), require_non_empty=True
    )
    if root_tools is None:
        return (
            None,
            None,
            None,
            None,
            None,
            ("3m", r_ad_err or "invalid root authorization_details"),
        )

    # Step 3n
    r_c_err = _validate_tools_constraints(root_tools, max_depth=cfg.max_constraint_depth)
    if r_c_err is not None:
        return None, None, None, None, None, ("3n", r_c_err)

    verified = VerifiedJwsToken(
        compact=root_compact,
        signing_input=r_signing_input,
        header=_unwrap_plain(root_header),
        claims=_unwrap_plain(root_claims),
        tools=root_tools,
    )
    return verified, root_claims, root_tools, root_holder_pub, root_cnf["jwk"], None


def verify_root_token(
    root_compact: str,
    *,
    trust_anchors: Sequence[TrustAnchor],
    now: Optional[int] = None,
    params: Optional[VerificationParams] = None,
) -> VerifiedJwsToken:
    """Verify a single AAT -02 root token against ``trust_anchors`` (Steps 2a-3n).

    Useful when pinning a root token at bootstrap (for example
    :meth:`integrations.aat.AatVouchBridge.from_root_token`) without manual
    base64 decoding. Raises ``ValueError`` on any verification failure.
    """
    cfg = params or VerificationParams()
    moment = int(time.time()) if now is None else _require_int("now", now)
    if not isinstance(root_compact, str) or not root_compact:
        raise ValueError("root token must be a non-empty string")
    try:
        tok_size = len(root_compact.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError(f"root token is not valid UTF-8: {exc}") from exc
    if tok_size > cfg.max_token_size:
        raise ValueError(f"root token exceeds MAX_TOKEN_SIZE ({tok_size} > {cfg.max_token_size})")
    if _extract_untrusted_jti(root_compact) is None:
        raise ValueError("could not extract string jti from root token (step 2c)")
    verified, _, _, _, _, err = _verify_root_step(
        root_compact, trust_anchors=trust_anchors, moment=moment, cfg=cfg
    )
    if err is not None or verified is None:
        step, reason = err or ("3", "root verification failed")
        raise ValueError(f"AAT -02 root token rejected at step {step}: {reason}")
    return verified


def verify_presentation(
    chain_compact: Sequence[str],
    pop_compact: str,
    *,
    trust_anchors: Sequence[TrustAnchor],
    tool: str,
    args_json: Optional[str] = None,
    args: Optional[Mapping[str, Any]] = None,
    now: Optional[int] = None,
    params: Optional[VerificationParams] = None,
    policy: Optional[VerificationPolicy] = None,
    replay_store: Optional[MutableSet[str]] = None,
    replay_lock: Optional[threading.Lock] = None,
) -> AatJwsResult:
    """Verify an AAT -02 presentation following Section 8 step by step.

    Pass either ``args_json`` (exact raw JSON text of invocation arguments) or
    ``args`` (mapping), never both. Passing both raises ``ValueError``.
    """
    if args_json is not None and args is not None:
        raise ValueError("pass either args_json or args, not both")

    cfg = params or VerificationParams()
    pol = policy or VerificationPolicy()
    moment = int(time.time()) if now is None else _require_int("now", now)

    def deny(step: str, reason: str) -> AatJwsResult:
        return AatJwsResult(verdict="DENY", step=step, reason=reason)

    # ------------------------------------------------------------------
    # Step 1: Non-empty chain
    # ------------------------------------------------------------------
    if not isinstance(chain_compact, Sequence) or isinstance(chain_compact, (str, bytes)):
        return deny("1", "chain must be a sequence of compact JWS strings")
    if len(chain_compact) == 0:
        return deny("1", "chain is empty")

    # ------------------------------------------------------------------
    # Step 2: Chain size limits and pre-verify jti cycle detection
    # ------------------------------------------------------------------
    total_size = 0
    for idx, tok in enumerate(chain_compact):
        if not isinstance(tok, str):
            return deny("2a", f"token {idx} is not a string")
        try:
            tok_size = len(tok.encode("utf-8"))
        except UnicodeEncodeError:
            return deny("2a", f"token {idx} is not valid UTF-8")
        if tok_size > cfg.max_token_size:
            return deny(
                "2a", f"token {idx} exceeds MAX_TOKEN_SIZE ({tok_size} > {cfg.max_token_size})"
            )
        total_size += tok_size
    if total_size > cfg.max_chain_size:
        return deny("2b", f"chain exceeds MAX_CHAIN_SIZE ({total_size} > {cfg.max_chain_size})")

    seen_jtis: Set[str] = set()
    for idx, tok in enumerate(chain_compact):
        jti_val = _extract_untrusted_jti(tok)
        if jti_val is None:
            return deny("2c", f"could not extract string jti from token {idx}")
        if jti_val in seen_jtis:
            return deny("2c", f"duplicate jti in chain: {jti_val!r}")
        seen_jtis.add(jti_val)

    # ------------------------------------------------------------------
    # Step 3: Verify root token
    # ------------------------------------------------------------------
    (
        verified_root,
        root_claims,
        root_tools,
        root_holder_pub,
        root_holder_jwk,
        root_err,
    ) = _verify_root_step(
        chain_compact[0],
        trust_anchors=trust_anchors,
        moment=moment,
        cfg=cfg,
    )
    if (
        root_err is not None
        or verified_root is None
        or root_claims is None
        or root_tools is None
        or root_holder_pub is None
        or root_holder_jwk is None
    ):
        step, reason = root_err or ("3", "root verification failed")
        return deny(step, reason)

    verified_tokens: List[VerifiedJwsToken] = [verified_root]

    prev_claims = root_claims
    prev_tools = root_tools
    prev_signing_input = verified_root.signing_input
    prev_holder_pub = root_holder_pub
    prev_holder_jwk = root_holder_jwk
    prev_depth = verified_root.del_depth
    prev_max_depth = verified_root.del_max_depth
    prev_iat = verified_root.iat
    prev_exp = verified_root.exp

    # ------------------------------------------------------------------
    # Step 4: For each adjacent pair (parent, child) in chain
    # ------------------------------------------------------------------
    for idx in range(1, len(chain_compact)):
        child_compact = chain_compact[idx]
        try:
            c_h_b64, c_p_b64, c_s_b64, c_signing_input = _split_jws_compact(child_compact)
        except ValueError as exc:
            return deny("4a", f"malformed child {idx} JWS: {exc}")

        # Step 4a
        child_header, c_h_err = _parse_jws_header(
            c_h_b64, expected_typ=AAT_TYP, allowed_algs=cfg.allowed_algs
        )
        if child_header is None:
            return deny("4a", c_h_err or "invalid child header")
        if not _alg_matches_jwk(child_header["alg"], prev_holder_jwk):
            return deny("4a", "child alg inconsistent with parent.cnf.jwk")

        # Step 4b: Verify child signature BEFORE full payload parsing.
        if not _verify_ed25519_jws(prev_holder_pub, c_signing_input, c_s_b64):
            return deny("4b", f"child {idx} signature failed under parent.cnf.jwk")

        try:
            child_claims = parse_strict_json(_b64u_decode(c_p_b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            return deny("4b", f"child {idx} claims failed strict JSON parse: {exc}")
        if not isinstance(child_claims, dict):
            return deny("4b", f"child {idx} payload must be a JSON object")

        # Step 4b1
        c_jti = child_claims.get("jti")
        if not isinstance(c_jti, str) or not c_jti:
            return deny("4b1", "child.jti must be a non-empty string")

        # Step 4b2
        c_cnf = child_claims.get("cnf")
        if not isinstance(c_cnf, dict) or "jwk" not in c_cnf:
            return deny("4b2", "child.cnf.jwk is missing")
        child_holder_pub, child_jwk_err = _validate_public_jwk(c_cnf["jwk"])
        if child_holder_pub is None:
            return deny("4b2", child_jwk_err or "invalid child.cnf.jwk")

        # Step 4b3
        if not isinstance(child_claims.get("authorization_details"), list):
            return deny("4b3", "child.authorization_details must be an array")

        # Step 4b4
        c_depth = _as_exact_int(child_claims.get("del_depth"))
        c_max_depth = _as_exact_int(child_claims.get("del_max_depth"))
        if c_depth is None or c_depth < 0 or c_max_depth is None or c_max_depth < 0:
            return deny(
                "4b4", "child.del_depth and child.del_max_depth must be non-negative integers"
            )

        # Step 4b5
        c_iss = child_claims.get("iss")
        c_par_hash = child_claims.get("par_hash")
        c_iat = _as_exact_int(child_claims.get("iat"))
        c_exp = _as_exact_int(child_claims.get("exp"))
        if (
            not isinstance(c_iss, str)
            or not isinstance(c_par_hash, str)
            or c_iat is None
            or c_exp is None
        ):
            return deny("4b5", "child.iss, par_hash, iat, and exp must be valid required claims")

        # Step 4c (I1)
        expected_iss = jwk_thumbprint_uri(prev_holder_jwk)
        if c_iss != expected_iss:
            return deny("4c", f"child.iss mismatch: expected {expected_iss}")

        # Steps 4d-4g (I2)
        if c_depth != prev_depth + 1:
            return deny("4d", "child.del_depth must equal parent.del_depth + 1")
        if c_depth > prev_max_depth:
            return deny("4e", "child.del_depth exceeds parent.del_max_depth")
        if c_depth > cfg.max_delegation_depth:
            return deny("4f", "child.del_depth exceeds MAX_DELEGATION_DEPTH")
        if c_max_depth > prev_max_depth:
            return deny("4g", "child.del_max_depth exceeds parent.del_max_depth")

        # Steps 4h-4l (I3)
        if c_exp > prev_exp:
            return deny("4h", "child.exp exceeds parent.exp")
        if not (c_exp > moment):
            return deny("4i", "child token has expired")
        if c_iat < prev_iat:
            return deny("4j", "child.iat precedes parent.iat")
        if c_iat > moment + cfg.max_iat_skew:
            return deny("4k", "child.iat exceeds MAX_IAT_SKEW")
        if not (c_exp > c_iat):
            return deny("4l", "child.exp must be greater than child.iat")

        # Step 4m (I2)
        if c_depth > c_max_depth:
            return deny("4m", "child.del_depth exceeds child.del_max_depth")

        # Step 4n
        child_tools, c_ad_err = _extract_aat_detail(
            child_claims.get("authorization_details"), require_non_empty=False
        )
        if child_tools is None:
            return deny("4n", c_ad_err or "invalid child authorization_details")

        # Step 4o
        c_c_err = _validate_tools_constraints(child_tools, max_depth=cfg.max_constraint_depth)
        if c_c_err is not None:
            return deny("4o", c_c_err)

        # Step 4p (I4: capability monotonicity)
        mono_err = _check_capability_monotonicity(prev_tools, child_tools)
        if mono_err is not None:
            return deny(mono_err[0], mono_err[1])

        # Step 4q (I5: par_hash)
        expected_par_hash = _sha256_b64u(prev_signing_input)
        if c_par_hash != expected_par_hash:
            return deny("4q", "child.par_hash does not match parent JWS signing input")

        verified_tokens.append(
            VerifiedJwsToken(
                compact=child_compact,
                signing_input=c_signing_input,
                header=_unwrap_plain(child_header),
                claims=_unwrap_plain(child_claims),
                tools=child_tools,
            )
        )

        prev_claims = child_claims
        prev_tools = child_tools
        prev_signing_input = c_signing_input
        prev_holder_pub = child_holder_pub
        prev_holder_jwk = c_cnf["jwk"]
        prev_depth = c_depth
        prev_max_depth = c_max_depth
        prev_iat = c_iat
        prev_exp = c_exp

    # ------------------------------------------------------------------
    # Step 5: Defense-in-depth chain length check
    # ------------------------------------------------------------------
    if len(chain_compact) != prev_depth + 1:
        return deny("5", "chain length does not match leaf.del_depth + 1")

    # ------------------------------------------------------------------
    # Step 6: Verify leaf token authorization & chain audiences
    # ------------------------------------------------------------------
    leaf_claims = prev_claims
    leaf_tools = prev_tools
    leaf_signing_input = prev_signing_input
    leaf_holder_pub = prev_holder_pub
    leaf_holder_jwk = prev_holder_jwk
    leaf_jti = leaf_claims["jti"]

    if leaf_tools is None:
        return deny("6a", "leaf missing attenuating_agent_token entry")

    if not isinstance(tool, str) or tool not in leaf_tools:
        return deny("6b", f"tool {tool!r} not authorized in leaf")

    if args_json is not None:
        try:
            parsed_args = parse_strict_json(args_json)
        except _StrictJsonError as exc:
            return deny("6b", f"invocation args failed strict JSON parse: {exc}")
    else:
        if args is None:
            parsed_args = {}
        else:
            try:
                if not isinstance(args, Mapping):
                    return deny("6b", "invocation arguments must be a mapping")
                _validate_dict_string_keys(args)
                parsed_args = parse_strict_json(json.dumps(dict(args), allow_nan=False))
            except Exception as exc:  # noqa: BLE001
                return deny("6b", f"invocation args not serializable JSON object: {exc}")

    if not isinstance(parsed_args, dict):
        return deny("6b", "invocation arguments must be a JSON object")
    if not _all_numbers_admissible(parsed_args):
        return deny("6b", "invocation arguments contain an inadmissible number")

    norm_map = _normalize_constraint_map(leaf_tools[tool])
    has_star = "*" in norm_map

    try:
        for arg_name, arg_val in parsed_args.items():
            if arg_name != "*" and arg_name in norm_map:
                if not _check_constraint(norm_map[arg_name], arg_val):
                    return deny("6b", f"argument {arg_name!r} failed constraint check")
            elif has_star:
                if not _check_constraint(norm_map["*"], arg_val):
                    return deny("6b", f"unnamed argument {arg_name!r} failed '*' constraint")
            else:
                return deny("6b", f"unexpected argument {arg_name!r} rejected in closed-world mode")
    except Exception as exc:  # noqa: BLE001
        return deny("6b", f"argument evaluation failed: {exc}")

    for req_name, req_constraint in norm_map.items():
        if req_name == "*":
            continue
        if not bool(req_constraint.get("optional", False)) and req_name not in parsed_args:
            return deny("6b", f"required argument {req_name!r} missing")

    # Step 6c: Chain audiences
    any_aud_present = False
    for tok in verified_tokens:
        if "aud" in tok.claims:
            any_aud_present = True
            aud_val = tok.claims["aud"]
            if isinstance(aud_val, str):
                aud_list = [aud_val]
            elif isinstance(aud_val, list) and all(isinstance(a, str) for a in aud_val):
                aud_list = aud_val
            else:
                return deny("6c", "aud must be a string or array of strings")
            if cfg.audience is None or cfg.audience not in aud_list:
                return deny("6c", "token aud does not match enforcement point audience")

    if pol.require_chain_aud and not any_aud_present:
        return deny("6c", "enforcement point requires chain audience restriction")

    # ------------------------------------------------------------------
    # Step 7: Verify PoP JWT
    # ------------------------------------------------------------------
    if not isinstance(pop_compact, str):
        return deny("7a", "PoP JWT must be a string")
    try:
        pop_size = len(pop_compact.encode("utf-8"))
    except UnicodeEncodeError:
        return deny("7a", "PoP JWT is not valid UTF-8")
    if pop_size > cfg.max_token_size:
        return deny("7a", f"PoP JWT exceeds MAX_TOKEN_SIZE ({pop_size} > {cfg.max_token_size})")

    try:
        p_h_b64, p_p_b64, p_s_b64, p_signing_input = _split_jws_compact(pop_compact)
    except ValueError as exc:
        return deny("7a", f"malformed PoP JWS: {exc}")

    # Step 7a
    pop_header, p_h_err = _parse_jws_header(
        p_h_b64, expected_typ=AAT_POP_TYP, allowed_algs=cfg.allowed_algs
    )
    if pop_header is None:
        return deny("7a", p_h_err or "invalid PoP header")
    if not _alg_matches_jwk(pop_header["alg"], leaf_holder_jwk):
        return deny("7a", "PoP alg inconsistent with leaf.cnf.jwk")

    # Step 7b: Verify PoP signature BEFORE parsing payload.
    if not _verify_ed25519_jws(leaf_holder_pub, p_signing_input, p_s_b64):
        return deny("7b", "PoP JWT signature failed under leaf.cnf.jwk")

    try:
        pop_claims = parse_strict_json(_b64u_decode(p_p_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return deny("7b", f"PoP claims failed strict JSON parse: {exc}")
    if not isinstance(pop_claims, dict):
        return deny("7b", "PoP payload must be a JSON object")

    # Step 7c
    pop_jti = pop_claims.get("jti")
    pop_aat_id = pop_claims.get("aat_id")
    pop_aat_hash = pop_claims.get("aat_hash")
    pop_aat_tool = pop_claims.get("aat_tool")
    pop_iat = _as_exact_int(pop_claims.get("iat"))
    pop_hta = pop_claims.get("hta")
    if (
        not isinstance(pop_jti, str)
        or not pop_jti
        or not isinstance(pop_aat_id, str)
        or not pop_aat_id
        or not isinstance(pop_aat_hash, str)
        or not pop_aat_hash
        or not isinstance(pop_aat_tool, str)
        or not pop_aat_tool
        or pop_iat is None
        or not isinstance(pop_hta, dict)
    ):
        return deny("7c", "PoP missing or malformed required claims")

    if pop_aat_id != leaf_jti:
        return deny("7c", "PoP aat_id does not match leaf.jti")
    if pop_aat_hash != _sha256_b64u(leaf_signing_input):
        return deny("7c", "PoP aat_hash does not match leaf token signing input")

    # Step 7d: PoP audience
    if "aat_aud" in pop_claims:
        pop_aud = pop_claims["aat_aud"]
        if not isinstance(pop_aud, str) or cfg.audience is None or pop_aud != cfg.audience:
            return deny("7d", "PoP aat_aud does not match enforcement point audience")
    elif pol.require_pop_aud:
        return deny("7d", "enforcement point requires PoP aat_aud")

    # Step 7e: Exact tool match
    if pop_aat_tool != tool:
        return deny("7e", "PoP aat_tool does not match invoked tool")

    # Step 7f: Admissible numbers in hta & JCS equality with invocation args
    if not _all_numbers_admissible(pop_hta):
        return deny("7f", "PoP hta contains an inadmissible number")
    try:
        if _jcs_bytes(pop_hta) != _jcs_bytes(parsed_args):
            return deny("7f", "PoP hta does not match invocation arguments")
    except Exception as exc:  # noqa: BLE001
        return deny("7f", f"PoP hta comparison failed: {exc}")

    # Step 7g: Bilateral PoP clock window
    if abs(moment - pop_iat) > cfg.pop_window:
        return deny("7g", "PoP iat is outside clock tolerance window")

    # Step 7h: Nonce
    if pol.nonce is not None or pol.accepted_nonces is not None:
        pop_nonce = pop_claims.get("nonce")
        allowed_nonces = (
            pol.accepted_nonces if pol.accepted_nonces is not None else frozenset({pol.nonce})
        )
        if not isinstance(pop_nonce, str) or pop_nonce not in allowed_nonces:
            return deny("7h", "PoP nonce missing or not accepted")

    # Prepare return payload BEFORE Step 7i mutates replay_store so an error
    # can never leave replay_store partially mutated.
    unwrapped_pop = _unwrap_plain(pop_claims)

    # Step 7i: Atomic PoP jti replay tracking (only after every earlier check passes!)
    if pol.track_pop_jti:
        if replay_store is None:
            return deny(
                "7i",
                "replay tracking required but no replay_store configured "
                "(pass a PopReplayStore, or a policy with track_pop_jti=False)",
            )

        lock = replay_lock if replay_lock is not None else _DEFAULT_REPLAY_LOCK
        with lock:
            if isinstance(replay_store, PopReplayStore):
                root_token = verified_tokens[0]
                refused = replay_store.remember(
                    pop_jti,
                    pop_iat,
                    moment,
                    cfg.pop_window,
                    jwk_thumbprint(leaf_holder_jwk),
                    PopReplayStore.tree_of(root_token.iss, root_token.jti),
                )
                if refused is not None:
                    return deny("7i", refused)
            else:
                if pop_jti in replay_store:
                    return deny("7i", f"replayed PoP jti: {pop_jti!r}")
                replay_store.add(pop_jti)

    # ------------------------------------------------------------------
    # Step 8: PERMIT
    # ------------------------------------------------------------------
    return AatJwsResult(
        verdict="PERMIT",
        step=None,
        reason=None,
        chain=tuple(verified_tokens),
        pop_claims=unwrapped_pop,
    )
