"""The resource string a call binds to.

A credential's ``intent.resource`` must equal the call's resource exactly.
The adapters compute that string; the helpers here are the shared ways to do
it, so the sending side can compute the same string before it signs.
"""

from __future__ import annotations

import hashlib
import inspect
import math
from typing import Any, Callable, Dict, Iterable, Optional, Union

from vouch._template import WIDE_FIELD, Resource, TemplateError, fill_template, plain_number
from vouch._corecall import WholeNumberError, exact_canonical_text
from vouch.crypto import jcs

__all__ = [
    "CREDENTIAL_ARG",
    "CREDENTIAL_META_KEY",
    "INTENT_META_KEY",
    "SESSION_VOUCHER_META_KEY",
    "BODY_BOUND_METHODS",
    "call_resource",
    "args_text",
    "call_spend",
    "check_amount_setting",
    "http_resource",
    "json_ready",
    "resource_problem",
    "WHOLE_NUMBER_KIND",
]

#: The kind :func:`resource_problem` gives for an argument that holds a whole
#: number outside the 64-bit range. The guard reads it to say what to fix.
WHOLE_NUMBER_KIND = "WholeNumber"

#: The argument (or keyword) that carries the credential when the transport
#: has no better place for it. It is never part of the signed resource.
CREDENTIAL_ARG = "credential"

#: The key in an MCP request's ``_meta`` that carries the credential, out of
#: the model's sight. Read before the argument.
CREDENTIAL_META_KEY = "com.vouch-protocol/credential"

#: The key in a tool's ``_meta``, in an MCP tool listing, that says what to
#: sign for a call to it: ``{"resource": "reports/{path}"}``.
INTENT_META_KEY = "com.vouch-protocol/intent"

#: The key in an MCP request's ``_meta`` that carries a SessionVoucher.
SESSION_VOUCHER_META_KEY = "com.vouch-protocol/session-voucher"

#: HTTP methods whose request body is part of the resource by default.
#: POST, PUT and PATCH are always bound (an empty body binds the digest of
#: zero bytes); DELETE is bound when it carries a body.
BODY_BOUND_METHODS = ("POST", "PUT", "PATCH", "DELETE")

#: Methods bound only when their body is non-empty.
_BODY_BOUND_WHEN_PRESENT = ("DELETE",)


#: Why a call is refused when a ``resource=`` function gives text with ``*``.
STAR_FROM_FUNCTION = (
    "the resource holds '*', which a rule reads as a pattern for many names: "
    "a resource function gives one name"
)


def call_resource(args: Dict[str, Any], resource: Optional[Resource] = None) -> str:
    """The resource string a call with ``args`` binds to.

    By default, the JCS canonicalisation of the whole argument dict (the
    ``credential`` key left out), so a credential authorises exactly one call
    with exactly these arguments. Each value is taken in the JSON form a
    client sends: a pydantic model as its JSON dump, a datetime as ISO 8601
    text, a set as a sorted list.

    ``resource`` says what the call acts on instead, as a path a delegation
    grant can cover and a rule can match: a template such as
    ``"reports/{path}"``, filled from the arguments, or a function of them.
    Either way the result names one thing, so it never holds ``*``.

    Raises:
      TemplateError: the arguments do not fit the template, or the function
        gives text that holds ``*`` (a ValueError).
      ValueError: the result is not a non-empty string, or an argument holds
        a whole number outside the 64-bit range (JSON keeps only the nearest
        double of it: write such an amount as text).
      Exception: the arguments have no JSON form (JCS refuses them).
    """
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    if resource is not None:
        is_template = isinstance(resource, str)
        value = fill_template(resource, payload) if is_template else resource(payload)  # type: ignore[arg-type, operator]
        if is_template and not value:
            raise TemplateError("the template gives no text for these arguments")
        if not isinstance(value, str) or not value:
            raise ValueError("resource= must give a non-empty string")
        if not is_template and "*" in value:
            # A function's result is one name too, as a filled template is.
            raise TemplateError(STAR_FROM_FUNCTION)
        return value
    return args_text(json_ready(payload))


def args_text(args: Any) -> str:
    """The JCS text of a call's arguments, the resource of a call signed for
    all of them. The signer and the guard both make it here.

    Raises:
      ValueError: an argument holds a whole number outside the 64-bit range,
        which JSON readers in most languages hold as the nearest double, so two
        calls could share one text.
      Exception: the arguments have no JSON form (JCS refuses them).
    """
    # floats: a float whose JSON text reads back as another whole number is
    # refused too, as the TypeScript guard refuses it.
    return exact_canonical_text(args, floats=True)


def resource_problem(exc: BaseException) -> str:
    """``Call.resource_error`` for a resource that could not be computed: why,
    when the arguments do not fit a template or hold a whole number outside
    the 64-bit range, else the error's name. The text never holds a value
    from the arguments: it goes into the guard's log."""
    if isinstance(exc, TemplateError):
        return f"TemplateError: {exc}"
    if isinstance(exc, WholeNumberError):
        return f"{WHOLE_NUMBER_KIND}: an argument {WIDE_FIELD}"
    return type(exc).__name__


#: What ``amount=`` takes on a guarded function or tool: the argument that
#: holds what a call spends, or a function of the arguments.
Amount = Union[str, Callable[[Dict[str, Any]], Any]]


def check_amount_setting(amount: Any, names: Optional[Iterable[str]], tool: str) -> None:
    """Refuse an ``amount=`` that could not work, when it is given.

    Args:
      amount: the argument's name, or a function of the arguments.
      names: the arguments the tool takes, or None when they are not known.
      tool: the tool's name, for the message.

    Raises:
      TypeError: neither a name nor a function.
      ValueError: the tool has no argument of that name.
    """
    if amount is None or callable(amount):
        return
    if not isinstance(amount, str) or not amount:
        raise TypeError(
            f"'{tool}': amount= takes the name of the argument that holds what a call spends, "
            "or a function of the arguments"
        )
    if names is not None and amount not in set(names):
        raise ValueError(f"'{tool}': amount= names '{amount}', which is not one of its arguments")


def call_spend(args: Dict[str, Any], amount: Optional[Amount]) -> Optional[Union[int, float]]:
    """What a call with ``args`` spends, for ``Call.amount``: None when
    ``amount=`` is not set, and NaN, which the guard refuses, when the
    arguments do not say it as a number."""
    if amount is None:
        return None
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    try:
        value = plain_number(amount(payload) if callable(amount) else payload.get(amount))
    except Exception:  # noqa: BLE001 - the arguments do not fit: refused
        return math.nan
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else math.nan


def http_resource(method: str, url: str, body: Optional[bytes] = None) -> str:
    """The default resource of an HTTP request.

    The upper-case method, a space, and the request URL
    (``scheme://host/path``, plus ``?query`` when there is one), so a
    credential for one method never authorises another on the same URL.
    For ``POST``, ``PUT`` and ``PATCH``, and for ``DELETE`` when it carries
    a body, the body is bound too: ``#sha256:<hex digest of the body bytes>``
    follows the URL. So ``"POST https://api.example/charge#sha256:<hex>"``
    and ``"GET https://api.example/items?page=2"``. A signer computes the
    same string with this function before it sends the request.
    """
    verb = method.upper()
    if verb in BODY_BOUND_METHODS and (verb not in _BODY_BOUND_WHEN_PRESENT or body):
        digest = hashlib.sha256(body or b"").hexdigest()
        return f"{verb} {url}#sha256:{digest}"
    return f"{verb} {url}"


def json_ready(value: Any) -> Any:
    """``value`` in the JSON form a client would have sent for it.

    Plain JSON values pass through unchanged. Anything else goes through
    pydantic's own JSON conversion when pydantic is installed; a value with
    no JSON form is returned as it is, for JCS to refuse.
    """
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, dict):
        if all(isinstance(key, str) for key in value):
            return {key: json_ready(item) for key, item in value.items()}
    elif isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    elif isinstance(value, (set, frozenset)):
        items = [json_ready(item) for item in value]
        try:
            return sorted(items, key=jcs.canonicalize_str)
        except Exception:  # noqa: BLE001 - left for JCS to refuse
            return value
    dump = getattr(value, "model_dump", None)
    if callable(dump) and not inspect.isclass(value):
        try:
            return json_ready(dump(mode="json", by_alias=True))
        except Exception:  # noqa: BLE001 - left for JCS to refuse
            return value
    try:
        from pydantic_core import to_jsonable_python
    except ImportError:  # pragma: no cover - pydantic absent
        return value
    try:
        converted = to_jsonable_python(value, by_alias=True)
    except Exception:  # noqa: BLE001 - left for JCS to refuse
        return value
    if converted is value:
        return value
    return json_ready(converted)


def args_digest(args: Dict[str, Any]) -> str:
    """What a decision line shows for a call's arguments: a digest, never
    the values."""
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    try:
        canonical = jcs.canonicalize_str(json_ready(payload))
    except Exception:  # noqa: BLE001 - an argument JCS cannot express
        return "args=-"
    return "args=sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
