"""The resource string a call binds to.

A credential's ``intent.resource`` must equal the call's resource exactly.
The adapters compute that string; the helpers here are the shared ways to do
it, so the sending side can compute the same string before it signs.
"""

from __future__ import annotations

import hashlib
import inspect
from typing import Any, Callable, Dict, Optional

from vouch.crypto import jcs

__all__ = [
    "CREDENTIAL_ARG",
    "CREDENTIAL_META_KEY",
    "SESSION_VOUCHER_META_KEY",
    "BODY_BOUND_METHODS",
    "call_resource",
    "http_resource",
    "json_ready",
]

#: The argument (or keyword) that carries the credential when the transport
#: has no better place for it. It is never part of the signed resource.
CREDENTIAL_ARG = "credential"

#: The key in an MCP request's ``_meta`` that carries the credential, out of
#: the model's sight. Read before the argument.
CREDENTIAL_META_KEY = "com.vouch-protocol/credential"

#: The key in an MCP request's ``_meta`` that carries a SessionVoucher.
SESSION_VOUCHER_META_KEY = "com.vouch-protocol/session-voucher"

#: HTTP methods whose request body is part of the resource by default.
#: POST, PUT and PATCH are always bound (an empty body binds the digest of
#: zero bytes); DELETE is bound when it carries a body.
BODY_BOUND_METHODS = ("POST", "PUT", "PATCH", "DELETE")

#: Methods bound only when their body is non-empty.
_BODY_BOUND_WHEN_PRESENT = ("DELETE",)


def call_resource(
    args: Dict[str, Any], resource_fn: Optional[Callable[[Dict[str, Any]], str]] = None
) -> str:
    """The resource string a call with ``args`` binds to.

    By default, the JCS canonicalisation of the whole argument dict (the
    ``credential`` key left out), so a credential authorises exactly one call
    with exactly these arguments. Each value is taken in the JSON form a
    client sends: a pydantic model as its JSON dump, a datetime as ISO 8601
    text, a set as a sorted list.

    A ``resource_fn`` deliberately loosens that binding to a path-like string
    (so a delegation grant can narrow it and a rule glob can match it). It
    receives the arguments as the function does.

    Raises:
      ValueError: ``resource_fn`` did not return a non-empty string.
      Exception: the arguments have no JSON form (JCS refuses them).
    """
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    if resource_fn is not None:
        value = resource_fn(payload)
        if not isinstance(value, str) or not value:
            raise ValueError("resource= callable must return a non-empty string")
        return value
    return jcs.canonicalize_str(json_ready(payload))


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
