"""Templates such as ``"reports/{path}"``, filled from a call's arguments.

The agent that signs a call and the server that checks it fill one the same
way, so both come to the same text. Every language does it like this.

A template says what a call acts on, so a filled one keeps two promises:

- What stands before a field stays in charge of it. A value that is a place of
  its own, such as ``/etc/passwd`` or ``https://other.example/x``, does not
  count as something under ``reports/``, and neither does one with a ``.`` or
  ``..`` part, however it is written.
- One text stands for one call. The value of a field that another field follows
  cannot hold the character between the two.

A value is text, a number, or true or false.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

FIELD = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

#: How a template refuses a whole number outside the 64-bit range, after the
#: field's name. It leaves the value out: a refusal can go into a log.
WIDE_FIELD = (
    "holds a whole number outside the 64-bit range, which has no exact JSON reading: "
    "write it as text"
)

#: What ``resource=`` takes on a guarded function or tool.
Resource = Union[str, Callable[[Dict[str, Any]], str]]


def field_names(template: str) -> List[str]:
    """The argument names ``template`` uses."""
    return FIELD.findall(template)


#: A value that names a place of its own, wherever it is put: an absolute path,
#: a drive letter (``C:``) or a URL.
_ELSEWHERE = re.compile(
    r"[/\\]|[A-Za-z]:|(?:https?|wss?|ftp|file):|[A-Za-z][A-Za-z0-9+.-]*://",
    re.IGNORECASE | re.ASCII,
)

#: What a URL parser drops, wherever it stands in a value.
_DROPPED = re.compile(r"[\x00-\x1f\x7f]")

#: The white space a schema or a URL parser may trim off a value's ends.
_SPACE = "\x20\x85\xa0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"

#: A ``.`` or ``..`` part. One program ends a part at ``/``, the next also at
#: ``\\``, ``?``, ``#`` or ``;``, and some read ``%2e`` and ``%2f`` first.
_DOTS = re.compile(
    rf"(?:^|[/\\?#;]|%(?:25)*(?:2f|5c))[{_SPACE}]*(?:\.|%(?:25)*2e){{1,2}}[{_SPACE}]*"
    r"(?=$|[/\\?#;]|%(?:25)*(?:2f|5c))",
    re.IGNORECASE,
)


class TemplateError(ValueError):
    """A call's arguments do not fit a template."""


def field_text(value: Any, name: str = "value") -> str:
    """One argument as a template shows it: text as it is, a number, true or
    false as JSON writes them.

    Raises:
      TemplateError: a list, an object, or a number JSON cannot hold,
        such as a whole number outside the 64-bit range.
    """
    from vouch._corecall import check_whole_numbers
    from vouch.crypto import jcs

    plain = value
    if not isinstance(value, (str, int, float)):
        from vouch.guard._resource import json_ready

        plain = json_ready(value)
    if isinstance(plain, str):
        return str.__str__(plain)
    if isinstance(plain, (list, tuple, set, frozenset, dict)):
        raise TemplateError(
            f"{{{name}}} is {'an object' if isinstance(plain, dict) else 'a list'}, and a template "
            "takes text, a number, or true or false"
        )
    if isinstance(plain, int) and not isinstance(plain, bool):
        try:
            check_whole_numbers(plain)
        except ValueError:
            # JSON keeps only the nearest double of it, so two amounts would
            # fill the template the same way. The refusal names the field and
            # never the value, which may go into a log.
            raise TemplateError(f"{{{name}}} {WIDE_FIELD}") from None
    try:
        return jcs.canonicalize_str(plain)
    except Exception as exc:  # noqa: BLE001 - JCS has several
        if isinstance(plain, float):
            raise TemplateError(f"{{{name}}} is a number JSON cannot hold") from exc
        return str(value)  # a value of a type JSON does not have: its own text


def fill_template(template: str, arguments: Dict[str, Any]) -> str:
    """Fill the ``{name}`` fields of ``template`` from a call's arguments.

    Only plain ``{name}`` fields are filled, so a template can never reach
    into an argument's attributes.

    Raises:
      TemplateError: an argument is missing or null, is not text, a number or a
        boolean, names a place of its own (an absolute path after a ``/``),
        has a ``.`` or ``..`` part, or makes one with the text around it, or
        holds the character that ends its field.
    """
    parts = FIELD.split(template)  # text, name, text, name, ..., text
    out = [parts[0]]
    for i in range(1, len(parts), 2):
        name, after = parts[i], parts[i + 1]
        if arguments.get(name) is None:
            raise TemplateError(
                f"the template '{template}' names {{{name}}}, which this call does not pass"
            )
        value = field_text(arguments[name], name)
        out.append(_placed(value, name, template, out[-1][-1:], after, last=i + 2 >= len(parts)))
        out.append(after)
    filled = "".join(out)
    own = len(_DOTS.findall(FIELD.sub("x", template)))  # what the author wrote there
    if len(_DOTS.findall(_DROPPED.sub("", filled))) > own:
        raise TemplateError(f"these arguments give '{template}' a '.' or '..' part")
    return filled


def _placed(value: str, name: str, template: str, before: str, after: str, last: bool) -> str:
    """``value``, once it is known to stay where the template puts it."""
    plain = _DROPPED.sub("", value)
    if _DOTS.search(plain):
        raise TemplateError(
            f"{{{name}}} has a '.' or '..' part, so it may lead out of the rest of '{template}': "
            "write the path without it"
        )
    if before == "/" and _ELSEWHERE.match(re.sub(f"^[{_SPACE}]+", "", plain)):
        raise TemplateError(
            f"{{{name}}} is a place of its own, so it is not under the rest of '{template}'"
        )
    if after.startswith("/") and (not value or value.endswith("/")):
        raise TemplateError(f"{{{name}}} leaves an empty part in '{template}'")
    if not last and (not after or after[0] in value):
        raise TemplateError(
            f"{{{name}}} holds '{after[:1]}', which ends that field in '{template}': "
            f"put {{{name}}} last in it"
            if after
            else f"nothing stands between {{{name}}} and the next field in '{template}'"
        )
    return value


def plain_number(value: Any) -> Any:
    """A ``Decimal`` as the number JSON writes for it. Any other value as it is."""
    if isinstance(value, Decimal) and value.is_finite():
        return int(value) if value == value.to_integral_value() else float(value)
    return value


def check_resource(resource: Any, names: Optional[Iterable[str]], tool: str) -> None:
    """Refuse a ``resource=`` that could not work, when it is given.

    Args:
      resource: the template or function.
      names: the arguments the tool takes, or None when they are not known.
      tool: the tool's name, for the message.

    Raises:
      ValueError: an empty template, one with braces that are not a
        ``{name}`` field, one with two fields and nothing between them, or one
        that names something the tool does not take.
      TypeError: neither a string nor a function.
    """
    if resource is None or callable(resource):
        return
    if not isinstance(resource, str):
        raise TypeError(
            f"'{tool}': resource= takes a template such as \"reports/{{path}}\", or a function "
            "of the arguments"
        )
    rest = FIELD.sub("", resource)
    if not resource or "{" in rest or "}" in rest:
        raise ValueError(
            f"'{tool}': the resource template {resource!r} may hold text and {{name}} fields only"
        )
    if "}{" in resource:
        raise ValueError(
            f"'{tool}': put a character such as / between the fields of the resource template "
            f"{resource!r}, so that one text stands for one call"
        )
    known = None if names is None else set(names)
    for name in field_names(resource):
        if known is not None and name not in known:
            raise ValueError(
                f"'{tool}': the resource template {resource!r} names {{{name}}}, which is not "
                "one of its arguments"
            )


__all__ = [
    "FIELD",
    "Resource",
    "TemplateError",
    "check_resource",
    "field_names",
    "field_text",
    "fill_template",
    "plain_number",
]
