"""What a web request spends, as the route itself will read it.

A spending cap holds only when the guard counts the amount the route really
uses. So for a FastAPI route this first finds, in what the route declares, the
one place it reads that name from. It then fills that argument the way FastAPI
does, with the route's own models, so a default, a renamed member and a choice
between two models count as the route sees them. For a route that takes the
request itself and declares nothing, a plain name is the path parameter of that
name, or else a member of the JSON body, or of the query on a GET. ``path:name``, ``body:name`` and
``query:name`` say the place outright. The Rust core reads a request the same way
(``core/vouch-core/src/http_call.rs``).

The route's own code (a validator, say) runs for this only after the caller's
signature and permission are checked.
"""

from __future__ import annotations

import collections.abc
import copy
import dataclasses
import json
import math
import re
import types
from typing import (
    Annotated,
    Any,
    Awaitable,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Set,
    Tuple,
    Union,
    get_args,
    get_origin,
)

from fastapi.dependencies.utils import request_params_to_args
from fastapi.exceptions import RequestValidationError
from fastapi.params import Form
from fastapi.security.base import SecurityBase
from starlette.requests import Request

from vouch._template import folded_name
from vouch.guard._engine import _finite
from vouch.guard._resource import BODY_BOUND_METHODS, _decoded_once, call_spend

#: ``amount="query:total"``: the route reads ``total`` from the query.
QUERY = "query:"
#: ``amount="body:total"``: the route reads ``total`` from the JSON body.
IN_BODY = "body:"
#: ``amount="path:total"``: the route reads the path parameter ``total``.
IN_PATH = "path:"

#: The mark on a guard's own dependency, which reads the request for itself.
#: It holds that function, so that a wrapper around it, with the mark copied,
#: counts as the route's own.
GUARD = "_vouch_route_guard"

_BODY = "JSON body"
_PLACES = ("path", "query", "headers", "cookies", "form", _BODY)

#: The most parts a query or a form may have beside an amount. Servers stop
#: reading after a number of them, some at 1000, and the rest never reaches the
#: route.
_MOST_PARTS = 500
#: The deepest a JSON body may nest. Not every reader takes more.
_DEEPEST = 256

#: A body that the next reader may read another way.
_UNCLEAR = object()


class TooLarge(Exception):
    """The body is larger than the policy takes."""


class TooManyParts(Exception):
    """A form has more parts than every server reads."""


class MissingBody(Exception):
    """The headers say that a body comes, and none did."""


class UnreadableBody(Exception):
    """The guard cannot look into a body of this type, which may hold a second
    amount."""


# -- the names a request says something under ---------------------------------


def amount_name(amount: str) -> str:
    """The name in ``amount``, without ``query:``, ``body:`` or ``path:``."""
    for prefix in (QUERY, IN_BODY, IN_PATH):
        if amount.startswith(prefix):
            return amount[len(prefix) :]
    return amount


def _name_parts(name: str) -> List[str]:
    """The parts of a name, without letter case: ``order[total]`` and
    ``order.total`` are both ``order`` and ``total``. Many programs read such a
    name as a member inside another, and some end a name at a zero character.
    Many also drop the spaces, control characters and byte order marks around
    one, and some the ``?`` that a second one leaves at the start of a query."""
    parts = re.split(r"[\[\].\0]", folded_name(name))
    return [part for part in (_AROUND.sub("", part) for part in parts) if part]


_AROUND = re.compile(r"\A[\0-\x20\s\ufeff?]+|[\0-\x20\s\ufeff?]+\Z")


def too_many_parts(text: bytes) -> bool:
    """Whether a query or a form is in more than 500 parts, empty ones too."""
    return text.count(b"&") >= _MOST_PARTS


def reads_as(name: str, said: str) -> bool:
    """Whether some reader may take ``said`` for ``name``."""
    if folded_name(name) == folded_name(said):
        return True
    want, parts = _name_parts(name), _name_parts(said)
    return bool(want) and any(
        parts[at : at + len(want)] == want for at in range(len(parts) - len(want) + 1)
    )


def said_in_pairs(names: Iterable[str], text: Union[str, bytes]) -> List[str]:
    """Each name in a query or a form that some reader may take for one of
    ``names``. Some split the pairs at ``;`` too. A name that is no text, or
    still holds a ``%`` once decoded, counts: a second decoding could give any
    name."""
    raw = text.encode("utf-8", "surrogateescape") if isinstance(text, str) else bytes(text)
    names, out = list(names), []
    for pair in re.split(rb"[&;]", raw):
        if not pair:
            continue
        said = _decoded_once(pair.partition(b"=")[0].replace(b"+", b" "))
        said = "\ufffd" if said is None else said
        if "%" in said or "\ufffd" in said or any(reads_as(name, said) for name in names):
            out.append(said)
    return out


def said_in_path(names: Iterable[str], path: str) -> bool:
    """Whether a path says one of ``names`` beside a part, as in
    ``/pay/5;total=6``."""
    beside = [part.partition(";")[2] for part in path.split("/")]
    names = list(names)
    return any(said_in_pairs(names, pairs) for pairs in beside)


@dataclasses.dataclass
class Place:
    """Where a route reads the amount."""

    where: str
    #: The names a request may say it under there.
    names: Set[str]
    #: The declared arguments that hold it, each with the part of the route
    #: that takes it. None when the route reads the request by hand.
    readers: List[Tuple[Any, Any]]
    #: One argument is the whole JSON body, and several are its members.
    whole: bool = False
    #: Something else on the route may read the amount for itself, with a
    #: default of its own, so the request has to say it.
    unseen: bool = False
    #: An argument of the endpoint itself holds the amount.
    own: bool = False
    #: The route declares an argument, or a member of one, of that name.
    declared: bool = False
    #: The owner gave a plain name, and the route does not say where it reads
    #: it: the JSON body, or the query of a request that carries no body.
    plain: bool = False
    #: The same, on a FastAPI route that declares query parameters, or that only
    #: a dependency of its own reads the request for: nothing it declares says
    #: that it reads the JSON body by hand.
    guessed: bool = False


# -- where the route reads it ------------------------------------------------


def find_place(request: Request, amount: str, tool: str) -> Place:
    """The one place the route reads ``amount`` from, by what it declares.

    Raises:
      ValueError: the route reads that name in two places, in one the guard
        does not look at, or nowhere.
    """
    start = f"'{tool}': amount={amount!r}"
    route = request.scope.get("route")
    endpoint = getattr(route, "dependant", None)  # FastAPI says what its routes read
    parts = list(_parts(endpoint))
    by_hand = endpoint is None or any(
        (part.request_param_name or getattr(part, "http_connection_param_name", None))
        and not isinstance(part.call, SecurityBase)
        for part in parts
    )
    body_field = getattr(route, "body_field", None)
    body = "form" if isinstance(getattr(body_field, "field_info", None), Form) else _BODY
    bodies = [(part, field) for part in parts for field in part.body_params]
    whole = any(field is body_field for _, field in bodies)
    keys = {"" if whole else _key(field) for _, field in bodies}

    in_query, by_body = amount.startswith(QUERY), amount.startswith(IN_BODY)
    by_path = amount.startswith(IN_PATH)
    amount = amount_name(amount)
    found: Dict[Tuple[str, Tuple[str, ...]], List[Tuple[Any, Any]]] = {}
    in_body = {amount}
    for where, fields in (
        ("path", [(p, f) for p in parts for f in p.path_params]),
        ("query", [(p, f) for p in parts for f in p.query_params]),
        ("headers", [(p, f) for p in parts for f in p.header_params]),
        ("cookies", [(p, f) for p in parts for f in p.cookie_params]),
        (body, bodies),
    ):
        for part, field in fields:
            names = _said_as(field, amount, start)
            if names and where == body:  # arguments of one name share the body
                in_body |= names
                names = {"" if whole else _key(field)}
            if names:
                found.setdefault((where, tuple(sorted(names))), []).append((part, field))
    if in_query:
        found = {key: readers for key, readers in found.items() if key[0] == "query"}
        if not found and by_hand:
            return Place("query", {amount}, [])
    elif by_body:
        found = {key: readers for key, readers in found.items() if key[0] == body}
    elif by_path:
        found = {key: readers for key, readers in found.items() if key[0] == "path"}
        if not found and (endpoint is None or amount in request.path_params):
            return Place("path", {amount}, [])
    elif amount in request.path_params:
        found.setdefault(("path", (amount,)), [])
    if len(found) > 1:
        places = [place for place in _PLACES if any(where == place for where, _ in found)]
        twice = " and its ".join(places) if len(places) > 1 else f"{places[0]}, twice"
        raise ValueError(
            f"{start} names two things: this route reads it from its {twice}. Give one of them "
            "another name"
        )
    for (where, said), readers in found.items():
        for part, _ in readers:
            if _is_class(part) and not _is_model(part):
                raise ValueError(
                    f"{start} is a member of {part.call.__name__}, which takes more than the URL, "
                    "headers and cookies, so the guard cannot build it to see what it makes of the "
                    "amount. Take the amount as an argument of its own"
                )
        unseen = by_hand or (
            where == "query"
            and any(
                _takes_extra(kind)
                for part in parts
                for field in part.query_params
                for kind in _kinds(_type(field))
            )
        )
        if where == _BODY:
            taken = [id(field) for _, field in readers]
            for part, field in bodies:
                if (("" if whole else _key(field)),) != said or id(field) in taken:
                    continue
                kinds = list(_kinds(_type(field)))
                if any(_is_dict(kind) for kind in kinds):
                    readers.append((part, field))  # it may hold the amount too
                unseen = unseen or not all(_is_closed(kind) for kind in kinds)
        if where in ("headers", "cookies", "form"):
            raise ValueError(
                f"{start} is read from the path, the query or a JSON body, and this route takes "
                f"it from its {where}"
            )
        names = in_body if where == _BODY else set(said)
        own = any(part is endpoint for part, _ in readers)
        return Place(where, names, readers, whole, unseen=unseen, own=own, declared=True)

    # Not declared. A body that is a plain dict may hold any name, and so may
    # the request of a route that declares nothing and reads it by hand.
    kinds = [kind for _, field in bodies for kind in _kinds(_type(field))]
    if not in_query and not by_path:
        if body == _BODY and len(keys) == 1 and all(_is_dict(kind) for kind in kinds):
            return Place(_BODY, {amount}, bodies, whole)
        if by_hand and (by_body or not bodies):
            if by_body:
                if endpoint is None or request.method.upper() in BODY_BOUND_METHODS:
                    return Place(_BODY, {amount}, [])
            elif request.method.upper() in BODY_BOUND_METHODS:
                asks = any(part.query_params for part in parts)
                guessed = endpoint is not None and (asks or not endpoint.request_param_name)
                return Place(_BODY, {amount}, [], plain=True, guessed=guessed)
            elif not any(part.query_params for part in parts):
                # A GET, say, which carries no body. One that declares query
                # parameters would declare this one too.
                return Place("query", {amount}, [], plain=True)
    has = dict.fromkeys(name for kind in kinds for name in _members(kind))
    raise ValueError(
        f"{start} names something this route does not read"
        + (f": its {body} has {', '.join(has)}, and no member inside those counts" if has else "")
        + (
            f'. If it reads the JSON body by hand, write amount="body:{amount}". If it reads the '
            f'query by hand, write amount="query:{amount}"'
            if by_hand
            else ""
        )
    )


def _parts(endpoint: Any) -> Iterator[Any]:
    """A FastAPI route's own arguments, and those of everything it depends on."""
    waiting = [] if endpoint is None else [endpoint]
    while waiting:
        part = waiting.pop()
        if part.call is None or getattr(part.call, GUARD, None) is not part.call:
            yield part
            waiting.extend(part.dependencies)


def _said_as(field: Any, amount: str, start: str) -> Set[str]:
    """The names a request may say ``amount`` under in one declared argument:
    none when that argument does not hold it.

    Raises:
      ValueError: it has a default that is made anew for each request.
    """
    names: Set[str] = set()
    infos = [field.field_info]
    for kind in _kinds(_type(field)):
        members = _members(kind)
        name = _pick(members, amount)
        if name is not None:
            infos.append(members[name])
            names |= {name} | _aliases(members[name])
        elif not members and amount in (field.name, _key(field)):
            names.add(_key(field))
    infos += [getattr(info, "default", None) for info in infos]
    made = [getattr(info, "default_factory", None) for info in infos]
    if names and any(factory not in (None, dataclasses.MISSING) for factory in made):
        raise ValueError(
            f"{start} has a default that is made anew for each request (default_factory), so the "
            "guard cannot know it. Give it a plain default"
        )
    return names


def _key(field: Any) -> str:
    """The name a request gives an argument, as FastAPI looks it up."""
    return getattr(field, "validation_alias", None) or field.alias


def _type(field: Any) -> Any:
    return getattr(field.field_info, "annotation", None) or getattr(field, "type_", Any)


def _kinds(kind: Any) -> Iterator[Any]:
    """Each type an annotation allows, None left out."""
    # type Order = ..., and NewType("Order", ...)
    kind = getattr(kind, "__value__", getattr(kind, "__supertype__", kind))
    origin = get_origin(kind)
    if origin is Annotated:
        yield from _kinds(get_args(kind)[0])
    elif origin in (Union, getattr(types, "UnionType", Union)):
        for choice in get_args(kind):
            yield from _kinds(choice)
    elif kind is not type(None):
        yield kind


def _is_dict(kind: Any) -> bool:
    kinds = (dict, collections.abc.Mapping, collections.abc.MutableMapping)
    return kind is Any or kind in kinds or get_origin(kind) in kinds


def _is_closed(kind: Any) -> bool:
    """Whether a type holds the members it declares and no others."""
    members = _members(kind)
    return bool(members) and "root" not in members and not _takes_extra(kind)


def _takes_extra(kind: Any) -> bool:
    # A model has the first, a pydantic dataclass or a TypedDict the second.
    configs = [getattr(kind, name, None) for name in ("model_config", "__pydantic_config__")]
    return any(isinstance(config, dict) and config.get("extra") == "allow" for config in configs)


def _members(kind: Any) -> Dict[str, Any]:
    """The members a model, a dataclass or a TypedDict declares."""
    for declared in ("__pydantic_fields__", "model_fields", "__fields__"):
        members = getattr(kind, declared, None)
        if isinstance(members, dict):
            return members
    if dataclasses.is_dataclass(kind):
        return {f.name: f for f in dataclasses.fields(kind)}
    if hasattr(kind, "__required_keys__"):
        return dict.fromkeys(kind.__annotations__)
    return {}


def _pick(members: Dict[str, Any], amount: str) -> Optional[str]:
    """The member that ``amount`` names: by its own name first, then by its alias."""
    if amount in members:
        return amount
    return next((name for name, info in members.items() if amount in _aliases(info)), None)


def _aliases(info: Any) -> Set[str]:
    alias = getattr(info, "validation_alias", None) or getattr(info, "alias", None)
    choices = getattr(alias, "choices", [alias])
    return {choice for choice in choices if isinstance(choice, str)}


# -- what the request says there ---------------------------------------------


class Reading:
    """What one request spends, for ``Call.amount``. The guard calls it once
    everything else about the credential is fine. It gives NaN, which the guard
    refuses, when the request does not say the amount once, as a number, in the
    place the route reads it and in no other, and raises what the route itself
    raises for the request."""

    def __init__(self, request: Request, amount: str, place: Place, sent: Any) -> None:
        self._request = request
        self._amount = amount_name(amount)
        self._place = place
        self._sent = sent
        #: What the route itself raises for this request: one that does not fit
        #: its arguments, or an error of its own validator.
        self.problem: Optional[Exception] = None
        #: Why the amount does not count where the guard cannot see all that
        #: reads it, and what to send: the request leaves it to a default, say.
        self.unsaid: Optional[str] = None
        #: Where the guard looked for a plain name, when it did not find it.
        self.looked: Optional[str] = None
        #: Where the guard read a plain name, when that is not the path and the
        #: route does not declare it.
        self.found: Optional[str] = None
        self._open = amount == self._amount and not place.declared and place.where != "path"

    @property
    def elsewhere(self) -> Optional[str]:
        """Where the request says it, when the route reads a JSON body by hand:
        the ``query``, or a ``form``."""
        if self._place.where != _BODY or self._place.readers or self._place.plain:
            return None
        kind = self._request.headers.get("content-type", "").lower()
        if kind.startswith(("multipart/form-data", "application/x-www-form-urlencoded")):
            return "form"
        return "query" if self._asked() else None

    def _asked(self) -> List[Tuple[str, str]]:
        held = dict(self._request.query_params.multi_items())
        query = self._request.scope.get("query_string") or b""
        return [(key, held.get(key, "")) for key in said_in_pairs(self._place.names, query)]

    def _reads_as(self, key: str) -> bool:
        """Whether a reader may take ``key`` for the amount."""
        return any(reads_as(name, key) for name in self._place.names)

    def _respelled(self, held: Any, *also: str) -> bool:
        """Whether ``held`` says the amount, or an argument in ``also``, under
        another name that a reader may take for it."""
        if not isinstance(held, dict):
            return False
        names = {*self._place.names, *also}
        return any(key not in names and any(reads_as(n, key) for n in names) for key in held)

    def _beside_the_path(self) -> bool:
        """Whether the path says the amount in another place than its own
        parameter."""
        params = self._request.path_params
        if self._place.where != "path" and any(self._reads_as(key) for key in params):
            return True
        raw = self._request.scope.get("raw_path")
        path = _decoded_once(raw) if isinstance(raw, (bytes, bytearray)) else None
        path = self._request.scope["path"] if path is None else path
        return self._respelled(params) or said_in_path(self._place.names, path)

    def __call__(self) -> Union[int, float]:
        spends = self._count()
        if self._place.plain and math.isnan(spends):
            held = ", ".join(self._request.path_params) or "none came"
            self.looked = f"the route's path parameters ({held}), then in the {self._place.where}"
        elif self._open and not math.isnan(spends):
            self.found = self._place.where
        return spends

    def _count(self) -> Union[int, float]:
        place, asked = self._place, self._asked()
        sent = self._sent if isinstance(self._sent, dict) else {}
        if self._sent is _UNCLEAR or len(asked) > (1 if place.where == "query" else 0):
            return math.nan
        if place.where != _BODY and any(self._reads_as(key) for key in sent):
            return math.nan
        keys = [] if place.whole or place.where != _BODY else [_key(f) for _, f in place.readers]
        if (
            self._respelled(sent, *keys)
            or any(self._respelled(sent.get(key)) for key in keys)
            or any(key not in place.names for key, _ in asked)
            or self._beside_the_path()
        ):
            return math.nan
        if not place.readers:
            (name,) = place.names
            if place.where == _BODY:
                if self._request.method.upper() not in BODY_BOUND_METHODS:
                    return math.nan
                return _counted(sent.get(name))
            params = dict(asked) if place.where == "query" else self._request.path_params
            return _counted(_number(params.get(name)))
        try:
            values = [_counted(value) for value in self._declared()]
        except RecursionError:
            return math.nan
        except Exception as exc:
            self.problem = exc
            raise
        if place.unseen:
            said = self._said(dict(asked))
            if said is None:
                self.unsaid = f"does not say {self._amount} by that name"
            elif not place.own and _counted(_number(said)) != values[0]:
                self.unsaid = f"says another {self._amount} than the route's own models make of it"
            if self.unsaid:
                return math.nan
        return values[0] if all(value == values[0] for value in values) else math.nan

    def _said(self, asked: Dict[str, str]) -> Any:
        """The amount as the request itself says it under the name the owner
        gave, or None: a part of the route that the guard cannot see into may
        read it there, with a default of its own."""
        place, held, amount = self._place, self._sent, self._amount
        if place.where != _BODY:
            held = asked if place.where == "query" else self._request.path_params
            return held.get(amount) if place.names.intersection(held) == {amount} else None
        if not place.whole:
            key = _key(place.readers[0][1])
            if not isinstance(held, dict) or (amount in held and key != amount):
                return None
            held = held.get(key)
            if not isinstance(held, dict):
                return held if key == amount else None
        if not isinstance(held, dict):
            return held
        return held.get(amount) if place.names.intersection(held) == {amount} else None

    def _declared(self) -> Iterator[Any]:
        """The amount in each argument that holds it, filled as FastAPI does.

        Raises:
          RequestValidationError: the request does not fit the route.
        """
        place = self._place
        for part, field in place.readers:
            if place.where == _BODY:
                value, errors = _argument(field, place.whole, self._sent)
                _fits(errors)
            else:
                values = self._params(part)
                # Depends() on a model: it has validators too.
                value = part.call(**values) if _is_model(part) else values.get(field.name)
            value = _member(field, value, self._amount)
            yield value if place.where == _BODY else _number(value)

    def _params(self, part: Any) -> Dict[str, Any]:
        """The arguments one part of the route takes from outside the body."""
        request, out = self._request, {}
        for fields, sent in (
            (part.path_params, request.path_params),
            (part.query_params, request.query_params),
            (part.header_params, request.headers),
            (part.cookie_params, request.cookies),
        ):
            values, errors = request_params_to_args(fields, sent)
            _fits(errors)
            out.update(values)
        return out


def _fits(errors: Any) -> None:
    if errors:
        raise RequestValidationError(errors if isinstance(errors, list) else [errors])


def _is_model(part: Any) -> bool:
    """Whether a part of the route is ``Depends()`` on a model, made from
    nothing but the request's URL, headers and cookies."""
    given = "request websocket http_connection response background_tasks security_scopes".split()
    return _is_class(part) and not (
        part.dependencies
        or part.body_params
        or any(getattr(part, f"{name}_param_name", None) for name in given)
    )


def _is_class(part: Any) -> bool:
    return isinstance(part.call, type) and bool(_members(part.call))


def _argument(field: Any, whole: bool, sent: Any) -> Tuple[Any, Any]:
    """What the route gets for one argument it takes from its JSON body, and
    the errors when it does not accept it: FastAPI's own steps. On a copy, for
    a validator may change what it is given."""
    loc: Tuple[str, ...] = ("body",) if whole else ("body", _key(field))
    left_out = [{"type": "missing", "loc": loc, "msg": "Field required", "input": None}]
    if not whole and sent is not None:
        if not isinstance(sent, dict):
            return None, left_out
        sent = sent.get(_key(field))
    if sent is None:
        return (None, left_out) if field.field_info.is_required() else (field.default, [])
    return field.validate(copy.deepcopy(sent), {}, loc=loc)


def _member(field: Any, value: Any, amount: str) -> Any:
    """The amount in what one argument holds: its member, or the argument
    itself when that is what ``amount`` names, or None when it has none."""
    if isinstance(value, dict):
        return value.get(amount)
    members = _members(type(value))
    if not members:
        return value if amount in (field.name, _key(field)) else None
    name = _pick(members, amount)
    return None if name is None else getattr(value, name)


def _counted(value: Any) -> Union[int, float]:
    spends = call_spend({"amount": value}, "amount")
    return math.nan if spends is None else spends


def _number(sent: Any) -> Any:
    """The number in a text, a query parameter say; NaN for text that is not a plain one."""
    if not isinstance(sent, str):
        return sent
    if not re.fullmatch(r"[0-9]{1,300}(\.[0-9]{1,300})?", sent):
        return math.nan
    return float(sent) if "." in sent else int(sent)


def _packed(request: Request) -> bool:
    """Whether the body is packed, with gzip say."""
    said = ", ".join(request.headers.getlist("content-encoding")).strip(" \t").lower()
    return said not in ("", "identity")


#: Letters that write every name in ASCII as UTF-8 does. The body still has to be
#: UTF-8.
_LETTERS = ("utf-8", "utf8", "us-ascii", "iso-8859-1", "latin1", "windows-1252")


def _kind(kinds: str) -> str:
    """What the sender says a body is, or ``unknown`` when its letters are not
    UTF-8."""
    kind, *parts = [part.strip() for part in kinds.lower().split(";")]
    for part in parts:
        letters = part.partition("=")[2].strip().strip('"')
        if part.startswith("charset") and letters not in _LETTERS:
            return "unknown"
    return kind


async def read_json(
    request: Request,
    place: Place,
    load: Callable[[], Awaitable[bytes]],
    body_has_no_amount: bool = False,
) -> Any:
    """The JSON the request's body holds, as the route's own request reads it:
    None when it holds none, and ``_UNCLEAR`` when two readers may differ about
    it, or when the amount is in the URL and a form says it too. With
    ``body_has_no_amount``, a body beside an amount in the URL is left alone, and
    a plain name is not looked for in it.

    Raises:
      UnreadableBody: a body the guard cannot look into, such as an upload.
      TooManyParts: a form with more parts than every server reads.
      MissingBody: the headers say that a body comes, and none did.
    """
    if body_has_no_amount and (place.where != _BODY or place.plain):
        return None
    if place.where == "path" and not place.names & request.path_params.keys():
        return None  # the path does not say it, so it is refused whatever the body holds
    declared = place.where == _BODY and bool(place.readers)
    kinds = ", ".join(request.headers.getlist("content-type"))
    if "," in kinds:
        return _UNCLEAR  # two types, and the next reader may pick the other
    kind, packed = _kind(kinds), _packed(request)
    form = getattr(request, "_form", None)  # FastAPI read it already
    if form is not None and place.where != _BODY:
        if len(form) > _MOST_PARTS:
            raise TooManyParts()
        said = any("%" in key or reads_as(name, key) for key in form for name in place.names)
        return _UNCLEAR if said else None
    if kind == "application/x-www-form-urlencoded" and not packed:
        if place.where == _BODY:
            return _UNCLEAR
        sent = await _whole(request, load)
        if too_many_parts(sent):
            raise TooManyParts()
        text = _decoded(sent)
        # Some readers go by what the body looks like.
        if text is None or _may_be_an_object(text) or _AROUND.sub("", text)[:1] == "[":
            return _UNCLEAR
        return _UNCLEAR if said_in_pairs(place.names, sent) else None
    if kind not in ("", "text/plain", "text/json", "application/json"):
        if not kind.endswith("+json"):
            if form is not None or await _holds_a_body(request, load):
                raise UnreadableBody()
            await _whole(request, load)
            return None
    body = await _whole(request, load)
    if not body.strip():
        return None
    if declared and kind and not kind.startswith("application/"):
        return _UNCLEAR  # FastAPI gives the route the bytes
    text = _decoded(body)
    if text is None:
        return _UNCLEAR
    # A byte order mark is no part of the JSON: a reader drops it, or takes no
    # such body.
    text = text[1:] if text.startswith("\ufeff") else text
    if packed and not _may_be_an_object(text):
        return _UNCLEAR  # the next reader unpacks it
    if not declared and "\0" not in text and not _may_be_an_object(text):
        return None  # nobody finds a member in this
    try:
        if _depth(text) > _DEEPEST:
            return _UNCLEAR
        # A member named twice reads differently to the next reader.
        read = json.loads(text, object_pairs_hook=_once, parse_constant=_finite)
        if isinstance(read, dict) and any(_HALF.search(name) for name in read):
            return _UNCLEAR  # half of a surrogate pair, which some readers replace
        return await request.json()
    except (ValueError, RecursionError):
        return _UNCLEAR


#: Half of a surrogate pair in a text.
_HALF = re.compile("[\ud800-\udfff]")


def _may_be_an_object(text: str) -> bool:
    """Whether a reader that takes comments or odd white space may find JSON in
    a text that is not declared to be an object."""
    return _AROUND.sub("", text).startswith(("{", "//", "/*"))


def _depth(text: str) -> int:
    """How deep a JSON text nests."""
    deepest = depth = 0
    for mark in re.findall(r"[\[{\]}]", re.sub(r'"(?:[^"\\]|\\.)*"', "", text, flags=re.S)):
        depth += 1 if mark in "[{" else -1
        deepest = max(deepest, depth)
    return deepest


def carries_body(request: Request) -> bool:
    """Whether the request's headers say it has a body: a ``Content-Length``
    other than 0, or any ``Transfer-Encoding``."""
    if "transfer-encoding" in request.headers:
        return True
    lengths = request.headers.getlist("content-length")
    return any(re.fullmatch(r"[ \t]*0+[ \t]*", value) is None for value in lengths)


async def _whole(request: Request, load: Callable[[], Awaitable[bytes]]) -> bytes:
    """The body.

    Raises:
      MissingBody: the headers say that one comes, and none did, so the route may
        read one that the guard never saw.
    """
    body = await load()
    if not body and carries_body(request):
        raise MissingBody()
    return body


async def _holds_a_body(request: Request, load: Callable[[], Awaitable[bytes]]) -> bool:
    lengths = request.headers.getlist("content-length")
    if any(re.fullmatch(r"[ \t]*0+[ \t]*", length) is None for length in lengths):
        return True
    try:
        return bool(await load())
    except TooLarge:
        return True


def _decoded(body: bytes) -> Optional[str]:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _once(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a member named twice")
    return out
