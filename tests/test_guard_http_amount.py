"""Where a web route's guard reads the amount a request spends.

FastAPI reads the annotations of the routes below, so this file leaves out
``from __future__ import annotations``.
"""

import asyncio
import dataclasses
import json
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from importlib.util import find_spec
from typing import Annotated, Literal, Optional, Union

import pytest
from _guard_kit import allow_all, identity, policy

from vouch.guard import Guard
from vouch.replay import MemoryReplayStore

TARGET = "payments.example.com"
#: FastAPI takes forms only with python-multipart.
FORMS = bool(find_spec("python_multipart") or find_spec("multipart"))


def test_an_amount_counts_only_where_the_route_reads_it(caplog):
    """A route whose amount has a default of its own: a small amount said where
    the route does not look must not let that default through."""
    pytest.importorskip("fastapi")
    pydantic = pytest.importorskip("pydantic", minversion="2")
    from fastapi import (
        BackgroundTasks,
        Body,
        Cookie,
        Depends,
        FastAPI,
        Form,
        Header,
        Path,
        Query,
        Request,
    )
    from fastapi.testclient import TestClient
    from starlette.requests import HTTPConnection

    from vouch.guard.fastapi import RouteGuard

    root, company = identity()
    did, agent = identity()
    intent = {"action": "pay", "target": TARGET, "resource": "pay", "delegatee": did}
    grant = company.sign({**intent, "policy": {"maxSpend": 100}}, valid_seconds=600)
    api = FastAPI()
    route_guard = RouteGuard(
        Guard(
            policy({"roots": [root]}, [allow_all()], target=TARGET, checks={"revocation": False}),
            replay_store=MemoryReplayStore(),
        )
    )
    ran = []

    def reads(path, amount="total"):
        guard = Depends(route_guard(action="pay", resource="pay/bob", amount=amount))
        return api.post(path, dependencies=[guard])

    class Order(pydantic.BaseModel):
        total: float = 1000

    class Renamed(pydantic.BaseModel):
        model_config = {"populate_by_name": True}
        total: float = pydantic.Field(1000, alias="sum")

    @reads("/body")
    def body(order: Order):
        ran.append(order.total)

    @reads("/maybe")
    def maybe(order: Optional[Order] = None):
        ran.append(order.total if order else 1000)

    @reads("/two")
    def two(total: float = Body(1000), note: str = Body("")):
        ran.append(total)

    @reads("/renamed")
    def renamed(order: Renamed):
        ran.append(order.total)

    @reads("/query")
    def query(total: float = 1000):
        ran.append(total)

    @reads("/query-renamed")
    def query_renamed(total: float = Query(1000, alias="sum")):
        ran.append(total)

    def shared(total: float = 1000):
        return total

    @reads("/shared")
    def through_a_dependency(total: float = Depends(shared)):
        ran.append(total)

    @reads("/raw-body")
    async def raw_body(request: Request):
        ran.append((await request.json()).get("total", 1000))

    @reads("/raw-query", "query:total")
    async def raw_query(request: Request):
        ran.append(float(request.query_params.get("total", 1000)))

    if FORMS:

        @reads("/form")
        def form(total: float = Form(1000)):
            ran.append(total)

        @reads("/twice-form/{total}")
        def twice_form(spent: float = Form(1000, alias="total")):
            ran.append(spent)

        @reads("/form-beside")
        def form_beside(total: float = Body(1000), receipt: str = Form("")):
            ran.append(total)

        @reads("/form-by-hand")
        async def form_by_hand(request: Request, receipt: str = Form("")):
            ran.append(float((await request.form()).get("total", 1000)))

    @reads("/misnamed", "amount")
    def misnamed(order: Order):
        ran.append(order.total)

    @reads("/path/{total}")
    async def path(total: float, request: Request):
        ran.append(total)

    # One name for two things, and the guard cannot know which one is spent.
    def counted(total: bool = False):
        return total

    @reads("/twice")
    def twice(order: Order, count: bool = Depends(counted)):
        ran.append(order.total)

    @reads("/twice-nested")
    def twice_nested(order: Order, note: str = Body(""), count: bool = Depends(counted)):
        ran.append(order.total)

    @reads("/twice/{total}")
    def twice_path(total: float, order: Order):
        ran.append(order.total)

    @reads("/header")
    def header(total: float = Header(1000)):
        ran.append(total)

    @reads("/cookie")
    def cookie(total: float = Cookie(1000)):
        ran.append(total)

    # Bodies whose shape says in its own way where the amount is.
    class Part(pydantic.BaseModel):
        kind: Literal["part"]
        total: float

    class Full(pydantic.BaseModel):
        kind: Literal["full"]

    class Card(pydantic.BaseModel):
        kind: Literal["card"]
        total: float = pydantic.Field(alias="sum")

    class Loose(pydantic.BaseModel):
        model_config = {"extra": "allow"}
        spends: float = 1000

    @dataclasses.dataclass
    class Plain:
        spends: float = 1000

    @dataclasses.dataclass
    class Sized:
        total: float = 1000

    @reads("/either")
    def either(
        order: Annotated[Union[Part, Full, Card], pydantic.Field(discriminator="kind")],
    ):
        ran.append(getattr(order, "total", 1000))

    @reads("/loose")
    def loose(order: Loose):
        ran.append(order.spends)

    @reads("/plain")
    def plain(order: Plain):
        ran.append(order.spends)

    @reads("/sized")
    def sized(order: Sized):
        ran.append(order.total)

    @reads("/dict")
    def a_dict(order: dict):
        ran.append(order.get("total", 1000))

    @reads("/default")
    def default(order: Order = Order(), note: str = Body("")):  # noqa: B008
        ran.append(order.total)

    @reads("/both")
    def both(total: float = Body(1000), order: Order = Body(Order())):  # noqa: B008
        ran.append(total + order.total)

    @reads("/union-twice")
    def union_twice(order: Union[Part, Full], total: float = Body(1000)):
        ran.append(total)

    @reads("/beside")
    def beside(order: Union[Part, Full], note: dict = Body({})):  # noqa: B008
        ran.append(getattr(order, "total", 1000))

    def log(order: dict):
        return order

    @reads("/number")
    def number(order: Union[Part, int]):
        ran.append(getattr(order, "total", 1000))

    class Entry(pydantic.BaseModel):
        total: float = 0

    def book(order: Entry):
        return order

    @reads("/booked")
    def booked(order: dict, entry: Annotated[Entry, Depends(book)]):
        ran.append(order.get("total", 1000))

    # What else reads the request may have a default of its own.
    @reads("/both-ways")
    async def both_ways(request: Request, entry: Annotated[Entry, Depends(book)]):
        ran.append((await request.json()).get("total", 1000))

    @reads("/as-object")
    def as_object(order: Annotated[object, Body()], entry: Annotated[Entry, Depends(book)]):
        ran.append(order.get("total", 1000))

    @reads("/renamed-both-ways")
    async def renamed_both_ways(request: Request, order: Renamed):
        ran.append((await request.json()).get("total", 1000))

    class Needed(pydantic.BaseModel):
        total: float

    @reads("/needed-both-ways")
    async def needed_both_ways(request: Request, order: Needed):
        ran.append(order.total)

    def asks(total: float = 0):
        return total

    class Capped(pydantic.BaseModel):
        total: float

        @pydantic.field_validator("total")
        @classmethod
        def at_most_five(cls, total):
            return min(total, 5)

    def capped(order: Capped):
        return order

    class Open(pydantic.BaseModel):
        model_config = {"extra": "allow"}
        note: str = ""

    @reads("/capped-both-ways")
    async def capped_both_ways(request: Request, order: Annotated[Capped, Depends(capped)]):
        ran.append(float((await request.json())["total"]))

    @reads("/alias-both-ways")
    async def alias_both_ways(
        request: Request, total: Annotated[float, Body(alias="sum", embed=True)]
    ):
        ran.append((await request.json()).get("total", 1000))

    @reads("/path-both-ways/{sum}")
    async def path_both_ways(request: Request, total: Annotated[float, Path(alias="sum")]):
        ran.append((await request.json()).get("total", 1000))

    @reads("/open-query")
    def open_query(asked: Annotated[Open, Query()], total: Annotated[float, Depends(asks)]):
        ran.append(float((asked.model_extra or {}).get("total", 1000)))

    @reads("/connection")
    def connection(asked: HTTPConnection, total: Annotated[float, Depends(asks)]):
        ran.append(float(asked.query_params.get("total", 1000)))

    @dataclasses.dataclass
    class Told:
        tasks: BackgroundTasks
        total: float = 0

    @reads("/told")
    def told(line: Annotated[Told, Depends()]):
        ran.append(line.total)

    @reads("/asked-both-ways")
    async def asked_both_ways(request: Request, asked: Annotated[float, Depends(asks)]):
        ran.append(float(request.query_params.get("total", 1000)))

    class Fee(pydantic.BaseModel):
        total: float

        @pydantic.model_validator(mode="before")
        @classmethod
        def added(cls, data):
            data["total"] += data.pop("fee", 0)
            return data

    @reads("/fee")
    def with_fee(order: Fee):
        ran.append(order.total)

    class Units(pydantic.BaseModel):
        total: float = 1000

        @pydantic.field_validator("total")
        @classmethod
        def cents(cls, units):
            return units * 100

    @reads("/model-depends")
    def model_depends(order: Annotated[Units, Depends()]):
        ran.append(order.total)

    class Line(Units):
        order: int

    @reads("/model-depends/{order}")
    def model_from_the_path(line: Annotated[Line, Depends()]):
        ran.append(line.total)

    class Lines(Units):
        items: Annotated[list[int], Body()]

    @reads("/lines")
    def lines(line: Annotated[Lines, Depends()]):
        ran.append(line.total)

    @reads("/raw-json")
    async def raw_json(request: Request, notify: bool = False):
        ran.append((await request.json()).get("total", 1000))

    @reads("/log")
    def logged(order: Union[Part, Full], entry: Annotated[dict, Depends(log)]):
        ran.append(getattr(order, "total", 1000))

    async def own(request: Request, total: float = 1000):
        return total

    @reads("/own-dependency")
    def own_dependency(order: Order, also: float = Depends(own)):
        ran.append(order.total)

    asked = Depends(route_guard(action="pay", resource="pay/bob", amount="total"))

    @api.get("/requests", dependencies=[asked])
    def requests(request: Request, spends: float = 1000):
        ran.append(spends)

    @reads("/fresh")
    def fresh(total: float = Body(default_factory=lambda: 1000, embed=True)):
        ran.append(total)

    @reads("/pair")
    def pair(order: Order, other: Order):
        ran.append(order.total + other.total)

    def seen(order: Order):
        return order

    @reads("/shared-body")
    def shared_body(order: Order, again: Annotated[Order, Depends(seen)]):
        ran.append(order.total)

    @reads("/renamed-path/{sum}")
    def renamed_path(total: float = Path(alias="sum")):
        ran.append(total)

    # It declares no total, so a plain name is in the JSON body.
    @reads("/raw-plain/{to}")
    async def raw_plain(request: Request):
        ran.append((await request.json()).get("total", 1000))

    @reads("/declared-body/{to}", "body:total")
    def declared_body(to: str, order: Order):
        ran.append(order.total)

    @reads("/nothing")
    def nothing(name: str = "x"):
        ran.append(1000)

    client = TestClient(api, raise_server_exceptions=False)

    def signed(stated=5, under=grant):
        call = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": stated}
        return {"Vouch-Credential": json.dumps(agent.sign(call, parent_credential=under))}

    def send(path, sent, stated=5, under=grant, **kind):
        headers = {**signed(stated, under), **kind}
        body = {"content": sent} if isinstance(sent, (str, bytes)) else {"json": sent}
        return client.post(path, headers=headers, **body).status_code

    in_body = ("/body", "/maybe", "/two", "/raw-body")
    for path in in_body:
        assert send(path, {"total": 5}) == 200, path
        for sent in ({}, [], None, {"total": None}):
            assert send(f"{path}?total=5", sent) == 403, (path, sent)
            assert send(path, sent) in (403, 422), (path, sent)
        assert send(f"{path}?total=5000", {"total": 5}) == 403, path
        assert send(f"{path}?total[]=5000", {"total": 5}) == 403, path
    in_query = ("/query", "/shared", "/raw-query")
    for path in in_query:
        assert send(f"{path}?total=5", {}) == 200, path
        assert send(path, {"total": 5}) == 403, path
        assert send(f"{path}?total=5&total=5000", {}) == 403, path
        assert send(f"{path}?total[]=5000&total=5", {}) == 403, path
    # Under another name in the request, whichever of them the route takes.
    assert send("/renamed", {"sum": 5}) == send("/renamed", {"total": 5}) == 200
    assert send("/renamed", {"total": 5, "sum": 5000}) == 403
    assert send("/query-renamed?sum=5", {}) == 200
    assert send("/query-renamed?total=5", {}) == 403
    # Said in the body too, where a route that reads it by hand could take it.
    in_query = (*(f"{path}?total=5" for path in in_query), "/path/5")
    unreadable = (
        '{"a":1,"a":2}',
        '{"total":5000',
        '{"total":NaN}',
        '{"total":5}'.encode("utf-16-be"),
    )
    for path in in_query:
        for sent in ({"total": 5}, {"total": 5000}, {"total": None}, *unreadable):
            assert send(path, sent, **{"content-type": "application/json"}) == 403, (path, sent)
    assert send("/path/5", {"note": 1}) == send("/path/5", 'pay {"total":1}') == 200
    assert send("/path/5?total=5", {}) == 403
    assert ran == [5] * (len(in_body) + len(in_query) + 4)

    # Whatever the body is declared as, the guard counts what the route gets.
    ran.clear()
    assert send("/raw-plain/bob", {"total": 5}) == 200
    assert send("/raw-plain/bob", {}) == 403
    assert send("/raw-plain/bob?total=5", {"total": 5}) == 403
    assert send("/declared-body/bob", {"total": 5}) == 200
    assert send("/declared-body/bob", {"total": 5, "order.total": 5000}) == 403
    assert send("/declared-body/bob?order[total]=5000", {"total": 5}) == 403
    ran.clear()
    assert send("/either", {"kind": "part", "total": 5}) == 200
    assert send("/either", {"kind": "card", "sum": 5}) == 200
    assert send("/either", {"kind": "card", "sum": 5000, "total": 5}) == 403
    assert send("/either", {"kind": "full", "total": 5}) == 403  # it has no such member
    assert send("/either", {"kind": "other", "total": 5}) == 422  # the route refuses it too
    assert send("/sized", {"total": 5}) == send("/dict", {"total": 5}) == 200
    assert send("/sized", {}) == send("/dict", {}) == 403
    assert send("/renamed-path/5", {}) == send("/shared-body", {"total": 5}) == 200
    assert send("/renamed-path/5000", {"total": 5}) == 403
    for sent in ({}, {"order": None}, {"total": 5}, None):
        assert send("/default", sent) == 403, sent
    # The route's own arithmetic counts once, and only what it reads.
    assert send("/fee", {"total": 4, "fee": 1}) == 200
    assert send("/fee", {"total": 5, "fee": 90}) == 403
    assert send("/model-depends?total=0.05", {}) == send("/raw-json", {"total": 5}) == 200
    assert send("/model-depends?total=5", {}) == send("/raw-json", {"total": 5000}) == 403
    assert send("/number", 5) == send("/booked", {}, 0) == 403
    assert send("/booked", {"total": 5}) == send("/model-depends/7?total=0.05", {}) == 200
    assert send("/model-depends/7?total=5", {}) == 403
    for path in ("/both-ways", "/as-object"):
        assert send(path, {"total": 5}) == 200, path
        assert send(path, {}, 0) == 403, path
    assert send("/asked-both-ways?total=5", {}) == 200
    assert send("/asked-both-ways", {}, 0) == 403
    for body in ({"sum": 5}, {"sum": 5, "total": 5000}):
        assert send("/renamed-both-ways", body) == 403
    for total in (5, "5", "5.0"):
        assert send("/capped-both-ways", {"total": total}) == 200
    assert send("/capped-both-ways", {"total": 5000}) == 403
    assert send("/alias-both-ways", {"sum": 5, "total": 5000}) == 403
    assert send("/path-both-ways/5", {}) == send("/path-both-ways/5", {"total": 5000}) == 403
    for path in ("/open-query", "/connection"):
        assert send(f"{path}?total=5", {}) == 200, path
        assert send(path, {}, 0) == 403, path
    assert send("/needed-both-ways", {}) == 422
    assert send("/needed-both-ways", {"total": 5}) == 200
    assert send("/body", '{"total":5,"note":' + "[" * 900 + "]" * 900 + "}") in (200, 403)
    for path in ("/beside", "/log"):
        full = {"order": {"kind": "full"}, "note": {"total": 5}, "kind": "full", "total": 5}
        assert send(path, full) == 403, path
    assert [total for total in ran if total != 5] == []
    assert len(ran) in (20, 21)
    # A default the request leaves out counts as what it is, so it may be stated.
    ran.clear()
    uncapped = company.sign(intent, valid_seconds=600)
    for path, sent in (("/body", {}), ("/default", None), ("/query", {})):
        assert send(path, sent, 1000, uncapped) == 200
    assert ran == [1000] * 3
    ran.clear()

    # What the guard cannot read, or the route does not, is said and not run.
    for path in ("/misnamed", "/loose", "/plain", "/nothing"):
        assert send(path, {"total": 5}) == 500
    with pytest.raises(ValueError, match="its JSON body has total, and no member inside"):
        TestClient(api).post("/misnamed", json={}, headers=signed())
    unclear = {
        "/twice": "its query and its JSON body",
        "/twice-nested": "its query and its JSON body",
        "/twice/5": "its path and its JSON body",
        "/twice-form/5": "its path and its form",
        "/both": "its JSON body, twice",
        "/union-twice": "its JSON body, twice",
        "/own-dependency": "its query and its JSON body",
        "/form": "this route takes it from its form",
        "/form-beside": "this route takes it from its form",
        "/form-by-hand": "names something this route does not read",
        "/fresh": "made anew for each request",
        "/lines": "a member of Lines, which takes more than the URL",
        "/told": "a member of Told, which takes more than the URL",
        "/pair": "its JSON body, twice",
        "/loose": "does not read: its JSON body has spends",
        "/plain": "does not read: its JSON body has spends",
        "/nothing": "names something this route does not read",
        "/header": "this route takes it from its headers",
        "/cookie": "this route takes it from its cookies",
    }
    sent = {"total": 5, "order": {"total": 5}, "other": {"total": 5}}
    for path, why in unclear.items():
        if "form" in path and not FORMS:
            continue
        assert send(f"{path}?total=1", sent) == 500
        with pytest.raises(ValueError, match=why):
            TestClient(api).post(path, json=sent, headers=signed())
    with pytest.raises(ValueError, match='query by hand, write amount="query:total"'):
        TestClient(api).get("/requests")
    assert ran == []
    assert 'amount="query:total"' in caplog.text
    assert caplog.text.count("pay declares no argument called total") == 1
    for why in ("does not say total by that name", "says another total than the route's own"):
        assert caplog.text.count(f"a request for pay {why}") == 1


def test_the_routes_own_code_runs_only_for_a_caller_who_may():
    """The amount is counted as the route gets it, so the route's validators
    run for it: never for a caller whose credential is not fine otherwise."""
    pytest.importorskip("fastapi")
    pydantic = pytest.importorskip("pydantic", minversion="2")
    from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    _, stranger = identity()
    api = FastAPI()
    rules = policy({"issuers": [did]}, [allow_all()], target=TARGET)
    route_guard = RouteGuard(Guard(rules, replay_store=MemoryReplayStore()))

    def guard_of(amount="total", **more):
        return [Depends(route_guard(action="pay", resource="pay/bob", amount=amount, **more))]

    guarded = guard_of()
    looked_up, ran = [], []

    class Order(pydantic.BaseModel):
        account: str
        total: float

        @pydantic.field_validator("account")
        @classmethod
        def known(cls, account):
            asyncio.get_running_loop()  # it runs where FastAPI runs it
            looked_up.append(account)
            if account != "bob":
                raise HTTPException(404, f"no account {account}")
            return account

    @api.post("/order", dependencies=guarded)
    def order(order: Order):
        ran.append(order.total)

    cents = Annotated[float, pydantic.AfterValidator(lambda units: units * 100)]

    @api.post("/cents", dependencies=guarded)
    def in_cents(total: Annotated[cents, Query()]):
        ran.append(total)

    @api.post("/cents/{total}", dependencies=guarded)
    def path_in_cents(total: cents):
        ran.append(total)

    @api.put("/upload/{total}", dependencies=guard_of(body_has_no_amount=True))
    async def upload(total: float, request: Request):
        ran.append(total)

    @api.put("/any/{total}", dependencies=guarded)
    async def any_body(total: float, request: Request):
        ran.append(total)

    if FORMS:

        @api.post("/receipt", dependencies=guarded)
        def receipt(file: Annotated[UploadFile, File()], total: float, note: str = Form("")):
            ran.append(total)

    async def from_body(request: Request):
        return (await request.json())["total"]

    @api.post("/by-hand", dependencies=guarded)
    def by_hand(total: Annotated[float, Depends(from_body)]):
        ran.append(total)

    client = TestClient(api)
    call = {"action": "pay", "target": TARGET, "resource": "pay/bob"}

    def send(path, signer=agent, amount=5, method="POST", **request):
        held = json.dumps(signer.sign({**call, "amount": amount})) if signer else None
        headers = {**request.pop("headers", {}), **({"Vouch-Credential": held} if held else {})}
        return client.request(method, path, headers=headers, **request)

    for account in ("bob", "zed"):
        sent = {"account": account, "total": 5}
        assert send("/order", None, json=sent).status_code == 401
        assert send("/order", stranger, json=sent).status_code == 401
        assert looked_up == []
    assert send("/order", json={"account": "zed", "total": 5}).status_code == 404
    assert ran == []
    # A request that is signed and does not fit hears from FastAPI what is missing,
    # and has not used its credential.
    signed = {"Vouch-Credential": json.dumps(agent.sign({**call, "amount": 5}))}
    answer = client.post("/order", headers=signed, json={"total": 5})
    assert answer.status_code == 422
    assert answer.json()["detail"][0]["loc"] == ["body", "account"]
    assert client.post("/order", headers=signed, json={"account": "bob", "total": 5}).is_success
    # The route's own arithmetic counts, in the path and the query too.
    for path in ("/cents?total=5", "/cents/5"):
        assert send(path).status_code == 403
        assert send(path, amount=500).is_success
    # An upload is the route's to read, whatever its size, once its owner says
    # that it never holds the amount.
    blob = {"content": b"x" * (1 << 20), "headers": {"Content-Type": "application/octet-stream"}}
    assert send("/upload/5", method="PUT", **blob).is_success
    refused = send("/any/5", method="PUT", **blob)
    assert refused.status_code == 403
    assert "body_has_no_amount" in refused.json()["detail"]["help"]
    assert send("/any/5", method="PUT", headers=blob["headers"]).is_success
    assert send("/by-hand", json={"total": 5}).is_success
    assert send("/by-hand", json={"total": 5000}).status_code == 403
    assert ran == [5, 500, 500, 5, 5, 5]
    if FORMS:
        assert send("/receipt?total=5", files={"file": ("a.txt", b"x")}).is_success


def test_a_loop_that_closes_lets_the_guards_thread_go():
    pytest.importorskip("fastapi")
    from vouch.guard.fastapi import _in_this_loop

    async def hand_over():
        return _in_this_loop(lambda: 5)

    loop = asyncio.new_event_loop()
    wait = loop.run_until_complete(hand_over())
    with ThreadPoolExecutor(1) as pool:
        read = pool.submit(wait)
        while not loop._ready:
            time.sleep(0.01)
        loop.close()  # with the thread's question still waiting
        started = time.monotonic()
        with pytest.raises(FutureTimeout):
            read.result(10)
        assert time.monotonic() - started < 5


def test_a_name_in_other_letter_case_counts_as_said_too():
    """Many readers take ``Total`` for ``total``, so nobody can tell which one
    is spent. It is the same for a route parameter and for a route by hand."""
    pytest.importorskip("fastapi")
    pydantic = pytest.importorskip("pydantic", minversion="2")
    from fastapi import Body, Depends, FastAPI, Request
    from fastapi.testclient import TestClient
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    route_guard = RouteGuard(
        Guard(
            policy({"issuers": [did]}, [allow_all()], target=TARGET, checks={"revocation": False}),
            replay_store=MemoryReplayStore(),
        )
    )
    api = FastAPI()
    amount = Depends(route_guard(action="pay", resource="pay/bob", amount="total"))

    class Order(pydantic.BaseModel):
        total: float

    @api.post("/model", dependencies=[amount])
    def model(order: Order):
        return order

    @api.post("/two", dependencies=[amount])
    def two(order: Order, note: str = Body("")):
        return order

    @api.post("/one", dependencies=[amount])
    def one(total: Annotated[float, Body(embed=True)]):
        return total

    @api.post("/path/{total}", dependencies=[amount])
    def path(total: float):
        return total

    async def by_hand(request: Request):
        d = await route_guard.check_request(
            request, action="pay", resource="pay/bob", amount=request.headers.get("spends", "")
        )
        return PlainTextResponse("", 200 if d.allowed else 403)

    hand = Starlette(routes=[Route("/hand", by_hand, methods=["GET", "POST"])])

    def send(url, body, app=api, kind="application/json", method="POST", spends="body:total"):
        intent = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": 5}
        headers = {
            "Vouch-Credential": json.dumps(agent.sign(intent)),
            "Content-Type": kind,
            "Spends": spends,
        }
        client = TestClient(app, raise_server_exceptions=False)
        return client.request(method, url, content=body, headers=headers).status_code

    small, other = '"total": 5', '"Total": 1000000'
    long_s = '"\u017fum": 1'
    assert send("/model", f"{{{small}}}") == 200
    assert send("/model", f"{{{small}, {long_s}}}") == 200
    assert send("/one", f"{{{small}}}") == 200
    assert send("/two", f'{{"order": {{{small}}}}}') == 200
    assert send("/hand", f"{{{small}}}", hand) == 200
    assert send("/path/5", "") == 200
    for url, body, app in (
        ("/model", f"{{{small}, {other}}}", api),
        ("/model", f"{{{other}, {small}}}", api),
        ("/model?TOTAL=9", f"{{{small}}}", api),
        ("/one", f"{{{small}, {other}}}", api),
        ("/two", f'{{"order": {{{small}, {other}}}}}', api),
        ("/two", f'{{"order": {{{small}}}, "Order": {{{small}}}}}', api),
        ("/hand", f"{{{small}, {other}}}", hand),
        ("/path/5", f"{{{other}}}", api),
        ("/path/5?Total=9", "", api),
    ):
        assert send(url, body, app) == 403, (url, body)
    form = "application/x-www-form-urlencoded"
    assert send("/path/5", "note=x", kind=form) == 200
    assert send("/path/5", "Total=9", kind=form) == 403
    # A plain name is in the query when the method carries no body.
    assert send("/hand?total=5", None, hand, method="GET", spends="total") == 200
    for query in ("", "?Total=5", "?total=5&total=5", "?total=5&TOTAL=9", "?total=5&order.total=9"):
        assert send(f"/hand{query}", None, hand, method="GET", spends="total") == 403
    assert send("/hand?total=5", "", hand, spends="total") == 403
    assert send("/hand?total=5", None, hand, method="GET", spends="query:total") == 200
    # It is read from the JSON body, unless the owner says that it is in the path.
    assert send("/hand", f"{{{small}}}", hand, spends="total") == 200
    assert send("/hand", f"{{{small}, {other}}}", hand, spends="total") == 403
    assert send("/hand?Total=9", f"{{{small}}}", hand, spends="total") == 403
    assert send("/hand", f"{{{small}}}", hand, spends="path:total") == 403


def test_the_owner_hears_where_a_plain_name_was_looked_for(caplog):
    """The route's parameters did not come, or the route reads the query: even an
    honest request is refused, and the log says what to write."""
    pytest.importorskip("fastapi")
    from starlette.requests import Request

    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    route_guard = RouteGuard(
        Guard(
            policy({"issuers": [did]}, [allow_all()], target=TARGET, checks={"revocation": False}),
            replay_store=MemoryReplayStore(),
        )
    )

    def ask(method, path, query=b"", params=None):
        signed = agent.sign({"action": "pay", "target": TARGET, "resource": "pay", "amount": 5})
        scope = {
            "type": "http",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": query,
            "headers": [(b"host", b"h"), (b"vouch-credential", json.dumps(signed).encode())],
            "path_params": params or {},
        }

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        asked = route_guard.check_request(
            Request(scope, receive), action="pay", resource="pay", amount="total"
        )
        return asyncio.run(asked)

    for asked, looked in (
        (("POST", "/pay/5"), "(none came), then in the JSON body"),
        (("POST", "/pay/bob", b"total=5", {"to": "bob"}), "(to), then in the JSON body"),
        (("GET", "/pay/5"), "(none came), then in the query"),
    ):
        caplog.clear()
        refused = ask(*asked)
        assert not refused.allowed
        assert "path:total, query:total or body:total" in refused.help
        assert f"It looked in the route's path parameters {looked}." in caplog.text
        for place in ("path", "query", "body"):
            assert f'amount="{place}:total"' in caplog.text
    assert ask("GET", "/pay/bob", b"total=5").allowed
    assert ask("POST", "/pay/5", params={"total": "5"}).allowed


def test_the_owner_hears_where_a_plain_name_is_read(caplog):
    """Once for each action and place, with the line to write. Nothing is said for
    a name with its place, a path parameter, or an argument the route declares."""
    pytest.importorskip("fastapi")
    from fastapi import Body, Depends, FastAPI
    from fastapi.testclient import TestClient
    from starlette.requests import Request

    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    guarded = RouteGuard(
        Guard(
            policy({"issuers": [did]}, [allow_all()], target=TARGET, checks={"revocation": False}),
            replay_store=MemoryReplayStore(),
        )
    )
    api = FastAPI()

    def rule(action, amount="total"):
        return [Depends(guarded(action, resource="pay", amount=amount))]

    async def in_dependency(request: Request):
        return (await request.json()).get("total", 1000)

    @api.get("/hand", dependencies=rule("hand"))
    async def by_hand(request: Request):
        return request.query_params.get("total", 1000)

    @api.post("/hand", dependencies=rule("hand"))
    async def by_hand_too(request: Request):
        return (await request.json()).get("total", 1000)

    @api.get("/declared", dependencies=rule("declared"))
    async def declared(total: int = 1000):
        return total

    @api.post("/declared", dependencies=rule("declared"))
    async def declared_too(total: Annotated[int, Body(embed=True)] = 1000):
        return total

    @api.post("/any", dependencies=rule("any"))
    async def any_body(order: dict):
        return order.get("total", 1000)

    @api.post("/exact", dependencies=rule("exact", "body:total"))
    async def exact(request: Request):
        return (await request.json()).get("total", 1000)

    @api.post("/path/{total}", dependencies=rule("path"))
    async def in_path(total: int):
        return total

    @api.post("/page", dependencies=rule("page"))
    async def with_a_page(request: Request, page: int = 1):
        return (await request.json()).get("total", 1000)

    @api.post("/depends", dependencies=rule("depends"))
    async def depends(total: Annotated[float, Depends(in_dependency)]):
        return total

    def send(method, action, path, **more):
        signed = agent.sign({"action": action, "target": TARGET, "resource": "pay", "amount": 5})
        headers = {"Vouch-Credential": json.dumps(signed)}
        answer = TestClient(api).request(method, path, headers=headers, **more)
        assert (answer.status_code, float(answer.json())) == (200, 5), answer.text

    body = {"json": {"total": 5}}
    for _ in range(2):
        send("GET", "hand", "/hand?total=5")
        send("POST", "hand", "/hand", **body)
        send("GET", "declared", "/declared?total=5")
        send("POST", "declared", "/declared", **body)
        send("POST", "any", "/any", **body)
        send("POST", "exact", "/exact", **body)
        send("POST", "path", "/path/5")
        send("POST", "page", "/page", **body)
        send("POST", "depends", "/depends", **body)
    said = [r.getMessage() for r in caplog.records if "write amount=" in r.getMessage()]
    where = "because a plain name does not say where it is. If the route reads it there, write "
    in_query = where + 'amount="query:total". If not, write amount="body:total" or'
    in_body = where + 'amount="body:total". If not, write amount="query:total" or'
    guess = "so the guard reads total from the JSON body, by that name. If the route reads it"
    for text in (
        f"the guard reads total for hand from the query, {in_query}",
        f"the guard reads total for hand from the JSON body, {in_body}",
        f"the guard reads total for any from the JSON body, {in_body}",
        f"page declares no argument called total, {guess}",
        f"depends declares no argument called total, {guess}",
    ):
        assert sum(text in one for one in said) == 1, text
    assert len(said) == 5


def test_a_route_parameter_in_other_letter_case_fills_no_resource():
    pytest.importorskip("fastapi")
    from starlette.requests import Request

    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    route_guard = RouteGuard(
        Guard(
            policy({"issuers": [did]}, [allow_all()], target=TARGET, checks={"revocation": False}),
            replay_store=MemoryReplayStore(),
        )
    )

    def ask(params):
        signed = agent.sign({"action": "read", "target": TARGET, "resource": "files/a"})
        scope = {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/files/a",
            "raw_path": b"/files/a",
            "query_string": b"",
            "headers": [(b"host", b"h"), (b"vouch-credential", json.dumps(signed).encode())],
            "path_params": params,
        }
        asked = route_guard.check_request(
            Request(scope), action="read", resource="files/{id}", bind_body=False
        )
        return asyncio.run(asked)

    assert ask({"id": "a"}).allowed
    assert not ask({"id": "a", "ID": "b"}).allowed
