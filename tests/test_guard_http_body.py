"""A web request that carries its credential in its JSON body, in the member
``vouchProtocol``, where no web server's header limit applies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _guard_kit import identity, policy

from vouch import _corecall
from vouch.guard import Guard, http_resource
from vouch.replay import MemoryReplayStore

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import Body, Depends, FastAPI, Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from vouch.guard.fastapi import RouteGuard, status_for  # noqa: E402

VECTOR = json.loads(
    (Path(__file__).parent.parent / "test-vectors" / "http-body" / "vector.json").read_text("utf-8")
)
TARGET = "api"
URL = "http://testserver/charge"
TWO = "the request carries vouchProtocol in its body and a Vouch Protocol header too: send one of them"


@pytest.fixture
def shop():
    did, signer = identity()

    def build(trust=None, **route):
        sections = {"checks": {"revocation": False}, **route.pop("sections", {})}
        rules = [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
        guard = Guard(
            policy(trust or {"issuers": [did]}, rules, target=TARGET, **sections),
            replay_store=MemoryReplayStore(),
        )
        api, ran = FastAPI(), []

        @api.post("/charge")
        async def charge(
            body: dict = Body(...),  # noqa: B008
            passport=Depends(RouteGuard(guard)(action="charge", **route)),  # noqa: B008
        ):
            ran.append(body)
            return {"iss": passport.issuer}

        @api.post("/upload")
        async def upload(
            request: Request,
            passport=Depends(RouteGuard(guard)(action="charge", resource="files")),  # noqa: B008
        ):
            return {"size": len(await request.body())}

        @api.api_route("/raw", methods=["GET", "POST"])
        async def raw(request: Request):
            answer = await RouteGuard(guard).check_request(request, action="charge", **route)
            if not answer.allowed:
                detail = {"detail": answer.refusal("charge")}
                return JSONResponse(detail, status_code=status_for(answer))
            return {"iss": answer.issuer, "looked": answer.looked_in_body}

        return TestClient(api, raise_server_exceptions=False), ran

    def sign(body, resource=None, method="POST"):
        resource = http_resource(method, URL, body) if resource is None else resource
        return signer.sign({"action": "charge", "target": TARGET, "resource": resource})

    return build, did, sign


def refused(answer, status, reason, detail=None):
    assert answer.status_code == status, answer.text
    said = answer.json()["detail"]
    assert said["reason"] == reason
    if detail is not None:
        assert said["detail"] == detail and said["help"]


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_the_shared_bodies(case):
    said = _corecall.call("policy_rules", {"fn": "bodyProofs", "body": case["body"]})
    expect = case["expect"]
    assert said == {k: v for k, v in expect.items() if k != "resource"}
    if "resource" in expect:
        body = json.loads(case["body"])
        assert http_resource("POST", VECTOR["url"], body) == expect["resource"]


def test_a_credential_in_the_body(shop):
    build, did, sign = shop
    client, ran = build()
    body = {"amount": 5, "to": "é"}
    sent = {"vouchProtocol": {"credential": sign(body)}, **body}
    answer = client.post("/charge", json=sent)
    assert answer.status_code == 200 and answer.json() == {"iss": did}
    # The route gets the body as it was sent.
    assert ran == [sent]
    # Once only.
    refused(client.post("/charge", json=sent), 401, "credential already used")
    # Written another way, it is the same body.
    text = json.dumps({**body, "vouchProtocol": {"credential": sign(body)}}, indent=3)
    assert client.post("/charge", content=text.encode()).status_code in (200, 422)


def test_the_credential_covers_every_other_member(shop):
    build, _, sign = shop
    client, ran = build()
    held = {"vouchProtocol": {"credential": sign({"amount": 5})}}
    for body in ({"amount": 6}, {"amount": 5, "to": "me"}, {}, {"amount": "5"}):
        refused(
            client.post("/charge", json={**held, **body}),
            403,
            "credential does not match request",
        )
    # A credential for the bytes of a body is none for the body with it inside.
    plain = sign(b'{"amount": 5}')
    refused(
        client.post("/charge", json={"vouchProtocol": {"credential": plain}, "amount": 5}),
        403,
        "credential does not match request",
    )
    assert ran == []


def test_proofs_in_two_places_are_refused(shop):
    build, _, sign = shop
    client, ran = build()
    body = {"amount": 5}
    for name in ("Vouch-Credential", "Vouch-Live-Pass", "vouch-session-proof"):
        for held in ({"credential": sign(body)}, {}):
            sent = {**body, "vouchProtocol": held}
            for value in (json.dumps(sign(json.dumps(sent).encode())), "", "x"):
                answer = client.post("/charge", json=sent, headers={name: value})
                refused(answer, 401, "credential not readable", TWO)
    assert ran == []


def test_a_member_that_cannot_be_used_is_refused(shop):
    build, _, sign = shop
    client, _ = build()
    body = {"amount": 5}
    credential = sign(body)
    for held in (json.dumps(credential), [], None, {"credential": json.dumps(credential)}):
        answer = client.post("/charge", json={**body, "vouchProtocol": held})
        refused(answer, 401, "credential not readable")
    twice = '{"amount": 5, "amount": 6, "vouchProtocol": {"credential": %s}}'
    answer = client.post(
        "/charge",
        content=(twice % json.dumps(credential)).encode(),
        headers={"content-type": "application/json"},
    )
    refused(answer, 401, "credential not readable")
    # Without the credential in it, there is no credential.
    refused(client.post("/charge", json={**body, "vouchProtocol": {}}), 401, "no credential")


def test_the_whole_body_counts_toward_the_limit(shop):
    build, _, sign = shop
    client, _ = build(sections={"credential": {"maxBytes": 4096}})
    body = {"note": "x" * 3000}
    held = {"vouchProtocol": {"credential": sign(body)}}
    assert len(json.dumps(body)) < 4096 < len(json.dumps({**held, **body}))
    refused(client.post("/charge", json={**held, **body}), 413, "request body too large")


KINDS = ["application/json", "text/plain", None]
UNREAD = "the guard does not look for a credential in the body on this route"
NOT_JSON = (
    "this route also takes a credential from the body, so the body must be plain JSON in UTF-8"
)
OWN = [{"resource": "charges"}, {"bind_body": False}]


def own_name(route):
    """What a credential names on a route whose signature leaves the body out."""
    return route.get("resource") or f"POST {URL.replace('/charge', '/raw')}"


@pytest.mark.parametrize("route", OWN)
@pytest.mark.parametrize("kind", KINDS)
def test_a_body_the_signature_leaves_out_is_not_looked_into(shop, route, kind):
    build, did, sign = shop
    client, _ = build(**route)
    lines = {} if kind is None else {"content-type": kind}
    held = sign(None, own_name(route))
    body = json.dumps({"vouchProtocol": {"credential": held}}).encode()
    answer = client.post("/raw", content=body, headers=lines)
    refused(answer, 401, "no credential", UNREAD)
    # A credential in the header counts alone, and the answer says so.
    lines["Vouch-Credential"] = json.dumps(sign(None, own_name(route)))
    answer = client.post("/raw", content=body, headers=lines)
    assert answer.json() == {"iss": did, "looked": False}


@pytest.mark.parametrize("route", OWN)
@pytest.mark.parametrize("kind", KINDS)
def test_a_route_that_looks_in_the_body_takes_one_place(shop, route, kind):
    build, did, sign = shop
    client, _ = build(body_credential=True, **route)
    lines = {} if kind is None else {"content-type": kind}
    name = own_name(route)
    body = json.dumps({"a": 1, "vouchProtocol": {"credential": sign(None, name)}}).encode()
    header = {"Vouch-Credential": json.dumps(sign(None, name))}
    answer = client.post("/raw", content=body, headers={**lines, **header})
    refused(answer, 401, "credential not readable", TWO)
    answer = client.post("/raw", content=body, headers=lines)
    assert answer.json() == {"iss": did, "looked": True}


def test_a_route_that_looks_in_the_body_refuses_one_it_cannot_read_whole(shop):
    build, did, sign = shop
    client, _ = build(
        resource="charges", body_credential=True, sections={"credential": {"maxBytes": 8192}}
    )

    def send(content, method="POST", **lines):
        header = {"Vouch-Credential": json.dumps(sign(None, "charges")), **lines}
        return client.request(method, "/raw", content=content, headers=header)

    packed = {"content-encoding": "gzip"}
    text = '{"vouchProtocol": {"credential": {}}}'
    refused(send(b"{}", **packed), 401, "credential not readable", NOT_JSON)
    for body in (b"a=1", b"\xff", b"\xef\xbb\xbf" + text.encode(), text.encode("utf-16"), b"{"):
        refused(send(body), 401, "credential not readable", NOT_JSON)
    refused(send(b"x" * 9000), 413, "request body too large")
    refused(send(iter([b"x" * 5000] * 2)), 413, "request body too large")
    other = b'{"vouchprotocol": {"credential": {}}}'
    refused(send(other), 401, "credential not readable")
    unsigned = "a request with this method must be sent without a body"
    refused(send(text.encode(), method="GET"), 403, "invalid resource", unsigned)
    for body, method in ((b"", "POST"), (b"", "GET"), (b'{"a": 1}', "POST"), (b"[1]", "POST")):
        assert send(body, method=method).json()["iss"] == did


def test_an_upload_is_left_alone(shop):
    build, _, sign = shop
    client, _ = build(sections={"credential": {"maxBytes": 8192}})
    big = b"x" * 20_000
    for sent in ({"content": big}, {"json": {"x": "y" * 20_000}}):
        header = {"Vouch-Credential": json.dumps(sign(None, "files"))}
        assert client.post("/upload", headers=header, **sent).status_code == 200
        refused(client.post("/upload", **sent), 401, "no credential", UNREAD)


@pytest.mark.parametrize("proof", [{"b": 2}, [{"b": 2}, {"c": 3}]], ids=["one", "two"])
def test_the_live_pass_and_the_session_proof_come_from_the_body_too(shop, monkeypatch, proof):
    build, _, sign = shop
    client, _ = build()
    seen = []
    real = Guard.acheck

    async def acheck(self, credential, call):
        seen.append((call.live_pass, call.session_proof))
        return await real(self, credential, call)

    monkeypatch.setattr(Guard, "acheck", acheck)
    held = {"credential": sign({}), "livePass": {"a": 1}, "sessionProof": proof}
    assert client.post("/charge", json={"vouchProtocol": held}).status_code == 403
    assert seen == [({"a": 1}, proof)]


def test_the_resource_of_a_dict_leaves_the_member_out():
    body = {"b": 1.5, "a": [1, "é"]}
    signed = http_resource("POST", URL, body)
    assert signed == http_resource("POST", URL, '{"a":[1,"é"],"b":1.5}'.encode())
    assert signed == http_resource("POST", URL, {**body, "vouchProtocol": {"credential": {}}})
    with pytest.raises(ValueError):
        http_resource("POST", URL, {"n": 2**64})
