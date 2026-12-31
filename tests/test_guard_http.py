"""HTTP adapters: FastAPI/Starlette routes and the Hasura auth webhook.

Ported from the VouchGate, CredentialGate and HasuraAuthWebhook suites.
"""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from _guard_kit import identity, policy

from vouch._help import help_for
from vouch.exceptions import PolicyError
from vouch.guard import Guard, http_resource
from vouch.replay import MemoryReplayStore

TARGET = "api"
GRAPHQL = "https://api.acme.example/v1/graphql"


def make_guard(trust, rules=None, store=None, **sections):
    rules = rules or [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
    sections.setdefault("checks", {"revocation": False})
    return Guard(
        policy(trust, rules, target=TARGET, **sections), replay_store=store or MemoryReplayStore()
    )


# ---------------------------------------------------------------------------
# FastAPI / Starlette
# ---------------------------------------------------------------------------


@pytest.fixture
def app():
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()

    def build(guard=None, **route):
        guard = guard or make_guard({"issuers": [did]})
        route_guard = RouteGuard(guard)
        api = FastAPI()

        @api.post("/charge")
        async def charge(passport=Depends(route_guard(**route))):  # noqa: B008
            return {"iss": passport.issuer}

        @api.get("/items")
        async def items(passport=Depends(route_guard())):  # noqa: B008
            return {"iss": passport.issuer}

        return TestClient(api, raise_server_exceptions=False)

    return build, did, signer


def header(signer, action, resource, **kw):
    return {
        "Vouch-Credential": json.dumps(
            signer.sign({"action": action, "target": TARGET, "resource": resource}, **kw)
        )
    }


def test_a_post_binds_the_url_and_the_body(app):
    build, did, signer = app
    client = build()
    body = b'{"amount": 5}'
    resource = http_resource("POST", "http://testserver/charge", body)
    r = client.post("/charge", content=body, headers=header(signer, "charge", resource))
    assert r.status_code == 200 and r.json() == {"iss": did}
    # The same credential with another body is the wrong call.
    other = header(signer, "charge", resource)
    r = client.post("/charge", content=b'{"amount": 500}', headers=other)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "credential does not match request"


def test_body_binding_can_be_turned_off_per_route(app):
    build, _, signer = app
    client = build(bind_body=False)
    r = client.post(
        "/charge",
        content=b"anything",
        headers=header(signer, "charge", "POST http://testserver/charge"),
    )
    assert r.status_code == 200


def test_a_get_binds_the_url_with_its_query(app):
    build, _, signer = app
    client = build()
    r = client.get(
        "/items?page=2", headers=header(signer, "items", "GET http://testserver/items?page=2")
    )
    assert r.status_code == 200
    r = client.get(
        "/items?page=3", headers=header(signer, "items", "GET http://testserver/items?page=2")
    )
    assert r.status_code == 403


def test_the_action_defaults_to_the_endpoint_name_and_can_be_named(app):
    build, _, signer = app
    client = build(action="payments.charge", bind_body=False)
    ok = header(signer, "payments.charge", "POST http://testserver/charge")
    assert client.post("/charge", headers=ok).status_code == 200
    wrong = header(signer, "charge", "POST http://testserver/charge")
    assert client.post("/charge", headers=wrong).status_code == 403


def test_a_resource_string_or_function_replaces_the_url(app):
    build, _, signer = app
    assert (
        build(resource="billing/charge")
        .post("/charge", headers=header(signer, "charge", "billing/charge"))
        .status_code
        == 200
    )
    client = build(resource=lambda request: "billing/" + request.url.path.strip("/"))
    assert (
        client.post("/charge", headers=header(signer, "charge", "billing/charge")).status_code
        == 200
    )


def test_a_resource_template_is_filled_from_the_path(caplog):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "reports/**"}]}]
    route_guard = RouteGuard(make_guard({"issuers": [did]}, rules))
    api = FastAPI()
    ran = []

    @api.get("/reports/{name:path}")
    async def read(name: str, _=Depends(route_guard(resource="reports/{name}"))):  # noqa: B008
        ran.append(name)

    @api.get("/typo/{name}")
    async def typo(name: str, _=Depends(route_guard(resource="reports/{nam}"))):  # noqa: B008
        ran.append(name)

    def get(path, resource):
        return client.get(path, headers=header(signer, "read", resource)).status_code

    client = TestClient(api, raise_server_exceptions=False)
    assert get("/reports/q3", "reports/q3") == 200
    assert get("/reports/2026/q3", "reports/2026/q3") == 200
    assert get("/reports/q4", "reports/q3") == 403
    # Not a place of its own, nor one step up.
    assert get("/reports//etc/passwd", "reports//etc/passwd") == 403
    assert get("/reports/%2e%2e/payroll", "reports/../payroll") == 403
    # The path is the caller's, and may not write lines of its own in the log.
    assert get("/reports/a%1b%5b31m%e2%80%a8ALLOW", "x") == 403
    # A refused line shows the path's digest, never the path.
    last = [r.getMessage() for r in caplog.records if r.name == "vouch.guard"][-1]
    assert last.startswith("DENY ") and "sha256:" in last and "ALLOW" not in last
    assert "\x1b" not in caplog.text and "\u2028" not in caplog.text
    assert ran == ["q3", "2026/q3"]
    # A name the route does not have never lets a call through, and says why.
    with pytest.raises(ValueError, match="names {nam}"):
        TestClient(api).get("/typo/q3")
    assert client.get("/typo/q3").status_code == 500
    for bad in ("", "reports/{name", "{a}{b}", 5):
        with pytest.raises((ValueError, TypeError), match="resource"):
            route_guard(resource=bad)


@pytest.mark.parametrize("event", ["*", "**", "a*b"])
def test_a_route_resource_function_with_a_star_is_refused(event):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "calendar/*"}]}]
    route_guard = RouteGuard(make_guard({"issuers": [did]}, rules))
    api = FastAPI()

    def which(request):
        return "calendar/" + request.query_params["event"]

    @api.get("/cal")
    async def show(_=Depends(route_guard("show", resource=which))):  # noqa: B008
        return {"shown": True}

    client = TestClient(api, raise_server_exceptions=False)
    signed = header(signer, "show", f"calendar/{event}")
    r = client.get("/cal", params={"event": event}, headers=signed)
    assert r.status_code == 403
    assert r.json() != {"shown": True}
    # One name still works.
    r = client.get(
        "/cal", params={"event": "standup"}, headers=header(signer, "show", "calendar/standup")
    )
    assert r.status_code == 200


def test_a_route_template_that_names_no_path_parameter_is_logged(caplog):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    route_guard = RouteGuard(make_guard({"issuers": [did]}))
    api = FastAPI()

    @api.get("/files/{name}")
    async def read(name: str, _=Depends(route_guard("read", resource="trash"))):  # noqa: B008
        return {"name": name}

    @api.get("/named/{name}")
    async def named(name: str, _=Depends(route_guard("read", resource="files/{name}"))):  # noqa: B008
        return {"name": name}

    client = TestClient(api, raise_server_exceptions=False)
    with caplog.at_level("WARNING"):
        client.get("/files/a", headers=header(signer, "read", "trash"))
        client.get("/named/a", headers=header(signer, "read", "files/a"))
    said = [r.getMessage() for r in caplog.records if "path parameters" in r.getMessage()]
    assert len(said) == 1
    assert "'trash'" in said[0] and "(name)" in said[0] and "'trash/{name}'" in said[0]


def test_the_route_log_uses_the_shared_rule_and_tells_routes_apart(caplog):
    """A path parameter named credential is no argument, as in TypeScript, and
    two routes with one action and different templates are each logged."""
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    did, signer = identity()
    route_guard = RouteGuard(make_guard({"issuers": [did]}))
    api = FastAPI()

    @api.get("/keys/{credential}")
    async def keys(credential: str, _=Depends(route_guard("read", resource="trash"))):  # noqa: B008
        return {"ok": True}

    @api.get("/a/{name}")
    async def a(name: str, _=Depends(route_guard("open", resource="first"))):  # noqa: B008
        return {"ok": True}

    @api.get("/b/{name}")
    async def b(name: str, _=Depends(route_guard("open", resource="second"))):  # noqa: B008
        return {"ok": True}

    client = TestClient(api, raise_server_exceptions=False)
    with caplog.at_level("WARNING"):
        client.get("/keys/x", headers=header(signer, "read", "trash"))
        said = [r.getMessage() for r in caplog.records if "path parameters" in r.getMessage()]
        assert said == []
        client.get("/a/x", headers=header(signer, "open", "first"))
        client.get("/b/x", headers=header(signer, "open", "second"))
        client.get("/b/y", headers=header(signer, "open", "second"))
    said = [r.getMessage() for r in caplog.records if "path parameters" in r.getMessage()]
    assert len(said) == 2
    assert "'first'" in said[0] and "'second'" in said[1]


def test_a_route_holds_a_spending_cap_to_what_the_request_spends(caplog):
    """`amount=` names the body member or path parameter with the number."""
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from vouch.guard.fastapi import RouteGuard

    root, company = identity()
    did, agent = identity()
    intent = {"action": "pay", "target": TARGET, "resource": "pay", "delegatee": did}
    grant = company.sign({**intent, "policy": {"maxSpend": 100}}, valid_seconds=600)
    route_guard = RouteGuard(make_guard({"roots": [root]}))
    api = FastAPI()
    ran = []

    @api.post("/pay/{to}")
    async def pay(
        to: str,
        request: dict,
        _=Depends(route_guard(action="pay", resource="pay/{to}", amount="total")),  # noqa: B008
    ):
        ran.append(request["total"])

    @api.post("/give/{total}")
    async def give(
        total: str,
        _=Depends(route_guard(action="pay", resource="pay/bob", amount="total")),  # noqa: B008
    ):
        ran.append(total)

    @api.post("/tip")
    async def tip(
        total: int,
        _=Depends(route_guard(action="pay", resource="pay/bob", amount="total")),  # noqa: B008
    ):
        ran.append(total)

    client = TestClient(api, raise_server_exceptions=False)

    def send(path, stated, body, kind="application/json"):
        intent = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": stated}
        signed = agent.sign(intent, parent_credential=grant)
        sent = {"Vouch-Credential": json.dumps(signed), "Content-Type": kind}
        return client.post(path, content=body, headers=sent)

    assert send("/pay/bob", 5, '{"total": 5}').status_code == 200
    for body in ('{"total": 5000}', '{"total": "5"}', "{}", '{"total":5,"total":5000}'):
        refused = send("/pay/bob", 5, body)
        assert refused.status_code == 403, body
        assert "amount" in refused.json()["detail"]["detail"]
    assert send("/pay/bob", 5, "[]").status_code == 422  # as the route itself says
    assert send("/give/5", 5, "").status_code == 200
    assert send("/give/5000", 5, "").status_code == 403
    assert send("/give/much", 5, "").status_code == 403
    assert ran == [5, "5"]
    # This route reads its query, so that is where the amount counts.
    assert send("/tip?total=5", 5, "").status_code == 200
    assert send("/tip?total=5", 5, '{"note": "x"}').status_code == 200
    for query in ("total=5000", "total=5&total=5000", "total=5&total=5"):
        assert send(f"/tip?{query}", 5, "").status_code == 403, query
    for query in ("total=", "total=5e3", "note=x"):  # no number, as the route itself says
        assert send(f"/tip?{query}", 5, "").status_code == 422, query
    assert send("/tip?total=5000", 5, '{"total": 5}').status_code == 403
    assert send("/tip", 5, '{"total": 5}').status_code == 403
    # One text that is JSON to the guard and a form to the endpoint.
    both = '{"total":5,"a":"&total=5000&"}'
    for kind in ("application/x-www-form-urlencoded", "multipart/form-data; boundary=x"):
        assert send("/pay/bob", 5, both, kind).status_code == 403, kind
    assert ran == [5, "5", 5, 5]
    assert caplog.text.count("covers its resource and not the request's body or query") == 1
    for bad in (5, "", "query:", lambda _request: 5):
        with pytest.raises(TypeError, match="amount="):
            route_guard(amount=bad)


@pytest.mark.parametrize(
    "credential, status, reason",
    [
        (None, 401, "no credential"),
        ("not json", 401, "credential not readable"),
        ("{}", 401, "credential did not verify"),
        ("[]", 401, "credential not readable"),
        ("", 401, "no credential"),
    ],
)
def test_refusals_map_to_401_with_the_refusal_json(app, credential, status, reason):
    build, _, _ = app
    headers = {} if credential is None else {"Vouch-Credential": credential}
    r = build().post("/charge", headers=headers)
    assert r.status_code == status
    assert r.json()["detail"]["reason"] == reason


def test_an_untrusted_issuer_a_replay_and_a_revocation_are_401_and_rules_are_403(app):
    build, did, signer = app
    _, stranger = identity()
    client = build(bind_body=False)
    url = "POST http://testserver/charge"
    assert client.post("/charge", headers=header(stranger, "charge", url)).status_code == 401
    once = header(signer, "charge", url)
    assert client.post("/charge", headers=once).status_code == 200
    replay = client.post("/charge", headers=once)
    assert (
        replay.status_code == 401 and replay.json()["detail"]["reason"] == "credential already used"
    )
    narrow = build(
        guard=make_guard(
            {"issuers": [did]},
            rules=[{"did": "*", "allow": [{"action": "refund", "resource": "**"}]}],
        ),
        bind_body=False,
    )
    r = narrow.post("/charge", headers=header(signer, "charge", url))
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "no matching rule"


def test_the_credential_comes_from_the_header_only(app):
    build, _, signer = app
    body = json.dumps(
        signer.sign(
            {"action": "charge", "target": TARGET, "resource": "POST http://testserver/charge"}
        )
    )
    r = build(bind_body=False).post("/charge", content=body.encode())
    assert r.status_code == 401 and r.json()["detail"]["reason"] == "no credential"


def test_an_oversize_header_or_bound_body_is_413(app):
    build, did, signer = app
    small = make_guard({"issuers": [did]}, credential={"maxBytes": 2048})
    client = build(guard=small)
    r = client.post("/charge", headers={"Vouch-Credential": "a" * 5000})
    assert r.status_code == 413
    assert r.json()["detail"]["reason"] == "credential not readable"
    assert r.json()["detail"]["detail"] == "credential too large"
    resource = http_resource("POST", "http://testserver/charge", b"a" * 100_000)
    given = header(signer, "charge", resource)

    def chunks():  # no Content-Length: the size shows only while reading
        yield from (b"a" * 1000 for _ in range(100))

    for content in (b"a" * 100_000, chunks()):
        r = client.post("/charge", content=content, headers=given)
        assert r.status_code == 413
        # The body is over the limit, whatever the credential says.
        assert r.json()["detail"] == {
            "error": "refused",
            "reason": "request body too large",
            "tool": "charge",
            "help": help_for("request body too large"),
        }
    assert client.post("/charge", content=b"a" * 100_000).status_code == 413


def test_a_busy_guard_answers_503(app, monkeypatch):
    build, did, signer = app
    guard = make_guard({"issuers": [did]}, network={"maxPending": 1, "workers": 1})
    from vouch.guard import Decision

    gate = threading.Event()

    def slow(credential, call):
        gate.wait(5)
        return Decision(False, "credential did not verify")

    monkeypatch.setattr(guard, "check", slow)
    from vouch.guard.fastapi import RouteGuard
    from starlette.requests import Request

    route_guard = RouteGuard(guard)

    def request():
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [(b"vouch-credential", b"{}")],
            "query_string": b"",
            "server": ("t", 80),
            "scheme": "http",
        }

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        return Request(scope, receive)

    async def run():
        first = asyncio.ensure_future(route_guard.check_request(request(), action="x"))
        await asyncio.sleep(0.05)
        second = await route_guard.check_request(request(), action="x")
        gate.set()
        await first
        return second

    from vouch.guard.fastapi import status_for

    decision = asyncio.run(run())
    assert decision.reason == "too many credential checks in progress"
    assert status_for(decision) == 503


def test_route_guard_takes_only_a_guard():
    pytest.importorskip("fastapi")
    from vouch.guard.fastapi import RouteGuard

    with pytest.raises(TypeError):
        RouteGuard({"trusted_keys": {}})  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Hasura
# ---------------------------------------------------------------------------


def hasura_cred(signer, resource=GRAPHQL, **kw):
    return {
        "Vouch-Credential": json.dumps(
            signer.sign({"action": "hasura.request", "target": TARGET, "resource": resource}, **kw)
        )
    }


@pytest.fixture
def hook():
    from vouch.guard.hasura import HasuraWebhook

    did, signer = identity("agent.acme.example")
    guard = make_guard({"keys": {did: signer.get_public_key_multikey()}})
    return HasuraWebhook(guard, resource=GRAPHQL), did, signer


def test_hasura_needs_a_resource():
    from vouch.guard.hasura import HasuraWebhook

    did, _ = identity()
    with pytest.raises(PolicyError, match="resource"):
        HasuraWebhook(make_guard({"issuers": [did]}), resource="")


def test_hasura_session_variables_for_a_valid_credential(hook):
    webhook, did, signer = hook
    ok, session = webhook.authenticate(hasura_cred(signer, reputation_score=85))
    assert ok is True
    assert session["X-Hasura-User-Id"] == did
    # The issuer's own reputationScore is never passed on or used for a role.
    assert "X-Hasura-Vouch-Reputation" not in session
    assert session["X-Hasura-Role"] == "agent_minimal"
    assert len(session["X-Hasura-Vouch-Intent"]) == 16


def test_hasura_reads_the_header_in_any_case_and_no_other_form(hook):
    webhook, _, signer = hook
    cred = hasura_cred(signer)["Vouch-Credential"]
    assert webhook.authenticate({"vouch-credential": cred})[0] is True
    ok, result = webhook.authenticate({"Authorization": f"Vouch {cred}"})
    assert ok is False and result["error"] == "no credential"


@pytest.mark.parametrize(
    "headers, reason",
    [
        ({}, "no credential"),
        ({"Vouch-Credential": ""}, "no credential"),
        ({"Vouch-Credential": "eyJ.invalid.token"}, "credential not readable"),
    ],
)
def test_hasura_refusals_use_the_fixed_reasons(hook, headers, reason):
    webhook, _, _ = hook
    assert webhook.authenticate(headers) == (False, {"error": reason})


def test_hasura_refuses_an_expired_credential_and_a_replay(hook):
    webhook, _, signer = hook
    started = datetime.now(timezone.utc) - timedelta(seconds=180)
    assert (
        webhook.authenticate(hasura_cred(signer, valid_seconds=60, valid_from=started))[0] is False
    )
    once = hasura_cred(signer)
    assert webhook.authenticate(once)[0] is True
    assert webhook.authenticate(once) == (False, {"error": "credential already used"})


def test_hasura_binds_credentials_to_its_endpoint(hook):
    webhook, _, signer = hook
    ok, result = webhook.authenticate(hasura_cred(signer, resource="https://other.example/graphql"))
    assert (ok, result["error"]) == (False, "credential does not match request")


def test_hasura_reputation_never_picks_a_role():
    from vouch.guard.hasura import HasuraWebhook

    _, stranger = identity()
    open_hook = HasuraWebhook(make_guard({"allowAnyIssuer": True}), resource=GRAPHQL)
    ok, session = open_hook.authenticate(hasura_cred(stranger, reputation_score=99))
    assert ok and session["X-Hasura-Role"] == "agent_minimal"


@pytest.mark.parametrize("score", [None, 35, 50, 100])
def test_a_trusted_issuer_claiming_a_high_reputation_stays_least_privilege(hook, score):
    # A listed issuer writing reputationScore 100 into its own credential
    # must not become agent_admin: the score is its own claim.
    webhook, _, signer = hook
    ok, session = webhook.authenticate(hasura_cred(signer, reputation_score=score))
    assert ok and session["X-Hasura-Role"] == "agent_minimal"


def test_hasura_explicit_did_roles():
    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    did, signer = identity()
    webhook = HasuraWebhook(
        make_guard({"issuers": [did]}),
        resource=GRAPHQL,
        roles=RoleMapping(did_roles={did: "special"}),
    )
    assert webhook.authenticate(hasura_cred(signer))[1]["X-Hasura-Role"] == "special"


def test_hasura_org_roles_are_exact_dids_and_prefixes_whole_labels():
    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    webhook = HasuraWebhook(
        make_guard({"allowAnyIssuer": True}),
        resource=GRAPHQL,
        roles=RoleMapping(
            org_roles={"acme.com": "acme_admin"},
            org_prefix_roles={"did:web:acme.com:agents": "acme_agent"},
        ),
    )

    def role(iss):
        return webhook._role(
            SimpleNamespace(issuer=iss, delegation_chain=[], reputation_score=None)
        )

    assert role("did:web:acme.com") == "acme_admin"
    assert role("did:web:acme.com:u:mallory") != "acme_admin"
    assert role("did:web:pages.acme.com") != "acme_admin"
    assert role("did:web:acme.com:agents:bot1") == "acme_agent"
    assert role("did:web:acme.com:agentsx") != "acme_agent"


def test_hasura_delegation_is_evaluated_before_org_roles():
    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    webhook = HasuraWebhook(
        make_guard({"allowAnyIssuer": True}),
        resource=GRAPHQL,
        roles=RoleMapping(org_roles={"did:web:acme.com": "acme_admin"}, delegated_role="narrow"),
    )
    passport = SimpleNamespace(
        issuer="did:web:acme.com", delegation_chain=[object()], reputation_score=None
    )
    assert webhook._role(passport) == "narrow"


class _Registry:
    def __init__(self, revoked, fail=False):
        self.revoked = set(revoked)
        self.fail = fail

    async def is_revoked(self, did):
        if self.fail:
            raise ConnectionError("down")
        return did in self.revoked


def _chain_leaf():
    root_did, root = identity()
    agent_did, agent = identity()
    intent = {"action": "hasura.request", "target": TARGET, "resource": GRAPHQL}
    grant = root.sign(intent={**intent, "delegatee": agent_did}, valid_seconds=3600)
    leaf = agent.sign(intent=intent, parent_credential=grant)
    return root_did, {"Vouch-Credential": json.dumps(leaf)}


@pytest.mark.parametrize("asynchronous", [False, True])
def test_hasura_a_revoked_root_stops_its_delegates(asynchronous):
    from vouch.guard.hasura import HasuraWebhook

    root_did, headers = _chain_leaf()
    guard = Guard(
        policy(
            {"roots": [root_did]},
            [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
            target=TARGET,
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
        revocation_registry=_Registry({root_did}),
    )
    webhook = HasuraWebhook(guard, resource=GRAPHQL)
    result = (
        asyncio.run(webhook.authenticate_async(headers))
        if asynchronous
        else webhook.authenticate(headers)
    )
    assert result == (False, {"error": "credential revoked"})


def test_hasura_an_unrevoked_chain_passes_and_a_silent_registry_refuses():
    from vouch.guard.hasura import HasuraWebhook

    def with_registry(root_did, registry):
        return Guard(
            policy(
                {"roots": [root_did]},
                [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
                target=TARGET,
                checks={"revocation": False},
            ),
            replay_store=MemoryReplayStore(),
            revocation_registry=registry,
        )

    root_did, headers = _chain_leaf()
    ok, session = HasuraWebhook(
        with_registry(root_did, _Registry(set())), resource=GRAPHQL
    ).authenticate(headers)
    assert ok and session["X-Hasura-Role"] == "agent_delegated"
    root_did, headers = _chain_leaf()
    failing = HasuraWebhook(with_registry(root_did, _Registry(set(), fail=True)), resource=GRAPHQL)
    assert failing.authenticate(headers) == (False, {"error": "revocation status unavailable"})
    # A registry outage never uses the credential up.
    failing.guard._registry = _Registry(set())
    assert failing.authenticate(headers)[0] is True


def test_hasura_stranger_with_a_chain_from_elsewhere_is_refused_before_fetching(monkeypatch):
    from vouch.did import web as did_web
    from vouch.guard.hasura import HasuraWebhook

    fetched = []
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda d, *a, **k: fetched.append(d))
    trusted_root, _ = identity()
    _, headers = _chain_leaf()
    webhook = HasuraWebhook(make_guard({"roots": [trusted_root]}), resource=GRAPHQL)
    ok, result = webhook.authenticate(headers)
    assert ok is False and fetched == []


def test_hasura_async_checks_run_on_the_guards_own_pool(hook):
    webhook, _, signer = hook
    names = []
    real = webhook.guard.check

    def spy(credential, call):
        names.append(threading.current_thread().name)
        return real(credential, call)

    webhook.guard.check = spy  # type: ignore[assignment]
    assert asyncio.run(webhook.authenticate_async(hasura_cred(signer)))[0] is True
    assert names[0].startswith("vouch-guard")


def test_hasura_flask_app(hook):
    pytest.importorskip("flask")
    from vouch.guard.hasura import create_webhook_app

    webhook, _, signer = hook
    app = create_webhook_app(webhook.guard, resource=GRAPHQL)
    client = app.test_client()
    assert client.get("/auth", headers=hasura_cred(signer)).status_code == 200
    assert client.get("/auth").status_code == 401
    # Hasura's POST mode: the client's headers are in the body, and only there.
    good = hasura_cred(signer)
    body = {"headers": {"X-Other": "a", **good}, "request": {"query": "{ a }", "variables": None}}
    assert client.post("/auth", json=body).status_code == 200
    assert client.post("/auth", json=body).status_code == 401  # used once
    assert (
        client.post("/auth", json={"headers": {}}, headers=hasura_cred(signer)).status_code == 401
    )
    for sent in ({}, [], None, "x", {"headers": None}, {"headers": [list(good.items())[0]]}):
        assert client.post("/auth", json=sent).status_code == 401
    assert client.post("/auth", data=b"{", content_type="application/json").status_code == 401
    assert client.get("/health").status_code == 200


def test_a_form_route_says_that_its_body_cannot_be_signed_for(caplog):
    pytest.importorskip("fastapi")
    pytest.importorskip("multipart")
    from fastapi import Depends, FastAPI, Form
    from fastapi.testclient import TestClient

    from vouch.guard import http_resource
    from vouch.guard.fastapi import RouteGuard

    did, agent = identity()
    route_guard = RouteGuard(make_guard({"issuers": [did]}))
    api = FastAPI()

    @api.post("/whole")
    def whole(note: str = Form(""), _=Depends(route_guard(action="post"))):  # noqa: B008
        return note

    @api.post("/url")
    def url(note: str = Form(), _=Depends(route_guard(action="post", bind_body=False))):  # noqa: B008
        return note

    client = TestClient(api)

    def send(path, resource, **sent):
        call = {"action": "post", "target": TARGET, "resource": resource}
        signed = {"Vouch-Credential": json.dumps(agent.sign(call))}
        return client.post(path, headers=signed, **sent)

    whole_url = "http://testserver/whole"
    assert send("/whole", http_resource("POST", whole_url, b"")).json() == ""
    assert "is a form" not in caplog.text
    for _ in range(2):
        refused = send("/whole", http_resource("POST", whole_url, b"note=x"), data={"note": "x"})
        assert refused.status_code == 403
    assert client.post("/whole", data={"note": "x"}).status_code == 401
    assert caplog.text.count("a request for post is a form") == 1
    assert "resource=, or write bind_body=False" in caplog.text
    assert send("/url", "POST http://testserver/url", data={"note": "x"}).json() == "x"
