"""Bounds for the rendezvous, the web gates' check slots and DID document
reuse, and model verification on unreadable or deeply nested trees."""

import asyncio
import copy
import json
import os
import sys
import threading
import time

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer, generate_identity
from vouch.crypto import jcs
from vouch.guard import Call, Guard
from vouch.guard._engine import (
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    DidDocumentCache,
    _CheckSlots,
    _fetch_hosts,
    _host_group,
)
from vouch.guard.hasura import HasuraWebhook
from vouch.replay import MemoryReplayStore
from vouch.policy import Policy
from vouch.crypto.multikey import _b58encode, encode_ed25519_public
from vouch.profiles.transport.http_rendezvous import (
    RECORDS_PATH,
    HttpRendezvousResolver,
    RendezvousService,
)
from vouch.profiles.transport.rendezvous import (
    MAX_ENDPOINT_LENGTH,
    MAX_FACET_LENGTH,
    MAX_NONCE_LENGTH,
    RendezvousFullError,
    RendezvousRegistry,
    build_route_record,
)

INTENT = {"action": "query", "target": "graphql", "resource": "hasura:prod"}
CALL = Call("query", "hasura:prod")


def _guard(trust, **network):
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": "graphql",
                "trust": trust,
                "checks": {"revocation": False},
                "network": network,
                "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )


# --- rendezvous -------------------------------------------------------------


def _ident():
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, "did:key:" + encode_ed25519_public(raw)


def _resigned(record, key, **fields):
    for name, value in fields.items():
        setattr(record, name, value)
    record.signature = "z" + _b58encode(key.sign(jcs.canonicalize(record._unsigned())))
    return record


@pytest.mark.parametrize(
    "fields",
    [
        {"endpoint": "https://x.example/" + "a" * MAX_ENDPOINT_LENGTH},
        {"facet": "f" * (MAX_FACET_LENGTH + 1)},
        {"nonce": "n" * (MAX_NONCE_LENGTH + 1)},
    ],
)
def test_registry_refuses_a_record_with_an_overlong_field(fields):
    key, did = _ident()
    record = _resigned(
        build_route_record(did=did, endpoint="https://x.example/", private_key=key), key, **fields
    )
    assert record.verify()
    registry = RendezvousRegistry()
    with pytest.raises(ValueError, match="too large"):
        registry.announce(record)
    assert len(registry) == 0


def test_registry_keeps_records_within_its_byte_budget():
    registry = RendezvousRegistry(max_records=1000, max_bytes=20_000)
    stored = 0
    with pytest.raises(RendezvousFullError):
        for _ in range(1000):
            key, did = _ident()
            registry.announce(
                build_route_record(
                    did=did, endpoint="https://x.example/" + "a" * 1900, private_key=key
                )
            )
            stored += 1
    assert 0 < stored < 20
    assert registry.held_bytes <= 20_000


def test_a_flood_of_short_records_does_not_let_an_older_route_back():
    registry = RendezvousRegistry(max_records=20)
    vkey, vdid = _ident()
    old = build_route_record(
        did=vdid, endpoint="https://old.example/", private_key=vkey, ttl_seconds=3600
    )
    new = build_route_record(
        did=vdid, endpoint="https://new.example/", private_key=vkey, ttl_seconds=1
    )
    registry.announce(old)
    registry.announce(new)
    time.sleep(2.1)  # a record for 1 second lasts until the second after that
    assert registry.resolve(vdid) is None  # the new record expired; its floor stays
    for _ in range(20):
        key, did = _ident()
        registry.announce(
            build_route_record(
                did=did, endpoint="https://a.example/", private_key=key, ttl_seconds=1
            )
        )
    time.sleep(2.1)
    key, did = _ident()
    try:  # the sweep runs here; a full floor store refuses the new DID
        registry.announce(
            build_route_record(did=did, endpoint="https://a.example/", private_key=key)
        )
    except RendezvousFullError:
        pass
    with pytest.raises(ValueError, match="not newer"):
        registry.announce(old)
    assert registry.resolve(vdid) is None


def test_rendezvous_service_stores_only_https_endpoints():
    key, did = _ident()
    service = RendezvousService()
    status, body = service.put(
        build_route_record(did=did, endpoint="http://x.example/", private_key=key).to_wire()
    )
    assert status == 400 and "https" in body["error"]
    status, _ = service.put(
        build_route_record(did=did, endpoint="https://x.example/", private_key=key).to_wire()
    )
    assert status == 204


@pytest.mark.parametrize("shape", ["nested", "oversized"])
def test_resolver_answers_none_for_an_oversized_or_deeply_nested_record(shape):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.responses import Response

    key, did = _ident()
    if shape == "nested":
        body = b"[" * 200_000 + b"]" * 200_000
    else:
        # A genuine signed record, padded past the 16 KiB the resolver reads.
        wire = build_route_record(did=did, endpoint="https://x.example/", private_key=key).to_wire()
        wire["pad"] = "a" * 40_000
        body = json.dumps(wire).encode()
    app = FastAPI()

    @app.get(RECORDS_PATH + "/{fp}")
    async def get(fp: str, facet: str = "default"):
        return Response(body, media_type="application/json")

    async def scenario():
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://rv")
        resolver = HttpRendezvousResolver("http://rv", client=client, validate_target=False)
        try:
            return await resolver.resolve(did)
        finally:
            await client.aclose()

    assert asyncio.run(scenario()) is None


# --- gate check slots -------------------------------------------------------


def test_untrusted_did_web_hosts_count_by_their_last_two_labels():
    assert _host_group("h1.slow.example") == "slow.example"
    assert _host_group("a.b.slow.example:8443") == "slow.example"
    assert _host_group("slow.example") == "slow.example"
    assert _host_group("203.0.113.9") == "203.0.113.9"
    claims = set()
    for i in range(5):
        kp = generate_identity()
        cred = Signer(private_key=kp.private_key_jwk, did=f"did:web:h{i}.slow.example").sign(INTENT)
        claims.add(_fetch_hosts(cred, (), ()))
    assert claims == {("slow.example",)}


def test_untrusted_callers_cannot_fill_the_slots_kept_for_trusted_issuers():
    slots = _CheckSlots(8, 8)
    for _ in range(6):
        assert slots.take(("a.example",)) is None
    assert slots.take(("b.example",)) == REASON_BUSY
    assert slots.take(("root.example",), trusted=True) is None
    assert slots.take(("root.example",), trusted=True) is None
    assert slots.take(("root.example",), trusted=True) == REASON_BUSY


def test_a_check_counts_against_every_host_in_its_delegation_chain():
    kp = generate_identity()
    root = Signer(private_key=kp.private_key_jwk, did="did:web:root.example")
    mid = Signer(private_key=kp.private_key_jwk, did="did:web:ops.mid.example")
    agent_kp = generate_identity()
    agent = Signer(private_key=agent_kp.private_key_jwk, did=agent_kp.did)
    g1 = root.sign(intent={**INTENT, "delegatee": mid.did}, valid_seconds=3600)
    g2 = mid.sign(
        intent={**INTENT, "delegatee": agent.did}, valid_seconds=3600, parent_credential=g1
    )
    cred = agent.sign(intent=INTENT, parent_credential=[g1, g2])
    hosts = _fetch_hosts(cred, (), {"did:web:root.example"})
    assert set(hosts) == {"root.example", "mid.example"}
    slots = _CheckSlots(64, 1)
    assert slots.take(hosts) is None
    assert slots.take(("mid.example",)) == REASON_BUSY_ISSUER


def test_wildcard_subdomains_cannot_crowd_out_other_callers(monkeypatch):
    pytest.importorskip("fastapi")
    import vouch.did.web as did_web
    from fastapi import Depends, FastAPI

    from vouch.guard.fastapi import RouteGuard
    from vouch.tools.onboard import _ed25519_did_document

    good = generate_identity()
    release = threading.Event()

    def resolve(did, timeout=10.0, verify_ssl=True):
        if did.endswith(".slow.example"):
            release.wait(10)
            raise ValueError("no DID document")
        return did_web.DIDDocument.from_json(_ed25519_did_document(did, good.public_key_jwk))

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)
    guard = _guard({"allowAnyIssuer": True}, maxPending=8, workers=4)
    route_guard = RouteGuard(guard)
    app = FastAPI()

    @app.post("/charge")
    async def charge(p=Depends(route_guard(action="query", resource="hasura:prod"))):  # noqa: B008
        return {"iss": p.issuer}

    bad = generate_identity()
    legit = Signer(private_key=good.private_key_jwk, did="did:web:acme.com")

    async def scenario():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:

            def post(signer):
                return client.post(
                    "/charge", headers={"Vouch-Credential": json.dumps(signer.sign(INTENT))}
                )

            crowd = [
                asyncio.ensure_future(
                    post(Signer(private_key=bad.private_key_jwk, did=f"did:web:h{i}.slow.example"))
                )
                for i in range(8)
            ]
            try:
                await asyncio.sleep(0.3)
                answer = await asyncio.wait_for(post(legit), timeout=5)
            finally:
                release.set()
            return answer, await asyncio.gather(*crowd)

    answer, crowd = asyncio.run(scenario())
    assert answer.status_code == 200
    assert [r.status_code for r in crowd].count(503) == 6


# --- DID document reuse -----------------------------------------------------


@pytest.fixture
def chain_docs(monkeypatch):
    import vouch.did.web as did_web
    from vouch.tools.onboard import _ed25519_did_document

    root, mid, agent = generate_identity(), generate_identity(), generate_identity()
    docs = {
        "did:web:acme.com": _ed25519_did_document("did:web:acme.com", root.public_key_jwk),
        "did:web:ops.acme.com": _ed25519_did_document("did:web:ops.acme.com", mid.public_key_jwk),
    }
    fetched = []

    def resolve(did, timeout=10.0, verify_ssl=True):
        fetched.append(did)
        return did_web.DIDDocument.from_json(docs[did])

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)
    r = Signer(private_key=root.private_key_jwk, did="did:web:acme.com")
    m = Signer(private_key=mid.private_key_jwk, did="did:web:ops.acme.com")
    a = Signer(private_key=agent.private_key_jwk, did=agent.did)
    g1 = r.sign(intent={**INTENT, "delegatee": m.did}, valid_seconds=3600)
    g2 = m.sign(intent={**INTENT, "delegatee": a.did}, valid_seconds=3600, parent_credential=g1)
    seen = a.sign(intent=INTENT, parent_credential=[g1, g2])
    return seen, fetched


def _copies_with_a_bad_proof(seen, n):
    for i in range(n):
        junk = copy.deepcopy(seen)
        junk["proof"]["proofValue"] = "z" + "1" * 86
        junk["id"] = f"urn:uuid:copy-{i}"
        yield json.dumps(junk)


def test_a_guard_reuses_the_chain_documents_it_fetched(chain_docs):
    seen, fetched = chain_docs
    guard = _guard({"roots": ["did:web:acme.com"]})
    assert guard.check(json.dumps(seen), CALL).allowed is True
    assert fetched == ["did:web:acme.com", "did:web:ops.acme.com"]
    fetched.clear()
    for junk in _copies_with_a_bad_proof(seen, 3):
        assert guard.check(junk, CALL).allowed is False
    assert fetched == []


def test_hasura_reuses_the_chain_documents_it_fetched(chain_docs):
    seen, fetched = chain_docs
    INTENT_H = {"action": "hasura.request", "target": "graphql", "resource": "hasura:prod"}
    import vouch.did.web as did_web  # noqa: F401

    hook = HasuraWebhook(_guard({"roots": ["did:web:acme.com"]}), resource="hasura:prod")
    # The chain's grants name the query intent; a Hasura call needs its own.
    assert hook.guard.check(json.dumps(seen), CALL).allowed is True
    assert fetched == ["did:web:acme.com", "did:web:ops.acme.com"]
    fetched.clear()
    for junk in _copies_with_a_bad_proof(seen, 3):
        junk_doc = json.loads(junk)
        junk_doc["credentialSubject"]["intent"] = dict(INTENT_H)
        assert hook.authenticate({"Vouch-Credential": json.dumps(junk_doc)})[0] is False
    assert fetched == []


def test_did_document_cache_expires_and_never_keeps_a_failed_fetch(monkeypatch):
    import vouch.did.web as did_web
    from vouch.tools.onboard import _ed25519_did_document

    kp = generate_identity()
    calls = []
    failing = {"on": True}

    def resolve(did, timeout=10.0, verify_ssl=True):
        calls.append(did)
        if failing["on"]:
            raise ValueError("unreachable")
        return did_web.DIDDocument.from_json(_ed25519_did_document(did, kp.public_key_jwk))

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)
    cache = DidDocumentCache(ttl_seconds=0.2, max_entries=2)
    for _ in range(2):
        with pytest.raises(ValueError):
            cache.load("did:web:a.example", 1.0)
    assert len(calls) == 2 and len(cache) == 0
    failing["on"] = False
    cache.load("did:web:a.example", 1.0)
    cache.load("did:web:a.example", 1.0)
    assert len(calls) == 3
    time.sleep(0.3)
    cache.load("did:web:a.example", 1.0)
    assert len(calls) == 4
    cache.load("did:web:b.example", 1.0)
    cache.load("did:web:c.example", 1.0)
    assert len(cache) == 2


# --- model verification -----------------------------------------------------


def _model_signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did), kp.did


def _deep_tree(base, levels):
    path = base
    for _ in range(levels):
        path = os.path.join(path, "d")
    os.makedirs(path)
    return base


def test_verify_model_refuses_a_tree_nested_past_the_depth_cap(tmp_path):
    from vouch.integrations import mlflow

    signer, did = _model_signer()
    model = tmp_path / "model"
    model.mkdir()
    (model / "w.bin").write_bytes(b"weights")
    credential = mlflow.sign_model(signer, str(model))
    deep = _deep_tree(str(tmp_path / "deep"), mlflow.MAX_TREE_DEPTH + 1)
    ok, _ = outcome = mlflow.verify_model(deep, credential, expected_issuer=did, check_status=False)
    assert ok is False
    assert "nested more than 64 levels" in outcome.reason
    with pytest.raises(mlflow.ModelDigestError):
        mlflow.compute_model_digest(deep)
    assert mlflow.compute_model_digest(_deep_tree(str(tmp_path / "ok"), mlflow.MAX_TREE_DEPTH))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX descriptor limit")
def test_verify_model_answers_false_when_descriptors_run_out(tmp_path, monkeypatch):
    import errno

    from vouch.integrations import mlflow

    signer, did = _model_signer()
    model = tmp_path / "model"
    (model / "a").mkdir(parents=True)
    credential = mlflow.sign_model(signer, str(model))

    def no_descriptors(*args, **kwargs):
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(mlflow, "_open_dir_at", no_descriptors)
    ok, _ = outcome = mlflow.verify_model(
        str(model), credential, expected_issuer=did, check_status=False
    )
    assert ok is False
    assert outcome.reason == "the model cannot be read: Too many open files"


def test_verify_model_and_safetensors_answer_false_for_a_missing_path(tmp_path):
    from vouch.integrations import mlflow, safetensors

    signer, did = _model_signer()
    model = tmp_path / "w.bin"
    model.write_bytes(b"weights")
    credential = mlflow.sign_model(signer, str(model))
    missing = str(tmp_path / "gone")
    ok, _ = outcome = mlflow.verify_model(missing, credential, expected_issuer=did)
    assert ok is False and outcome.reason.startswith("the model cannot be read")
    assert str(tmp_path) not in outcome.reason
    ok, _ = outcome = safetensors.verify_safetensors(missing, expected_issuer=did)
    assert ok is False and outcome.reason.startswith("the file cannot be read")
