"""Credentials from did:webvh issuers, through every verifier path.

The issuer's key comes from the latest state of its verified log, under the
same rules as a did:web document: the key the proof names must be listed in
assertionMethod, the state's id must be the DID exactly, and a published
ML-DSA-44 key makes the post-quantum proof required. Every fetch is stubbed.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import importlib.util
import json
from pathlib import Path

import pytest

import vouch
from vouch import Signer
from vouch.did import web as did_web, webvh as did_webvh
from vouch.crypto import multikey
from vouch.net import ssrf
from vouch.verifier import REASON_NO_KEY, Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "did_webvh_generate", ROOT / "test-vectors" / "did-webvh" / "generate.py"
)
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

INTENT = {"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwk(seed: int) -> str:
    from vouch.crypto.ed25519_check import raw_public_key

    public = raw_public_key(gen.private_key(seed).public_key())
    return json.dumps(
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": _b64url(public),
            "d": _b64url(seed.to_bytes(32, "big")),
        }
    )


def _public_jwk(seed: int) -> str:
    data = json.loads(_jwk(seed))
    data.pop("d")
    return json.dumps(data)


def _signer(did: str, seed: int = gen.ASSERTION_SEED, **kwargs) -> Signer:
    return Signer(private_key=_jwk(seed), did=did, **kwargs)


@pytest.fixture
def served(monkeypatch):
    """Serve logs by URL; record every URL fetched. did:web is never fetched."""
    logs = {}
    fetched = []

    def fetch(url, **kwargs):
        fetched.append(url)
        assert kwargs["max_redirects"] == 0
        if url not in logs:
            raise ssrf.FetchError(f"HTTP 404 from {url}")
        return logs[url]

    # The verifiers treat any resolution failure as "no key", so a call on the
    # wrong path is recorded and checked after the test, not raised.
    did_web_calls = []
    monkeypatch.setattr(ssrf, "_fetch", fetch)
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: did_web_calls.append(a))

    def publish(log, body=None):
        logs[did_webvh.did_webvh_to_url(log.did)] = log.bytes() if body is None else body
        return log

    publish.fetched = fetched
    yield publish
    assert did_web_calls == [], "a did:webvh DID took the did:web path"


def test_a_credential_from_a_did_webvh_issuer_verifies(served):
    log = served(gen.basic())
    cred = _signer(log.did).sign(intent=INTENT)
    ok, passport = Verifier(allow_did_resolution=True).check_vouch_credential(cred)
    assert ok is True and passport.iss == log.did
    assert served.fetched == ["https://example.com/.well-known/did.jsonl"]
    ok, _ = vouch.verify(cred, replay_store=False)
    assert ok is True


def test_the_static_verifier_and_the_key_lookup_find_the_key(served):
    log = served(gen.basic("example.com:dids:issuer"))
    signer = _signer(log.did)
    cred = signer.sign(intent=INTENT)
    ok, _ = Verifier.verify(cred)
    assert ok is True
    key = Verifier()._resolve_credential_public_key(log.did, signer.verification_method_id())
    assert key is not None and multikey.encode_ed25519_public(key.public_bytes_raw()) == gen.mk(100)
    assert Verifier()._resolve_credential_public_key(log.did) is not None


def test_a_key_not_in_assertion_method_is_refused(served):
    log = gen.Log()
    state = gen.document(gen.TEMPLATE)
    state["assertionMethod"] = []
    served(log.create([1], gen.at(0), gen.genesis([1]), state))
    outcome = Verifier(allow_did_resolution=True).check_vouch_credential(
        _signer(log.did).sign(intent=INTENT)
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)


def test_an_update_key_is_not_a_credential_key(served):
    log = served(gen.basic())
    cred = _signer(log.did, seed=1).sign(intent=INTENT)
    outcome = Verifier(allow_did_resolution=True).check_vouch_credential(cred)
    assert (outcome.valid, outcome.reason) == (False, "the signature does not verify")


def test_a_deactivated_issuer_is_refused(served):
    log = served(gen.deactivated())
    outcome = Verifier(allow_did_resolution=True).check_vouch_credential(
        _signer(log.did).sign(intent=INTENT)
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)


def test_a_log_that_fails_anywhere_gives_no_key(served):
    log = gen.multi()
    entries = copy.deepcopy(log.entries)
    entries[2]["proof"][0]["created"] = gen.at(2, 1)
    broken = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries).encode()
    served(log, broken)
    outcome = Verifier(allow_did_resolution=True).check_vouch_credential(
        _signer(log.did).sign(intent=INTENT)
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)


def test_the_latest_state_decides_the_key(served):
    log = gen.basic()
    state = copy.deepcopy(log.entries[0]["state"])
    state["verificationMethod"][0]["publicKeyMultibase"] = gen.mk(101)
    log.update([1], gen.at(1), {}, state)
    served(log)
    verifier = Verifier(allow_did_resolution=True, replay_store=False)
    ok, _ = verifier.check_vouch_credential(_signer(log.did, seed=100).sign(intent=INTENT))
    assert ok is False
    ok, _ = verifier.check_vouch_credential(_signer(log.did, seed=101).sign(intent=INTENT))
    assert ok is True


def test_nothing_is_fetched_without_resolution(served):
    log = served(gen.basic())
    outcome = Verifier(allow_did_resolution=False).check_vouch_credential(
        _signer(log.did).sign(intent=INTENT)
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    assert served.fetched == []


def test_a_did_web_issuer_never_takes_the_did_webvh_path(monkeypatch):
    webvh_calls, web_calls = [], []
    monkeypatch.setattr(did_webvh, "resolve_did_webvh_sync", lambda *a, **k: webvh_calls.append(a))
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: web_calls.append(a))
    cred = _signer("did:web:example.com").sign(intent=INTENT)
    ok, _ = Verifier(allow_did_resolution=True).check_vouch_credential(cred)
    assert ok is False
    assert webvh_calls == [] and [call[0] for call in web_calls] == ["did:web:example.com"]


def test_a_published_mldsa44_key_makes_the_post_quantum_proof_required(served):
    pytest.importorskip("pqcrypto", reason="pqcrypto not installed")
    vector = json.loads(
        (ROOT / "test-vectors" / "hybrid-eddsa-mldsa44" / "vector.json").read_text()
    )
    keypair = (
        base64.b64decode(vector["mldsa44"]["public_key_b64"]),
        base64.b64decode(vector["mldsa44"]["secret_key_b64"]),
    )
    log = gen.Log()
    template = gen.TEMPLATE
    state = gen.document(template, mldsa=True)
    pq_vm = state["verificationMethod"][1]
    from vouch.crypto.data_integrity_hybrid import hybrid_verification_method_pair

    pq_vm["id"] = hybrid_verification_method_pair(template + "#key-1")[1]
    state["assertionMethod"][1] = pq_vm["id"]
    served(log.create([1], gen.at(0), gen.genesis([1]), state))
    signer = _signer(log.did, mldsa44_keypair=keypair)
    verifier = Verifier(allow_did_resolution=True, replay_store=False)
    ok, _ = verifier.check_vouch_credential(signer.sign(intent=INTENT))
    assert ok is False
    outcome = verifier.check_vouch_credential(signer.sign(intent=INTENT))
    assert outcome.reason == "a post-quantum proof is required"
    ok, _ = verifier.check_vouch_credential(signer.sign_hybrid(intent=INTENT))
    assert ok is True


# -- trusted roots and delegation ---------------------------------------------


def test_a_did_webvh_trusted_root_is_the_exact_did():
    from vouch.trusted_roots import TrustedRootError, normalize_root

    did = gen.basic().did
    assert normalize_root(did) == did
    for bad in (
        did + "#key-1",
        did.replace("example.com", "127.0.0.1"),
        "did:webvh:{SCID}:example.com",
    ):
        with pytest.raises(TrustedRootError):
            normalize_root(bad)
    assert normalize_root("example.com") == "did:web:example.com"


def test_a_delegation_chain_can_start_at_a_did_webvh_root(served):
    log = served(gen.basic())
    root = _signer(log.did)
    agent = _signer("did:key:" + gen.mk(7), seed=7)
    grant = root.sign(
        intent={
            "action": "read",
            "target": "ledger",
            "resource": INTENT["resource"],
            "delegatee": agent.did,
        },
        valid_seconds=3600,
    )
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    assert verify_delegation_chain(leaf, trusted_roots=[log.did], allow_did_resolution=True) is None
    assert (
        verify_delegation_chain(leaf, trusted_roots=["example.com"], allow_did_resolution=True)
        == "untrusted_principal"
    )
    assert (
        verify_delegation_chain(leaf, trusted_roots=[log.did], allow_did_resolution=False)
        == "delegation_issuer_key_unresolved"
    )
    ok, _ = Verifier(allow_did_resolution=True, replay_store=False).check_vouch_credential(
        leaf, trusted_roots=[log.did]
    )
    assert ok is True


def test_a_did_webvh_issuer_can_be_pinned_by_a_trusted_root_key(served):
    # Not published: the pinned key checks the signature. The log is still
    # looked for (a pinned key does not hide published post-quantum keys) and
    # is not found, so the pinned key decides.
    log = gen.basic()
    verifier = Verifier(
        trusted_roots={log.did: _public_jwk(100)}, require_trusted_issuer=True, replay_store=False
    )
    ok, _ = verifier.check_vouch_credential(_signer(log.did).sign(intent=INTENT))
    assert ok is True
    assert [u for u in served.fetched if u.endswith("/did.jsonl")] == served.fetched
    other = Verifier(trusted_roots={"example.com": _public_jwk(100)}, require_trusted_issuer=True)
    ok, _ = other.check_vouch_credential(_signer(log.did).sign(intent=INTENT))
    assert ok is False


# -- async verification ---------------------------------------------------------


def test_async_verification_resolves_and_keeps_the_state_by_ttl(served):
    """Async verification resolves did:webvh through vouch.did.webvh, which
    keeps the checked state by the log's ttl and only while the version
    record has seen nothing newer."""
    log = served(gen.basic())

    async def run(cred):
        return await Verifier(replay_store=False).acheck_vouch_credential(cred)

    ok, _ = asyncio.run(run(_signer(log.did).sign(intent=INTENT)))
    assert ok is True
    assert did_webvh._STATES.get(log.did) is not None

    uncached = served(gen.basic("no-cache.example.com", ttl=0))
    ok, _ = asyncio.run(run(_signer(uncached.did).sign(intent=INTENT)))
    assert ok is True
    assert did_webvh._STATES.get(uncached.did) is None


# -- status lists, revocation, Hasura, robotics ---------------------------------


def test_the_status_list_key_resolver_reads_the_log(served):
    from vouch.status.list import default_key_resolver

    log = served(gen.basic())
    key = default_key_resolver(log.did, log.did + "#key-1")
    assert multikey.encode_ed25519_public(key.public_bytes_raw()) == gen.mk(100)
    assert default_key_resolver(log.did, log.did + "#key-9") is None
    # The same DID, deactivated since: the state already checked is kept for
    # up to five minutes (or the log's ttl), then the log is read again.
    gone = served(gen.deactivated())
    assert gone.did == log.did
    assert default_key_resolver(gone.did, gone.did + "#key-1") is not None
    did_webvh._STATES.clear()
    assert default_key_resolver(gone.did, gone.did + "#key-1") is None
    # The deactivation is recorded, so the log from before it is refused now.
    assert did_webvh.DEFAULT_RECORD.get(log.did) == gone.entries[-1]["versionId"]
    served(log)
    did_webvh._STATES.clear()
    assert default_key_resolver(log.did, log.did + "#key-1") is None


def test_revocation_asks_the_domain_that_hosts_the_did():
    from vouch.status.registry import HTTPRevocationStore, RevocationUnavailable

    did = gen.basic().did
    assert HTTPRevocationStore._authority(did) == "example.com"
    assert (
        HTTPRevocationStore._authority(gen.basic("example.com%3A8443:x").did) == "example.com:8443"
    )
    assert HTTPRevocationStore._authority("did:web:example.com") == "example.com"
    assert HTTPRevocationStore._authority("did:key:" + gen.mk(1)) is None
    with pytest.raises(RevocationUnavailable):
        HTTPRevocationStore._authority(did.replace("example.com", "127.0.0.1"))

    asked = []

    def transport(url, timeout, max_bytes):
        asked.append(url)
        return json.dumps(
            {"revocations": [{"did": did, "reason": "compromised", "revoked_at": 1}]}
        ).encode()

    store = HTTPRevocationStore(transport=transport)
    assert asyncio.run(store.is_revoked(did)) is True
    assert asked == ["https://example.com/.well-known/did-revocations.json"]
    assert asyncio.run(store.is_revoked(gen.basic("example.com:other").did)) is False


def test_hasura_maps_a_did_webvh_issuer_by_its_exact_did():
    from _guard_kit import guard

    from vouch.guard.hasura import HasuraWebhook, RoleMapping

    did = gen.basic("agents.acme.com").did

    class Passport:
        iss = did
        delegation_chain = []
        reputation_score = None

    def role(**config):
        webhook = HasuraWebhook(
            guard({"allowAnyIssuer": True}),
            resource="https://x.example/graphql",
            roles=RoleMapping(**config),
        )
        return webhook._role(Passport())

    # The exact DID maps the role.
    assert role(org_roles={did: "acme_agent"}) == "acme_agent"
    # A host or domain suffix never does.
    assert role(org_roles={"acme.com": "acme_agent"}) == "agent_minimal"
    assert role(org_roles={"agents.acme.com": "acme_agent"}) == "agent_minimal"


def test_the_guard_counts_a_did_webvh_issuer_under_its_host():
    from vouch.guard._engine import _did_web_host

    did = gen.basic("agents.acme.com").did
    assert _did_web_host(did) == "agents.acme.com"
    assert _did_web_host(did, pinned={did}) is None
    assert _did_web_host("did:webvh:not-a-did") is None


def test_robot_trust_policy_reads_the_did_webvh_domain():
    from vouch.profiles.robotics import TrustPolicy

    policy = TrustPolicy(trusted_domains={"robots.example.com"})
    assert policy.is_trusted(gen.basic("robots.example.com").did)
    assert not policy.is_trusted(gen.basic("robots.example.org").did)
    assert not policy.is_trusted(f"did:webvh:{gen.S}:127.0.0.1")
    assert policy.is_trusted("did:web:robots.example.com")


# -- the highest version seen, on every verifier path ------------------------


def _rotated():
    """Entry 1 lists the assertion key of seed 100 as #key-1; entry 2 replaces
    it with seed 200's (the old key leaked, say), signed by update key 1."""
    log = gen.basic()
    state = copy.deepcopy(log.entries[0]["state"])
    state["verificationMethod"][0]["publicKeyMultibase"] = gen.mk(200)
    return log.update([1], gen.at(1), {}, state)


def _with_mldsa():
    """Entry 2 adds an ML-DSA-44 assertion key, so Ed25519 alone is no longer
    enough."""
    log = gen.basic()
    return log.update([1], gen.at(1), {}, gen.document(log.did, mldsa=True))


def _forget_states():
    did_webvh._STATES.clear()


def test_a_log_served_rolled_back_is_refused_after_the_newer_one(served):
    log = _rotated()
    old = _signer(log.did, seed=100).sign(intent=INTENT)
    served(log)
    outcome = Verifier(allow_did_resolution=True, replay_store=False).check_vouch_credential(old)
    assert (outcome.valid, outcome.reason) == (False, "the signature does not verify")
    assert did_webvh.DEFAULT_RECORD.get(log.did) == log.entries[1]["versionId"]

    # The host now serves entry 1 alone, which lists the old key.
    served(log, log.truncated(1))
    _forget_states()
    for check in (
        lambda: Verifier(allow_did_resolution=True, replay_store=False).check_vouch_credential(old),
        lambda: Verifier.verify(old, replay_store=False),
        lambda: vouch.verify(old, replay_store=False),
    ):
        outcome = check()
        assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    # What the record prevents: with none, the old key verifies again.
    ok, _ = Verifier(
        allow_did_resolution=True, replay_store=False, did_webvh_record=False
    ).check_vouch_credential(old)
    assert ok is True
    ok, _ = vouch.verify(old, replay_store=False, did_webvh_record=False)
    assert ok is True


def test_a_rolled_back_log_cannot_drop_a_published_mldsa44_key(served):
    log = _with_mldsa()
    classical = _signer(log.did).sign(intent=INTENT)
    served(log)
    verifier = Verifier(allow_did_resolution=True, replay_store=False)
    outcome = verifier.check_vouch_credential(classical)
    assert (outcome.valid, outcome.reason) == (False, "a post-quantum proof is required")

    served(log, log.truncated(1))
    _forget_states()
    outcome = verifier.check_vouch_credential(classical)
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    outcome = vouch.verify(classical, replay_store=False)
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    # Without a record the post-quantum key is gone, and Ed25519 alone passes.
    ok, _ = verifier.check_vouch_credential(classical, did_webvh_record=False)
    assert ok is True


def test_a_record_of_your_own_replaces_the_default(served):
    log = served(_rotated())
    mine = did_webvh.MemoryVersionRecord()
    verifier = Verifier(allow_did_resolution=True, replay_store=False, did_webvh_record=mine)
    ok, _ = verifier.check_vouch_credential(_signer(log.did, seed=200).sign(intent=INTENT))
    assert ok is True
    assert mine.get(log.did) == log.entries[1]["versionId"]
    assert did_webvh.DEFAULT_RECORD.get(log.did) is None

    class Shared:
        """A store of the caller's own: anything with get and put."""

        def __init__(self):
            self.data = {}

        def get(self, did):
            return self.data.get(did)

        def put(self, did, version_id):
            self.data[did] = version_id

    shared = Shared()
    _forget_states()
    ok, _ = vouch.verify(
        _signer(log.did, seed=200).sign(intent=INTENT), replay_store=False, did_webvh_record=shared
    )
    assert ok is True and shared.data == {log.did: log.entries[1]["versionId"]}
    for bad in ("record", 7, object()):
        with pytest.raises(TypeError, match="did_webvh_record"):
            Verifier(did_webvh_record=bad)
        with pytest.raises(TypeError, match="did_webvh_record"):
            vouch.verify(_signer(log.did).sign(intent=INTENT), did_webvh_record=bad)


def test_async_verification_keeps_the_record_too(served):
    log = _rotated()
    old = _signer(log.did, seed=100).sign(intent=INTENT)

    async def check(**options):
        return await Verifier(replay_store=False, **options).acheck_vouch_credential(old)

    served(log)
    assert asyncio.run(check()).valid is False
    served(log, log.truncated(1))
    _forget_states()
    outcome = asyncio.run(check())
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    assert asyncio.run(check(did_webvh_record=False)).valid is True


def test_a_delegation_chain_root_cannot_be_rolled_back(served):
    log = _rotated()
    agent = _signer("did:key:" + gen.mk(7), seed=7)
    grant = _signer(log.did, seed=100).sign(
        intent={
            "action": "read",
            "target": "ledger",
            "resource": INTENT["resource"],
            "delegatee": agent.did,
        },
        valid_seconds=3600,
    )
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    served(log)
    assert (
        verify_delegation_chain(leaf, trusted_roots=[log.did], allow_did_resolution=True)
        == "delegation_signature_invalid"
    )
    # The root is pinned: it stays in the record whatever else comes and goes.
    assert log.did in did_webvh.DEFAULT_RECORD._pinned
    served(log, log.truncated(1))
    _forget_states()
    assert (
        verify_delegation_chain(leaf, trusted_roots=[log.did], allow_did_resolution=True)
        == "delegation_issuer_key_unresolved"
    )
    assert (
        verify_delegation_chain(
            leaf, trusted_roots=[log.did], allow_did_resolution=True, did_webvh_record=False
        )
        is None
    )


def test_the_verifier_pins_its_did_webvh_trusted_roots(served):
    log = served(gen.basic())
    web_root = "did:web:example.com"
    record = did_webvh.MemoryVersionRecord(max_dids=1)
    verifier = Verifier(allow_did_resolution=True, replay_store=False, did_webvh_record=record)
    ok, _ = verifier.check_vouch_credential(
        _signer(log.did).sign(intent=INTENT), trusted_roots=[log.did, web_root]
    )
    assert ok is True
    assert list(record._pinned) == [log.did]
    for n in range(5):
        record.put(f"did:webvh:{gen.S}:other{n}.example.com", "1-x")
    assert record.get(log.did) == log.entries[0]["versionId"]


# -- a log fetcher of the caller's own ---------------------------------------


def test_a_log_fetcher_verifies_without_the_network(served):
    log = gen.basic("example.com:dids:issuer")  # not published
    cred = _signer(log.did).sign(intent=INTENT)
    asked = []

    def fetch(url):
        asked.append(url)
        return log.bytes()

    ok, passport = vouch.verify(cred, replay_store=False, did_log_fetcher=fetch)
    assert ok is True and passport.iss == log.did
    assert asked == ["https://example.com/dids/issuer/did.jsonl"]
    assert served.fetched == []
    ok, _ = Verifier.verify(cred, replay_store=False, did_log_fetcher=fetch)
    assert ok is True
    verifier = Verifier(allow_did_resolution=True, replay_store=False, did_log_fetcher=fetch)
    assert verifier.check_vouch_credential(cred).valid is True
    key = verifier._resolve_credential_public_key(log.did, log.did + "#key-1")
    assert multikey.encode_ed25519_public(key.public_bytes_raw()) == gen.mk(100)
    # A fetcher's logs are read and checked every time.
    assert len(asked) == 4
    with pytest.raises(TypeError, match="did_log_fetcher"):
        Verifier(did_log_fetcher="https://example.com/did.jsonl")
    with pytest.raises(TypeError, match="did_log_fetcher"):
        vouch.verify(cred, did_log_fetcher=log.bytes())


def test_a_log_fetcher_keeps_every_rule(served):
    log = _with_mldsa()
    classical = _signer(log.did).sign(intent=INTENT)
    outcome = vouch.verify(classical, replay_store=False, did_log_fetcher=lambda url: log.bytes())
    assert (outcome.valid, outcome.reason) == (False, "a post-quantum proof is required")
    outcome = vouch.verify(
        classical, replay_store=False, did_log_fetcher=lambda url: log.truncated(1)
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    other = gen.basic("example.org")
    outcome = vouch.verify(classical, replay_store=False, did_log_fetcher=lambda url: other.bytes())
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)


def test_a_log_that_is_not_served_gives_no_key(served):
    log = gen.basic()
    cred = _signer(log.did).sign(intent=INTENT)

    def missing(url):
        raise did_webvh.DIDWebVHError("notFound", "the DID log was not found")

    for fetch in (missing, lambda url: None, lambda url: b"x" * (2 * 1024 * 1024)):
        outcome = vouch.verify(cred, replay_store=False, did_log_fetcher=fetch)
        assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    outcome = vouch.verify(cred, replay_store=False)  # nothing published at the URL
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    assert served.fetched == ["https://example.com/.well-known/did.jsonl"]


def test_async_verification_takes_an_async_log_fetcher(served):
    log = gen.basic()
    cred = _signer(log.did).sign(intent=INTENT)

    async def fetch(url):
        await asyncio.sleep(0)
        return log.bytes()

    async def check(fetcher):
        verifier = Verifier(replay_store=False, did_log_fetcher=fetcher)
        return await verifier.acheck_vouch_credential(cred)

    assert asyncio.run(check(fetch)).valid is True
    assert asyncio.run(Verifier.averify(cred, replay_store=False, did_log_fetcher=fetch)).valid
    assert asyncio.run(check(lambda url: log.bytes())).valid is True
    assert served.fetched == []


def test_a_delegation_chain_takes_a_log_fetcher(served):
    log = gen.basic()
    agent = _signer("did:key:" + gen.mk(7), seed=7)
    grant = _signer(log.did).sign(
        intent={
            "action": "read",
            "target": "ledger",
            "resource": INTENT["resource"],
            "delegatee": agent.did,
        },
        valid_seconds=3600,
    )
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    reason = verify_delegation_chain(
        leaf,
        trusted_roots=[log.did],
        allow_did_resolution=True,
        did_log_fetcher=lambda url: log.bytes(),
    )
    assert reason is None and served.fetched == []


# -- states read over HTTPS are reused for a while -----------------------------


def test_a_checked_state_is_reused_for_the_ttl_at_most(served):
    log = served(gen.basic())
    verifier = Verifier(allow_did_resolution=True, replay_store=False)
    for _ in range(3):
        assert verifier.check_vouch_credential(_signer(log.did).sign(intent=INTENT)).valid
    assert len(served.fetched) == 1
    uncached = served(gen.basic("no-cache.example.com", ttl=0))
    for _ in range(2):
        assert verifier.check_vouch_credential(_signer(uncached.did).sign(intent=INTENT)).valid
    assert served.fetched[1:] == ["https://no-cache.example.com/.well-known/did.jsonl"] * 2


def test_a_kept_state_gives_way_to_a_newer_version_seen_elsewhere(served):
    log = _rotated()
    served(log, log.truncated(1))
    shared = did_webvh.MemoryVersionRecord()
    assert vouch.verify(
        _signer(log.did, seed=100).sign(intent=INTENT), replay_store=False, did_webvh_record=shared
    ).valid
    # Another server saw entry 2 and wrote it to the shared record.
    shared.put(log.did, log.entries[1]["versionId"])
    outcome = vouch.verify(
        _signer(log.did, seed=100).sign(intent=INTENT), replay_store=False, did_webvh_record=shared
    )
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    assert len(served.fetched) == 2


def test_a_cached_state_expires(served, monkeypatch):
    log = served(gen.basic(ttl=60))
    clock = [1000.0]
    monkeypatch.setattr(did_webvh.time, "monotonic", lambda: clock[0])
    resolve = did_webvh._resolve_for_verifier
    resolve(log.did, timeout=5.0)
    clock[0] += 59
    resolve(log.did, timeout=5.0)
    assert len(served.fetched) == 1
    clock[0] += 2
    resolve(log.did, timeout=5.0)
    assert len(served.fetched) == 2


# -- issuing as a did:webvh DID ------------------------------------------------


def test_a_created_did_issues_credentials_that_verify(served):
    from vouch import generate_identity

    keys = generate_identity()
    did, log = did_webvh.create_log(keys, "issuer.example.com", path="agents/billing")
    keys.did = did
    cred = Signer.from_keypair(keys).sign(intent=INTENT)
    ok, passport = vouch.verify(cred, replay_store=False, did_log_fetcher=lambda url: log)
    assert ok is True and passport.iss == did
    # Published at its URL, it verifies the same way over HTTPS.
    served.fetched.clear()
    did_webvh._STATES.clear()

    class Published:
        def __init__(self):
            self.did = did

        def bytes(self):
            return log

    served(Published())
    assert vouch.verify(Signer.from_keypair(keys).sign(intent=INTENT), replay_store=False).valid
    assert served.fetched == ["https://issuer.example.com/agents/billing/did.jsonl"]
