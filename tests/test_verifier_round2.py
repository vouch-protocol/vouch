"""Round 2 of the verifier hardening: one test (or more) per finding.

Explicit keys and did:key (D31), issuer allowlists, chain checks before any
fetch and a fetch-time budget (D30), offline status, the saved roots file,
the async verifier's own pool, cache and timeouts, a2a card digests, post-quantum
key errors that never escape, null fields (D29), grant proof rules (D32),
replay protection on by default (D3, D36), reason codes (D37), Hasura with an
async Redis client, and the Signer's status list method.
"""

import asyncio
import copy
import json
import os
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto import jwk

import vouch
from vouch import Signer
from vouch.crypto import data_integrity, multikey
from vouch.did import web as did_web
from vouch.crypto.ed25519_check import raw_public_key
from _guard_kit import check_own_call  # noqa: E402
from vouch.replay import MemoryReplayStore
from vouch.verifier import Verifier, verify_delegation_chain

INTENT = {"action": "read", "target": "files", "resource": "https://files.example/x"}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VOUCH_TRUSTED_ROOTS", raising=False)
    return tmp_path


def _keypair():
    sk = Ed25519PrivateKey.generate()
    return sk, raw_public_key(sk.public_key()), jwk.JWK.from_pyca(sk).export_private()


def _did_key_signer():
    sk, raw, priv = _keypair()
    return Signer(private_key=priv, did="did:key:" + multikey.encode_ed25519_public(raw))


def _did_key_pq_signer():
    """A did:key signer that also holds an ML-DSA-44 key."""
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    sk, raw, priv = _keypair()
    return Signer(
        private_key=priv,
        did="did:key:" + multikey.encode_ed25519_public(raw),
        mldsa_keypair=generate_mldsa_keypair(),
    )


def _resign(signer, body, vm=None):
    body = {k: v for k, v in body.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(body, signer._raw_priv, vm or signer.did + "#key-1")
    return body


@pytest.fixture
def fetches(monkeypatch):
    """Record every DID document fetch; serve documents from `docs`."""
    seen = []
    docs = {}

    def resolve(did, timeout=10.0, verify_ssl=True):
        seen.append((did, timeout))
        if did not in docs:
            raise did_web.DIDWebFetchError("not served")
        return did_web.DIDDocument.from_json(copy.deepcopy(docs[did]))

    monkeypatch.setattr(did_web, "resolve_did_web_sync", resolve)
    return seen, docs


def _web_doc(did, raw):
    vm = did + "#key-1"
    return {
        "id": did,
        "verificationMethod": [
            {
                "id": vm,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_ed25519_public(raw),
            }
        ],
        "assertionMethod": [vm],
    }


# ---------------------------------------------------------------------------
# D31: a key supplied for a did:key issuer must be the DID's key
# ---------------------------------------------------------------------------


def _forged_as(victim, mallory):
    """A credential naming the victim's did:key but signed by Mallory."""
    body = mallory.sign(intent=INTENT)
    body["issuer"] = victim.did
    body["credentialSubject"] = dict(body["credentialSubject"], id=victim.did)
    return _resign(mallory, body, victim.did + "#key-1")


def test_an_explicit_key_for_a_did_key_issuer_must_be_the_dids_key():
    victim, mallory = _did_key_signer(), _did_key_signer()
    forged = _forged_as(victim, mallory)
    outcome = Verifier.verify(forged, public_key=mallory.get_public_key_multikey())
    assert outcome == (False, None)
    assert outcome.reason == "the public key given is not the did:key issuer's key"
    assert (
        check_own_call({"keys": {victim.did: mallory.get_public_key_multikey()}}, forged).allowed
        is False
    )
    # The real key still works.
    good = victim.sign(intent=INTENT)
    assert Verifier.verify(good, public_key=victim.get_public_key_multikey())[0] is True


def test_trusted_keys_and_resolvers_cannot_swap_a_did_key():
    victim, mallory = _did_key_signer(), _did_key_signer()
    forged = _forged_as(victim, mallory)
    wrong = {victim.did: mallory.get_public_key_jwk()}
    assert Verifier(trusted_root=wrong).check_vouch_credential(forged)[0] is False
    assert (
        Verifier.verify(forged, key_resolver=lambda d: mallory.get_public_key_multikey())[0]
        is False
    )
    # And the genuine credential is not accepted under a wrong pinned key either.
    good = victim.sign(intent=INTENT)
    assert Verifier(trusted_root=wrong).check_vouch_credential(good)[0] is False


def test_a_did_key_that_does_not_decode_refuses():
    signer = _did_key_signer()
    body = signer.sign(intent=INTENT)
    bad_did = "did:key:z6MkNotAKey"
    body["issuer"] = bad_did
    body = _resign(signer, body, bad_did + "#key-1")
    assert Verifier.verify(body, public_key=signer.get_public_key_multikey())[0] is False
    assert Verifier.verify(body)[0] is False


# ---------------------------------------------------------------------------
# Issuer allowlists
# ---------------------------------------------------------------------------


def test_a_guard_with_pinned_keys_refuses_issuers_not_in_the_map():
    allowed, stranger = _did_key_signer(), _did_key_signer()
    keys = {"keys": {allowed.did: allowed.get_public_key_multikey()}}
    assert check_own_call(keys, allowed.sign(intent=INTENT)).allowed is True
    refused = check_own_call(keys, stranger.sign(intent=INTENT))
    assert refused.allowed is False and refused.reason == "untrusted issuer"


def test_the_onboarding_verifier_template_pins_the_issuer_key():
    from vouch.tools import onboard

    sources = json.dumps(getattr(onboard, "__dict__", {}), default=str)
    assert "public_key=ISSUER_PUBLIC_KEY" in sources and "passport.issuer != ISSUER_DID" in sources


# ---------------------------------------------------------------------------
# D30: chain checks from the link fields before any fetch, and a fetch budget
# ---------------------------------------------------------------------------


def _did_web_chain(root_did, agent):
    sk, raw, priv = _keypair()
    root = Signer(private_key=priv, did=root_did)
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    return agent.sign(intent=INTENT, parent_credential=grant), raw


def test_an_untrusted_or_broken_chain_is_refused_before_any_fetch(fetches):
    seen, docs = fetches
    agent = _did_key_signer()
    leaf, raw = _did_web_chain("did:web:grantor.example", agent)
    docs["did:web:grantor.example"] = _web_doc("did:web:grantor.example", raw)

    outcome = Verifier.verify(leaf, trusted_root=["did:web:someone-else.example"])
    assert outcome[0] is False and not seen
    assert (
        verify_delegation_chain(
            leaf, trusted_root=["did:web:someone-else.example"], allow_did_resolution=True
        )
        == "untrusted_principal"
    )
    assert not seen

    broken = json.loads(json.dumps(leaf))
    broken["credentialSubject"]["delegationChain"][0]["subject"] = "did:key:z6MkOther"
    broken = _resign(agent, broken)
    assert Verifier.verify(broken, trusted_root=["did:web:grantor.example"])[0] is False
    assert not seen

    # A trusted, continuous chain is then checked in full, fetching once.
    assert Verifier.verify(leaf, trusted_root=["did:web:grantor.example"])[0] is True
    assert [d for d, _ in seen] == ["did:web:grantor.example"]


def test_one_verification_spends_a_bounded_time_fetching(fetches):
    seen, docs = fetches
    sk, raw, priv = _keypair()
    cred = Signer(private_key=priv, did="did:web:slow.example").sign(intent=INTENT)
    docs["did:web:slow.example"] = _web_doc("did:web:slow.example", raw)
    outcome = Verifier.verify(cred, fetch_budget_seconds=0)
    assert outcome[0] is False and outcome.reason == "no key to check the signature with"
    assert not seen
    assert Verifier.verify(cred, fetch_budget_seconds=5)[0] is True
    assert seen and seen[-1][1] <= 5


# ---------------------------------------------------------------------------
# Offline means no fetch, status included
# ---------------------------------------------------------------------------


def _status_credential(signer):
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://status.example/offline"
    lst = StatusList(status_list_id=url)
    entry = build_status_list_entry(status_list_credential=url, status_list_index=3)
    published = signer.sign_status_list(
        lst, valid_from=datetime.now(timezone.utc) - timedelta(minutes=1)
    )
    return signer.sign(intent=INTENT, credential_status=entry), url, published


def test_offline_verification_never_fetches_a_status_list(monkeypatch):
    from vouch.status import list as status_list

    signer = _did_key_signer()
    cred, url, published = _status_credential(signer)
    called = []
    monkeypatch.setattr(status_list, "_default_fetch", lambda u: called.append(u) or published)

    outcome = Verifier.verify(
        cred, trusted_root=[signer.did], allow_did_resolution=False, replay_store=False
    )
    assert outcome[0] is False and outcome.reason == "status_unavailable"
    assert not called
    assert Verifier.verify(
        cred,
        trusted_root=[signer.did],
        allow_did_resolution=False,
        check_status=False,
        replay_store=False,
    )[0]
    # A fetcher the caller hands over is the caller's choice and is used.
    assert Verifier.verify(
        cred,
        trusted_root=[signer.did],
        allow_did_resolution=False,
        status_fetch=lambda u: published,
        replay_store=False,
    )[0]
    pinned = {"keys": {signer.did: signer.get_public_key_multikey()}}
    offline = {"didResolution": False}
    refused = check_own_call(pinned, cred, network=offline, checks={"revocation": True})
    assert refused.reason == "revocation status unavailable"
    assert check_own_call(pinned, cred, network=offline, checks={"revocation": False}).allowed
    assert not called


def test_fleet_exposes_status_and_roots_and_a_guard_checks_status():
    import inspect

    from vouch.identity import fleet

    assert {"check_status", "trusted_root", "replay_store"} <= set(
        inspect.signature(fleet.verify_delegated_chain).parameters
    )
    signer = _did_key_signer()
    cred, _url, _published = _status_credential(signer)
    offline = {"didResolution": False}
    issuers = {"issuers": [signer.did]}
    assert (
        check_own_call(issuers, cred, network=offline, checks={"revocation": True}).allowed is False
    )
    assert (
        check_own_call(issuers, cred, network=offline, checks={"revocation": False}).allowed is True
    )


# ---------------------------------------------------------------------------
# The saved roots file
# ---------------------------------------------------------------------------


def test_a_personal_policy_owned_by_someone_else_is_not_used(_home, monkeypatch):
    from vouch.exceptions import PolicyError
    from vouch.policy import load_policy
    from vouch.policy._edit import change_root

    path = change_root("yourcompany.com", add=True).path
    assert load_policy(path, env={}).trust.roots == ("did:web:yourcompany.com",)
    if os.name == "posix":
        real_uid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: real_uid + 1)
        with pytest.raises(PolicyError, match="can be changed by other users"):
            load_policy(path, env={})


def test_vouch_trust_never_rewrites_a_personal_policy_that_does_not_load(_home, capsys):
    from vouch import cli
    from vouch.policy._edit import change_root

    change_root("yourcompany.com", add=True)
    path = _home / ".vouch" / "policy.json"
    if os.name != "posix":
        pytest.skip("POSIX permissions")
    os.chmod(path, 0o666)
    before = path.read_text()
    assert cli.main(["trust", "partner.example"]) == 1
    assert "can be changed by other users" in capsys.readouterr().err
    assert path.read_text() == before


# ---------------------------------------------------------------------------
# Async verification: its own worker threads, its clock
# ---------------------------------------------------------------------------


def test_averify_fetches_on_its_own_worker_threads(fetches):
    seen, docs = fetches
    sk, raw, priv = _keypair()
    did = "did:web:cached.example"
    docs[did] = _web_doc(did, raw)
    signer = Signer(private_key=priv, did=did)
    threads = []

    real = did_web.resolve_did_web_sync

    def spy(d, timeout=10.0, verify_ssl=True):
        threads.append(threading.current_thread().name)
        return real(d, timeout=timeout)

    did_web.resolve_did_web_sync = spy
    try:

        async def run():
            first = (await Verifier.averify(signer.sign(intent=INTENT)))[0]
            second = (await Verifier.averify(signer.sign(intent=INTENT)))[0]
            return first, second

        first, second = asyncio.run(run())
    finally:
        did_web.resolve_did_web_sync = real
    assert first is True and second is True
    assert threads and all(name.startswith("vouch-averify") for name in threads)


def test_async_replay_marks_at_the_verifiers_now():
    signer = _did_key_signer()
    then = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    cred = signer.sign(intent=INTENT, valid_from=then, valid_seconds=300)

    async def run():
        v = Verifier(
            allow_did_resolution=False, trusted_root={signer.did: signer.get_public_key_jwk()}
        )
        at = then + timedelta(minutes=1)
        return (
            (await v.acheck_vouch_credential(cred, now=at))[0],
            (await v.acheck_vouch_credential(cred, now=at)).reason,
        )

    first, second = asyncio.run(run())
    assert first is True
    assert second == "this credential was already used"


# ---------------------------------------------------------------------------
# a2a cards, and post-quantum key errors that never escape
# ---------------------------------------------------------------------------


def _card_guard(*dids):
    from _guard_kit import guard

    return guard(
        {"issuers": list(dids)},
        rules=[
            {
                "did": "*",
                "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}],
            }
        ],
        target=None,
    )


def test_an_a2a_card_edited_after_signing_is_refused():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    signer = _did_key_signer()
    card = sign_agent_card(
        signer, {"name": "a", "url": "https://agent-a.example/a2a", "skills": ["read"]}
    )
    guard = _card_guard(signer.did)
    assert check_agent_card(guard, card).allowed is True
    edited = dict(card, skills=["read", "transfer_funds"])
    refused = check_agent_card(guard, edited)
    assert refused.allowed is False and refused.reason == "credential does not match request"


def test_a_missing_mldsa_key_is_a_refusal_in_every_helper(tmp_path):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    from vouch.identity import fleet
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations import mlflow as model_signing
    from vouch.integrations.a2a import sign_agent_card

    signer = _did_key_pq_signer()
    key = signer.get_public_key_multikey()
    dual = signer.sign_post_quantum(INTENT)
    assert check_own_call({"keys": {signer.did: key}}, dual).allowed is False
    assert fleet.verify_delegated_chain([dual], trusted_root={signer.did: key}).ok is False
    card = sign_agent_card(signer, {"name": "a", "url": "https://a.example"}, post_quantum=True)
    refused = check_agent_card(_card_guard(signer.did), card)
    assert refused.allowed is False and refused.passport is None
    path = tmp_path / "model.bin"
    path.write_bytes(b"weights")
    cred = model_signing.sign_model(signer, str(path), post_quantum=True)
    assert model_signing.verify_model(str(path), cred, public_key=key) == (False, None)


# ---------------------------------------------------------------------------
# D29: a present null is malformed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", ["expires", "created"])
def test_a_null_proof_time_is_refused(field):
    signer = _did_key_signer()
    body = signer.sign(intent=INTENT)
    body = {k: v for k, v in body.items() if k != "proof"}
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": "2026-11-29T00:00:00Z",
        "verificationMethod": signer.did + "#key-1",
        "proofPurpose": "assertionMethod",
    }
    proof[field] = None
    proof["proofValue"] = "z" + multikey._b58encode(
        signer._raw_priv.sign(data_integrity.hash_data(body, proof))
    )
    body["proof"] = proof
    assert Verifier.verify(body)[0] is False


@pytest.mark.parametrize("value", [None, {}, "", 0, False])
def test_a_present_delegation_chain_that_is_not_a_list_is_malformed(value):
    signer = _did_key_signer()
    body = signer.sign(intent=INTENT)
    body["credentialSubject"]["delegationChain"] = value
    body = _resign(signer, body)
    outcome = Verifier.verify(body, trusted_root=[signer.did])
    assert outcome[0] is False and outcome.reason == "malformed_delegation"
    assert verify_delegation_chain(body, trusted_root=[signer.did]) == "malformed_delegation"


def test_a_null_parent_proof_value_is_malformed():
    root, agent = _did_key_signer(), _did_key_signer()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = json.loads(json.dumps(agent.sign(intent=INTENT, parent_credential=grant)))
    leaf["credentialSubject"]["delegationChain"][0]["parentProofValue"] = None
    leaf = _resign(agent, leaf)
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) == "malformed_delegation"


# ---------------------------------------------------------------------------
# D32 grant proof rules, D37 reason codes
# ---------------------------------------------------------------------------


def _grant_with_proof(root, agent, mutate):
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    mutate(grant)
    return agent.sign(intent=INTENT, delegation_chain=[_link(grant, agent.did)])


def _link(grant, subject):
    from vouch.signer import _parent_proof_binding_value

    return {
        "issuer": grant["issuer"] if isinstance(grant["issuer"], str) else "x",
        "subject": subject,
        "intent": INTENT,
        "validFrom": grant.get("validFrom"),
        "validUntil": grant.get("validUntil"),
        "parentProofValue": _parent_proof_binding_value(grant)[:64],
        "parentCredential": grant,
    }


@pytest.mark.parametrize(
    "mutate",
    [
        lambda g: g["proof"].update(expires="2000-01-01T00:00:00Z"),
        lambda g: g["proof"].update(created="yesterday"),
        lambda g: g["proof"].update(cryptosuite="eddsa-rdfc-2022"),
        lambda g: g["proof"].pop("proofValue"),
        lambda g: g.update(proof=[g["proof"]]),
        lambda g: g.update(proof=[g["proof"], copy.deepcopy(g["proof"])]),
        lambda g: g.update(proof=[g["proof"], "junk"]),
    ],
)
def test_grant_proofs_follow_the_top_level_rules(mutate):
    root, agent = _did_key_signer(), _did_key_signer()
    leaf = _grant_with_proof(root, agent, mutate)
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) == "delegation_signature_invalid"


def test_a_grant_issuer_that_is_an_array_is_refused():
    root, agent = _did_key_signer(), _did_key_signer()
    leaf = _grant_with_proof(root, agent, lambda g: g.update(issuer=[root.did]))
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) != None  # noqa: E711


def test_a_delegatee_that_is_not_a_did_string_makes_the_grant_malformed():
    root, agent = _did_key_signer(), _did_key_signer()
    with pytest.raises(ValueError):
        root.sign(intent=dict(INTENT, delegatee=[agent.did]), valid_seconds=3600)
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    grant["credentialSubject"]["intent"]["delegatee"] = [agent.did]
    grant = _resign(root, grant)
    leaf = agent.sign(intent=INTENT, delegation_chain=[_link(grant, agent.did)])
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) == "malformed_delegation"


def test_a_valid_composite_grant_is_refused_even_when_its_mldsa_key_is_known():
    pytest.importorskip("pqcrypto.sign.ml_dsa_44")
    from vouch.crypto import data_integrity_hybrid as H

    root, agent = _did_key_signer(), _did_key_signer()
    ml_pub, ml_sec = H.generate_mldsa_keypair()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    body = {k: v for k, v in grant.items() if k != "proof"}
    from _composite import build_composite_proof

    body["proof"] = build_composite_proof(
        body,
        ed25519_private_key=root._raw_priv,
        mldsa_secret_key=ml_sec,
        verification_method=root.did + "#key-1",
    )
    leaf = agent.sign(intent=INTENT, delegation_chain=[_link(body, agent.did)])
    with_key = verify_delegation_chain(
        leaf, trusted_root=[root.did], mldsa_key_resolver=lambda d: ml_pub
    )
    # The post-quantum profile is the proof set only.
    assert with_key == "delegation_signature_invalid"
    assert verify_delegation_chain(leaf, trusted_root=[root.did]) == "delegation_signature_invalid"


# ---------------------------------------------------------------------------
# Replay protection on by default (D3, D36)
# ---------------------------------------------------------------------------


def test_replay_protection_is_on_by_default_for_every_verifier():
    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    pinned = {signer.did: signer.get_public_key_jwk()}
    assert vouch.verify(cred, trusted_root=[signer.did])[0] is True
    assert (
        vouch.verify(cred, trusted_root=[signer.did]).reason == "this credential was already used"
    )
    assert (
        Verifier.verify(cred, trusted_root=[signer.did]).reason
        == "this credential was already used"
    )  # one process store
    verifier = Verifier(trusted_root=pinned)
    other = signer.sign(intent=INTENT)
    assert verifier.check_vouch_credential(other)[0] is True
    assert verifier.check_vouch_credential(other).reason == "this credential was already used"
    # Each Verifier object keeps its own store.
    assert Verifier(trusted_root=pinned).check_vouch_credential(other)[0] is True
    # Turned off explicitly, nothing is remembered.
    third = signer.sign(intent=INTENT)
    assert Verifier.verify(third, trusted_root=[signer.did], replay_store=False)[0] is True
    assert Verifier.verify(third, trusted_root=[signer.did], replay_store=False)[0] is True


def test_long_lived_credentials_are_shown_many_times():
    signer = _did_key_signer()
    badge = signer.sign(intent=INTENT, valid_seconds=24 * 3600)
    for _ in range(3):
        assert vouch.verify(badge, trusted_root=[signer.did])[0] is True
    short = signer.sign(intent=INTENT, valid_seconds=600)
    assert Verifier.verify(short, trusted_root=[signer.did], max_replay_window=300)[0] is True
    assert Verifier.verify(short, trusted_root=[signer.did], max_replay_window=300)[0] is True
    # By default (12 hours) a 10-minute credential is single use.
    assert Verifier.verify(short, trusted_root=[signer.did])[0] is True
    assert (
        Verifier.verify(short, trusted_root=[signer.did]).reason
        == "this credential was already used"
    )


def test_a_replay_store_without_a_synchronous_check_refuses():
    class AsyncOnly:
        async def check_and_mark(self, key, expires_at, now=None):
            return True

    signer = _did_key_signer()
    cred = signer.sign(intent=INTENT)
    outcome = Verifier.verify(cred, trusted_root=[signer.did], replay_store=AsyncOnly())
    assert outcome[0] is False and "synchronous" in outcome.reason


# ---------------------------------------------------------------------------
# The one-line verify passes the skew and the ML-DSA resolver through
# ---------------------------------------------------------------------------


def test_the_one_line_verify_passes_skew_through():
    signer = _did_key_signer()
    cred = signer.sign(
        intent=INTENT,
        valid_from=datetime.now(timezone.utc) - timedelta(seconds=400),
        valid_seconds=300,
    )
    assert vouch.verify(cred, trusted_root=[signer.did])[0] is False
    assert vouch.verify(cred, trusted_root=[signer.did], clock_skew_seconds=120)[0] is True


# ---------------------------------------------------------------------------
# Hasura with an async Redis client
# ---------------------------------------------------------------------------


class _AsyncRedis:
    def __init__(self):
        self.keys = set()

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.keys:
            return None
        self.keys.add(key)
        return True

    async def get(self, key):
        return None


def test_a_guard_refuses_an_asynchronous_store_answer_rather_than_read_it():
    from _guard_kit import guard

    class AsyncStore:
        def check_and_mark_sync(self, *a, **k):
            async def answer():
                return True

            return answer()

    signer = _did_key_signer()
    g = guard({"allowAnyIssuer": True}, store=AsyncStore(), target=None)
    from _guard_kit import own_call

    cred = signer.sign(intent=INTENT)
    decision = g.check(cred, own_call(cred))
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "replay store unavailable",
    )


def test_hasura_remembers_credentials_without_a_store_of_its_own():
    from _guard_kit import guard

    from vouch.guard.hasura import HasuraWebhook

    signer = _did_key_signer()
    intent = {
        "action": "hasura.request",
        "target": INTENT["target"],
        "resource": "https://api.example/graphql",
    }
    headers = {"Vouch-Credential": json.dumps(signer.sign(intent=intent))}
    hook = HasuraWebhook(
        guard({"allowAnyIssuer": True}, target=INTENT["target"]), resource=intent["resource"]
    )
    assert hook.authenticate(headers)[0] is True
    assert hook.authenticate(headers) == (False, {"error": "credential already used"})


# ---------------------------------------------------------------------------
# The Signer signs status lists
# ---------------------------------------------------------------------------


def test_the_signer_signs_a_status_list_that_verifiers_accept():
    from vouch.status.list import StatusList, build_status_list_entry, check_credential_status

    signer = _did_key_signer()
    url = "https://status.example/1"
    lst = StatusList(status_list_id=url)
    lst.revoke(7)
    published = signer.sign_status_list(
        lst, valid_from=datetime.now(timezone.utc) - timedelta(minutes=1)
    )
    assert published["issuer"] == signer.did
    revoked = signer.sign(
        intent=INTENT,
        credential_status=build_status_list_entry(status_list_credential=url, status_list_index=7),
    )
    assert check_credential_status(revoked, fetch=lambda u: published).reason == "revoked"
    assert (
        Verifier.verify(revoked, trusted_root=[signer.did], status_fetch=lambda u: published).reason
        == "revoked"
    )


def test_a_did_key_must_start_exactly_with_did_key():
    from vouch.verifier import _resolve_did_key

    signer = _did_key_signer()
    assert _resolve_did_key(signer.did) is not None
    for odd in (" " + signer.did, "x" + signer.did, signer.did.upper(), "did:key:" + " z6Mk"):
        assert _resolve_did_key(odd) is None
