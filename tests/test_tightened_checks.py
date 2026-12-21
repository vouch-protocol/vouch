"""
The checks tightened in this release, through the public Python API: the
fields every credential must carry, delegation chains that loop back, spend
caps, required suites on the credential and on its status lists, an empty
list of trusted roots, session-voucher quorums and proof times, and the
secret-bearing calls of the native extension.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import vouch
from vouch import _core
from vouch.credential import (
    VOUCH_CONTEXT_V1,
    build_session_voucher,
    build_vouch_credential,
    sign_session_voucher,
)
from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch.delegation.grants import chain_links
from vouch.did import web as did_web
from vouch.heartbeat.voucher import verify_session_voucher
from vouch.status import list as status_list_module
from vouch.status.authority import FreshnessRule, evaluate_authority_freshness
from vouch.status.list import StatusList, build_status_list_entry

INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}
STATUS_URL = "https://root.example/status/1"
MLDSA44 = data_integrity_hybrid.CRYPTOSUITE_MLDSA44
SLHDSA128 = "slhdsa128-jcs-2024"


def _signer(**pq) -> vouch.Signer:
    k = vouch.generate_identity()
    return vouch.Signer(private_key=k.private_key_jwk, did=k.did, **pq)


def _proofs(cred):
    proof = cred["proof"]
    return proof if isinstance(proof, list) else [proof]


# ---------------------------------------------------------------------------
# Required credential fields
# ---------------------------------------------------------------------------


def test_every_shipped_signer_writes_the_required_fields():
    """The Signer (whose issuance runs in the shared core the TypeScript and
    Go signers call too) writes every REQUIRED field on an action, a grant
    and a post-quantum credential, and each one verifies."""
    root = _signer()
    agent = _signer()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did))
    action = agent.sign(intent=INTENT, parent_credential=grant)
    k = vouch.generate_identity(post_quantum=True)
    hybrid = vouch.Signer.from_keypair(k).sign_hybrid(INTENT)
    for cred in (grant, action, hybrid):
        assert VOUCH_CONTEXT_V1 in cred["@context"]
        assert cred["credentialSubject"]["id"].startswith("did:")
        intent = cred["credentialSubject"]["intent"]
        assert intent["action"] and intent["target"]
        for proof in _proofs(cred):
            assert proof["created"]
    assert vouch.verify(action, trusted_roots=[root.did], replay_store=False).valid
    assert vouch.verify(
        hybrid,
        trusted_roots=[k.did],
        mldsa44_public_key=k.mldsa44_keypair()[0],
        replay_store=False,
    ).valid


# ---------------------------------------------------------------------------
# Delegation chains
# ---------------------------------------------------------------------------


def test_a_chain_that_comes_back_to_a_signer_is_refused():
    root, a, b = _signer(), _signer(), _signer()
    g1 = root.sign(intent=dict(INTENT, delegatee=a.did))
    g2 = a.sign(intent=dict(INTENT, delegatee=b.did), parent_credential=g1)
    # The signer refuses to hand the grant back to a, so b builds it by hand.
    with pytest.raises(ValueError, match="delegation_cycle"):
        b.sign(intent=dict(INTENT, delegatee=a.did), parent_credential=[g1, g2])
    g3 = build_vouch_credential(
        issuer_did=b.did,
        intent=dict(INTENT, delegatee=a.did),
        parent_grant_digest=vouch.grant_digest(g2),
        valid_from=datetime.strptime(g2["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        ),
        valid_seconds=60,
    )
    g3["proof"] = data_integrity.build_proof(
        g3, private_key=b._raw_priv, verification_method=b.verification_method_id()
    )
    # The signer refuses to sign under a parent chain that already loops, so
    # the looped leaf is built by hand for the verifier.
    with pytest.raises(ValueError, match="delegation_cycle"):
        a.sign(intent=INTENT, parent_credential=[g1, g2, g3])
    leaf = _hand_signed(a, INTENT, _raw_links([g1, g2, g3], INTENT), g3)
    outcome = vouch.verify(leaf, trusted_roots=[root.did], replay_store=False)
    assert outcome.valid is False
    assert outcome.reason == "delegation_cycle"
    # The same delegate without the loop verifies.
    straight = b.sign(intent=INTENT, parent_credential=[g1, g2])
    assert vouch.verify(straight, trusted_roots=[root.did], replay_store=False).valid


def _hand_signed(signer: vouch.Signer, intent, links, parent):
    """A credential by ``signer`` carrying ``links`` as its delegation chain,
    built and signed without the Signer's own checks."""
    # The builder refuses a looping chain or a grant to its own issuer, so the
    # credential is built plain and the chain and intent are put in after.
    cred = build_vouch_credential(
        issuer_did=signer.did,
        intent={key: value for key, value in intent.items() if key != "delegatee"},
        valid_from=datetime.strptime(parent["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        ),
        valid_seconds=60,
    )
    cred["credentialSubject"]["intent"] = dict(intent)
    cred["credentialSubject"]["delegationChain"] = links
    cred["proof"] = data_integrity.build_proof(
        cred, private_key=signer._raw_priv, verification_method=signer.verification_method_id()
    )
    return cred


def _raw_links(grants, intent):
    """Delegation links for ``grants``, made by hand so a looping chain can be
    built for a verifier to refuse."""
    return [
        {
            "issuer": g["issuer"],
            "subject": g["credentialSubject"]["intent"]["delegatee"],
            "intent": dict(intent),
            "validFrom": g["validFrom"],
            "validUntil": g["validUntil"],
            "parentCredential": g,
            "parentProofValue": g["proof"]["proofValue"],
        }
        for g in grants
    ]


def _hand_grant(signer: vouch.Signer, intent, parent=None):
    """A grant by ``signer``, named to its parent by digest, built and signed
    without the Signer's own checks."""
    stand_in = dict(intent, delegatee="did:web:stand-in.example")
    cred = build_vouch_credential(
        issuer_did=signer.did,
        intent=stand_in,
        parent_grant_digest=vouch.grant_digest(parent) if parent is not None else None,
        valid_from=None
        if parent is None
        else datetime.strptime(parent["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        ),
        valid_seconds=60,
    )
    # The delegatee is set after building, so the builder's own refusals
    # do not stop the test from making the credential it needs.
    cred["credentialSubject"]["intent"] = dict(intent)
    cred["proof"] = data_integrity.build_proof(
        cred, private_key=signer._raw_priv, verification_method=signer.verification_method_id()
    )
    return cred


def test_a_grant_to_its_own_issuer_is_refused_when_verified():
    a = _signer()
    grant = _hand_grant(a, dict(INTENT, delegatee=a.did))
    for as_grant in (True, False):
        outcome = vouch.verify(grant, trusted_roots=[a.did], as_grant=as_grant, replay_store=False)
        assert outcome.valid is False
        assert outcome.reason == "delegation_cycle"


def test_a_grant_to_its_own_issuer_is_refused_when_signed():
    a = _signer()
    with pytest.raises(ValueError, match="delegation_cycle"):
        a.sign(intent=dict(INTENT, delegatee=a.did))
    with pytest.raises(ValueError, match="delegation_cycle"):
        build_vouch_credential(issuer_did=a.did, intent=dict(INTENT, delegatee=a.did))


def test_a_grant_back_to_the_root_at_the_end_of_an_embedded_chain_is_refused():
    root, a = _signer(), _signer()
    g1 = root.sign(intent=dict(INTENT, delegatee=a.did))
    back = dict(INTENT, delegatee=root.did)
    g2 = _hand_signed(a, back, chain_links([g1], back), g1)
    outcome = vouch.verify(g2, trusted_roots=[root.did], as_grant=True, replay_store=False)
    assert outcome.valid is False
    assert outcome.reason == "delegation_cycle"


def test_a_loop_already_in_the_parent_chain_is_refused_at_signing():
    root, a, b, c = _signer(), _signer(), _signer(), _signer()
    g1 = root.sign(intent=dict(INTENT, delegatee=a.did))
    g2 = a.sign(intent=dict(INTENT, delegatee=b.did), parent_credential=g1)
    g3 = _hand_grant(b, dict(INTENT, delegatee=a.did), g2)
    for intent in (INTENT, dict(INTENT, delegatee=c.did)):
        with pytest.raises(ValueError, match="delegation_cycle"):
            a.sign(intent=intent, parent_credential=[g1, g2, g3])
    with pytest.raises(ValueError, match="delegation_cycle"):
        vouch.grant_chain([g1, g2], g3)
    # A loop handed over as the delegation chain itself is refused too.
    with pytest.raises(ValueError, match="delegation_cycle"):
        a.sign(intent=INTENT, delegation_chain=chain_links([g1, g2, g3], INTENT))


# ---------------------------------------------------------------------------
# Spend caps
# ---------------------------------------------------------------------------


def _resigned(signer: vouch.Signer, cred, **intent):
    """``cred`` with its intent changed and signed again by ``signer`` (the
    Signer itself refuses to sign outside its grant)."""
    body = json.loads(json.dumps(cred))
    body.pop("proof")
    body["credentialSubject"]["intent"].update(intent)
    body["proof"] = data_integrity.build_proof(
        body, signer._raw_priv, signer.verification_method_id()
    )
    return body


@pytest.mark.parametrize("amount", [-5, -0.5, 2**53 + 1])
def test_a_spend_outside_the_cap_is_refused(amount):
    root, agent = _signer(), _signer()
    cap = 2**53
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did, policy={"maxSpend": cap}))
    within = agent.sign(intent=dict(INTENT, amount=cap), parent_credential=grant)
    assert vouch.verify(within, trusted_roots=[root.did], replay_store=False).valid
    outside = _resigned(agent, within, amount=amount)
    outcome = vouch.verify(outside, trusted_roots=[root.did], replay_store=False)
    assert outcome.valid is False
    assert outcome.reason == "scope_exceeds_parent:policy"


# ---------------------------------------------------------------------------
# Required suites: the credential itself and its status lists
# ---------------------------------------------------------------------------


def test_require_suites_applies_to_the_credential_itself():
    signer = _signer()
    cred = signer.sign(intent=INTENT)
    outcome = vouch.verify(
        cred,
        trusted_roots=[signer.did],
        require_suites=["eddsa-jcs-2022", SLHDSA128],
        replay_store=False,
    )
    assert outcome.valid is False
    assert vouch.verify(cred, trusted_roots=[signer.did], replay_store=False).valid


def test_a_status_list_must_carry_every_required_suite_slh_dsa_included():
    k = vouch.generate_identity(post_quantum=True)
    slh = data_integrity_hybrid.generate_slhdsa128_keypair()
    signer = vouch.Signer(
        private_key=k.private_key_jwk,
        did=k.did,
        mldsa44_keypair=k.mldsa44_keypair(),
        slhdsa128_keypair=slh,
    )
    lst = StatusList(status_list_id=STATUS_URL)
    idx = lst.allocate_index()
    cred = signer.sign_hybrid(
        INTENT,
        suites=[MLDSA44, SLHDSA128],
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx
        ),
    )
    unsigned = status_list_module.build_status_list_credential(
        issuer_did=signer.did, status_list=lst
    )
    ml_only = signer.attach_hybrid_proof(unsigned, suites=[MLDSA44])
    both = signer.attach_hybrid_proof(unsigned, suites=[MLDSA44, SLHDSA128])

    def run(listed):
        return vouch.verify(
            cred,
            trusted_roots=[signer.did],
            mldsa44_public_key=k.mldsa44_keypair()[0],
            slhdsa128_public_key=slh[0],
            require_suites=["eddsa-jcs-2022", SLHDSA128],
            status_fetch=lambda url: listed,
            replay_store=False,
        )

    refused = run(ml_only)
    assert refused.valid is False and refused.reason == "status_unavailable"
    assert run(both).valid


def _slh_listed():
    """A credential with a status entry, and its list signed with Ed25519 and
    SLH-DSA, plus a copy whose SLH-DSA proof value is altered."""
    slh = data_integrity_hybrid.generate_slhdsa128_keypair()
    k = vouch.generate_identity()
    signer = vouch.Signer(private_key=k.private_key_jwk, did=k.did, slhdsa128_keypair=slh)
    lst = StatusList(status_list_id=STATUS_URL)
    idx = lst.allocate_index()
    cred = signer.sign_hybrid(
        INTENT,
        suites=[SLHDSA128],
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx
        ),
    )
    unsigned = status_list_module.build_status_list_credential(
        issuer_did=signer.did, status_list=lst
    )
    good = signer.attach_hybrid_proof(unsigned, suites=[SLHDSA128])
    bad = json.loads(json.dumps(good))
    slh_proof = next(p for p in bad["proof"] if p["cryptosuite"] == SLHDSA128)
    value = slh_proof["proofValue"]
    slh_proof["proofValue"] = value[:-4] + ("AAAA" if value[-4:] != "AAAA" else "BBBB")
    ed_only = signer.sign_status_list(lst, post_quantum=False)
    return signer, slh, cred, good, bad, ed_only


def _slh_resolver(signer, slh):
    slh_key = multikey.encode_slhdsa128_public(slh[0])

    def resolve(issuer, vm):
        if issuer == signer.did and not vm.endswith(signer.did[len("did:key:") :]):
            return slh_key
        return status_list_module.default_key_resolver(issuer, vm)

    return resolve


def test_a_standalone_status_check_verifies_the_slh_dsa_proof_on_a_list():
    signer, slh, cred, good, bad, _ = _slh_listed()
    resolve = _slh_resolver(signer, slh)

    assert status_list_module.verify_status_list_signature(good, resolve) is True
    assert status_list_module.verify_status_list_signature(bad, resolve) is False

    def status(listed):
        return status_list_module.check_credential_status(
            cred, fetch=lambda url: listed, key_resolver=resolve
        )

    assert status(good).ok is True
    refused = status(bad)
    assert refused.ok is False
    assert refused.reason == status_list_module.STATUS_UNAVAILABLE


def test_the_verifier_cache_check_reads_an_slh_dsa_list_proof_with_its_own_key():
    from vouch.verifier import _KeySource, _status_list_passes

    signer, slh, _, good, bad, _ = _slh_listed()
    source = _KeySource(slhdsa128_key_resolver=lambda did: slh[0])
    now = datetime.now(timezone.utc)
    assert _status_list_passes(good, source, [signer.did], now, 30) is True
    assert _status_list_passes(bad, source, [signer.did], now, 30) is False


def test_a_standalone_status_check_can_require_post_quantum_list_proofs():
    signer, slh, cred, good, _, ed_only = _slh_listed()
    resolve = _slh_resolver(signer, slh)

    def status(listed):
        return status_list_module.check_credential_status(
            cred, fetch=lambda url: listed, key_resolver=resolve, require_post_quantum=True
        )

    assert status(ed_only).ok is False
    assert status(good).ok is True


def test_a_standalone_status_check_can_require_the_slh_dsa_suite():
    signer, slh, cred, good, _, ed_only = _slh_listed()
    resolve = _slh_resolver(signer, slh)

    def status(listed):
        return status_list_module.check_credential_status(
            cred,
            fetch=lambda url: listed,
            key_resolver=resolve,
            require_suites=["eddsa-jcs-2022", SLHDSA128],
        )

    assert status(good).ok is True
    assert status(ed_only).ok is False


def _published_pq_root(monkeypatch):
    """A did:web root publishing Ed25519 and ML-DSA-44 keys, the leaf of an
    agent it granted, and the root's status list."""
    k = vouch.generate_identity(domain="root.example", post_quantum=True)
    root = vouch.Signer(
        private_key=k.private_key_jwk, did=k.did, mldsa44_keypair=k.mldsa44_keypair()
    )
    agent = _signer()
    did = root.did
    document = {
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": root.get_public_key_multikey(),
            },
            {
                "id": f"{did}#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa44_public(k.mldsa44_keypair()[0]),
            },
        ],
        "assertionMethod": [f"{did}#key-1", f"{did}#key-2"],
    }
    monkeypatch.setattr(
        did_web, "resolve_did_web_sync", lambda *a, **kw: did_web.DIDDocument.from_json(document)
    )
    lst = StatusList(status_list_id=STATUS_URL)
    idx = lst.allocate_index()
    grant = root.sign_hybrid(
        dict(INTENT, delegatee=agent.did),
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx
        ),
    )
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    return root, leaf, lst


def test_a_grant_issuers_published_post_quantum_key_is_required_on_its_lists(monkeypatch):
    root, leaf, lst = _published_pq_root(monkeypatch)

    def run(listed):
        return vouch.verify(
            leaf, trusted_roots=[root.did], status_fetch=lambda url: listed, replay_store=False
        )

    assert run(root.sign_status_list(lst, post_quantum=True)).valid
    classical = run(root.sign_status_list(lst, post_quantum=False))
    assert classical.valid is False
    assert classical.reason == "delegation_status_unavailable"


def _pinned_run(root, leaf):
    # The root's Ed25519 key is pinned; its DID document is still read for
    # the status check.
    roots = {root.did: root.get_public_key_multikey()}

    def run(listed):
        return vouch.verify(
            leaf, trusted_roots=roots, status_fetch=lambda url: listed, replay_store=False
        )

    return run


def test_a_pinned_grant_issuers_published_post_quantum_key_is_required_on_its_lists(
    monkeypatch,
):
    root, leaf, lst = _published_pq_root(monkeypatch)
    classical = _pinned_run(root, leaf)(root.sign_status_list(lst, post_quantum=False))
    assert classical.valid is False
    assert classical.reason == "delegation_status_unavailable"


def test_a_pinned_grant_issuers_post_quantum_list_is_accepted(monkeypatch):
    root, leaf, lst = _published_pq_root(monkeypatch)
    assert _pinned_run(root, leaf)(root.sign_status_list(lst, post_quantum=True)).valid


# ---------------------------------------------------------------------------
# An empty list of trusted roots
# ---------------------------------------------------------------------------


def test_an_empty_trusted_root_list_trusts_no_starting_point():
    signer = _signer()
    cred = signer.sign(intent=INTENT)
    key = signer.get_public_key_jwk()
    assert vouch.verify(cred, key, replay_store=False).valid
    outcome = vouch.verify(cred, key, trusted_roots=[], replay_store=False)
    assert outcome.valid is False
    assert outcome.reason == "delegation_chain_required"


def test_a_verifier_built_with_an_empty_trusted_root_map_trusts_no_starting_point():
    signer = _signer()
    cred = signer.sign(intent=INTENT)

    def check(verifier: vouch.Verifier):
        return verifier.check_vouch_credential(
            cred, replay_store=False, require_pinned_did_key=False
        )

    assert check(vouch.Verifier()).valid
    outcome = check(vouch.Verifier(trusted_roots={}))
    assert outcome.valid is False
    assert outcome.reason == "delegation_chain_required"


@pytest.mark.parametrize("bad", ["z6MkNotAJwk", "{not json", '{"kty": "nope"}'])
def test_a_trusted_root_map_with_an_unreadable_key_is_refused_when_built(bad):
    signer = _signer()
    with pytest.raises(ValueError):
        vouch.Verifier(trusted_roots={signer.did: bad})
    # A good map with the same root still builds and trusts that root.
    good = vouch.Verifier(trusted_roots={signer.did: signer.get_public_key_jwk()})
    cred = signer.sign(intent=INTENT)
    assert good.check_vouch_credential(cred, replay_store=False).valid


# ---------------------------------------------------------------------------
# Session vouchers
# ---------------------------------------------------------------------------

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
AT = T0 + timedelta(seconds=5)


def _voucher(subject, issuers):
    return build_session_voucher(
        subject_did=subject,
        validator_dids=list(issuers),
        decay_lambda=0.0,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=T0,
    )


def test_a_quorum_larger_than_the_named_validators_is_refused():
    from vouch.guard._freshness import REASON_NO_SESSION, _session_refusal

    agent, a, b = _signer(), _signer(), _signer()
    v = sign_session_voucher(_voucher(agent.did, [a.did, b.did]), a, co_sign=True)
    v = sign_session_voucher(v, b, co_sign=True)
    keys = {a.did: a.did, b.did: b.did}
    tier = SimpleNamespace(require_session=True, trust_threshold=0.5)

    def refusal(quorum):
        return _session_refusal(
            tier=tier,
            voucher=v,
            issuer=agent.did,
            issuer_key=None,
            validator_keys=keys,
            quorum=quorum,
            now=AT,
            clock_skew=30,
            revoked_list=None,
        )

    assert refusal(2) is None
    refused = refusal(3)
    assert refused is not None and refused[0] == REASON_NO_SESSION


def _did_key():
    priv = Ed25519PrivateKey.generate()
    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, "did:key:" + multikey.encode_ed25519_public(raw)


def _signed_with_proof_fields(unsigned, priv, did, **fields):
    proof = data_integrity.build_proof(unsigned, priv, f"{did}#key-1", created=T0)
    proof.pop("proofValue")
    proof.update(fields)
    signature = priv.sign(data_integrity.hash_data(unsigned, proof))
    proof["proofValue"] = "z" + data_integrity._b58encode(signature)
    return dict(unsigned, proof=proof)


def test_a_voucher_proof_past_its_expiry_or_with_unreadable_times_is_refused():
    priv, validator = _did_key()
    agent = _signer()
    unsigned = _voucher(agent.did, [validator])
    fresh = _signed_with_proof_fields(unsigned, priv, validator, expires="2026-12-02T06:01:00Z")
    assert verify_session_voucher(fresh, validator, at_time=AT, clock_skew_seconds=0)[0]
    expired = _signed_with_proof_fields(unsigned, priv, validator, expires="2026-12-02T06:00:01Z")
    assert verify_session_voucher(expired, validator, at_time=AT, clock_skew_seconds=0)[0] is False
    unreadable = _signed_with_proof_fields(unsigned, priv, validator, created="yesterday")
    assert verify_session_voucher(unreadable, validator, at_time=AT)[0] is False


# ---------------------------------------------------------------------------
# Repeated JSON keys and the authority freshness reader
# ---------------------------------------------------------------------------


def test_credential_text_with_a_repeated_key_is_refused():
    signer = _signer()
    text = json.dumps(signer.sign(intent=INTENT))
    doubled = text.replace('"action": "read"', '"action": "write", "action": "read"', 1)
    assert doubled != text
    assert vouch.verify(text, trusted_roots=[signer.did], replay_store=False).valid
    assert vouch.verify(doubled, trusted_roots=[signer.did], replay_store=False).valid is False


@pytest.mark.parametrize("flag", ["true", 1, None])
def test_the_authority_freshness_reader_refuses_a_flag_that_is_not_a_boolean(flag):
    with pytest.raises(ValueError, match="must be true or false"):
        evaluate_authority_freshness(
            tier="critical",
            voucher_epoch=1,
            last_seen_epoch=5,
            policy={"critical": FreshnessRule(enforce_epoch=flag, require_live_cosign=True)},
        )


# ---------------------------------------------------------------------------
# Secret-bearing calls of the native extension
# ---------------------------------------------------------------------------


def test_secret_bearing_calls_return_only_what_they_are_asked_for():
    """The calls that handle key material still work and answer with exactly
    the members they document, no copy of a secret they were not asked for."""
    made = json.loads(_core.slhdsa128_generate())
    assert set(made) == {"publicKey", "secretKey", "publicKeyMultibase"}
    public = json.loads(
        _core.call("slhdsa128_public_key", json.dumps({"secretKey": made["secretKey"]}))
    )
    assert set(public) == {"publicKey", "publicKeyMultibase"}
    assert public["publicKey"] == made["publicKey"]

    generated = json.loads(
        _core.threshold("generate_key", json.dumps({"minSigners": 2, "maxSigners": 3}))
    )
    assert set(generated) == {"shares", "group_public_key"}
    share = generated["shares"][0]
    round1 = json.loads(_core.threshold("commit", json.dumps({"keyShare": share})))
    assert set(round1) == {"nonces", "commitments"}
    assert share["key_package"] not in json.dumps(round1)
    assert base64.b64decode(round1["commitments"])


def test_a_structure_check_refuses_text_that_names_a_member_twice():
    signer = _signer()
    text = json.dumps(signer.sign(intent=INTENT), separators=(",", ":"))
    assert vouch.Verifier.check_structure_only(text).valid
    doubled = text.replace('"action":"read"', '"action":"delete","action":"read"', 1)
    assert doubled != text
    outcome = vouch.Verifier.check_structure_only(doubled)
    assert outcome.valid is False


# ---------------------------------------------------------------------------
# Status list proofs: every proof needs its key, both ML-DSA-44 suite names
# ---------------------------------------------------------------------------


def _ml_listed():
    """A credential with a status entry from a signer holding an ML-DSA-44
    key, its Ed25519-only list, and a resolver that gives the ML-DSA-44 key
    for the signer's second method."""
    k = vouch.generate_identity(post_quantum=True)
    signer = vouch.Signer(
        private_key=k.private_key_jwk, did=k.did, mldsa44_keypair=k.mldsa44_keypair()
    )
    lst = StatusList(status_list_id=STATUS_URL)
    idx = lst.allocate_index()
    cred = signer.sign(
        intent=INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx
        ),
    )
    ed_only = signer.sign_status_list(lst, post_quantum=False)
    pq = signer.sign_status_list(lst, post_quantum=True)
    ml_key = multikey.encode_mldsa44_public(k.mldsa44_keypair()[0])

    def resolve(issuer, vm):
        if issuer == signer.did and vm.endswith("#key-2"):
            return ml_key
        return status_list_module.default_key_resolver(issuer, vm)

    return signer, cred, ed_only, pq, resolve


def _with_extra_proof(lst, **fields):
    """``lst`` with a post-quantum proof added whose fields are ``fields``."""
    out = json.loads(json.dumps(lst))
    proofs = out["proof"] if isinstance(out["proof"], list) else [out["proof"]]
    extra = dict(proofs[0], cryptosuite=MLDSA44, proofValue="z" + "1" * 60)
    extra.update(fields)
    out["proof"] = proofs + [extra]
    return out


def test_a_status_list_proof_whose_key_is_not_listed_is_refused():
    signer, cred, ed_only, _, resolve = _ml_listed()
    forged = _with_extra_proof(ed_only, verificationMethod=f"{signer.did}#not-in-assertion")

    def status(listed):
        return status_list_module.check_credential_status(
            cred, fetch=lambda url: listed, key_resolver=resolve
        )

    assert status(ed_only).ok is True
    refused = status(forged)
    assert refused.ok is False
    assert refused.reason == status_list_module.STATUS_UNAVAILABLE


@pytest.mark.parametrize("suite", [MLDSA44, "mldsa44-jcs-2026"])
def test_a_forged_ml_dsa_list_proof_is_refused_under_either_suite_name(suite):
    signer, cred, ed_only, pq, resolve = _ml_listed()
    forged = _with_extra_proof(ed_only, cryptosuite=suite, verificationMethod=f"{signer.did}#key-2")

    def status(listed):
        return status_list_module.check_credential_status(
            cred, fetch=lambda url: listed, key_resolver=resolve
        )

    assert status(pq).ok is True
    assert status(forged).ok is False


def test_the_verifier_cache_check_applies_the_required_suites():
    from vouch.verifier import _KeySource, _status_list_passes

    signer, slh, _, good, _, ed_only = _slh_listed()
    plain = _KeySource()
    source = _KeySource(slhdsa128_key_resolver=lambda did: slh[0])
    now = datetime.now(timezone.utc)
    assert _status_list_passes(ed_only, plain, [signer.did], now, 30) is True
    assert _status_list_passes(ed_only, plain, [signer.did], now, 30, True) is False
    assert _status_list_passes(ed_only, plain, [signer.did], now, 30, False, [SLHDSA128]) is False
    assert _status_list_passes(good, source, [signer.did], now, 30, False, [SLHDSA128]) is True


def test_a_standalone_status_check_requires_the_post_quantum_keys_a_document_publishes(
    monkeypatch,
):
    root, _, lst = _published_pq_root(monkeypatch)
    idx = lst.allocate_index()
    cred = root.sign(
        intent=INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=STATUS_URL, status_list_index=idx
        ),
    )

    def status(listed):
        return status_list_module.check_credential_status(cred, fetch=lambda url: listed)

    assert status(root.sign_status_list(lst, post_quantum=True)).ok is True
    refused = status(root.sign_status_list(lst, post_quantum=False))
    assert refused.ok is False
    assert refused.reason == status_list_module.STATUS_UNAVAILABLE


# ---------------------------------------------------------------------------
# A pinned Ed25519 key and the post-quantum keys a DID document publishes
# ---------------------------------------------------------------------------


def test_a_pinned_grant_issuer_still_needs_the_post_quantum_proof_it_publishes(monkeypatch):
    root, _, _ = _published_pq_root(monkeypatch)
    agent = _signer()
    roots = {root.did: root.get_public_key_multikey()}
    classical = root.sign(intent=dict(INTENT, delegatee=agent.did))
    leaf = agent.sign(intent=INTENT, parent_credential=classical)
    outcome = vouch.verify(leaf, trusted_roots=roots, replay_store=False)
    assert outcome.valid is False
    hybrid = root.sign_hybrid(dict(INTENT, delegatee=agent.did))
    leaf = agent.sign(intent=INTENT, parent_credential=hybrid)
    assert vouch.verify(leaf, trusted_roots=roots, replay_store=False).valid


def test_a_pinned_issuer_still_needs_the_post_quantum_proof_it_publishes(monkeypatch):
    root, _, _ = _published_pq_root(monkeypatch)
    key = root.get_public_key_multikey()
    classical = root.sign(intent=INTENT)
    outcome = vouch.verify(classical, key, replay_store=False)
    assert outcome.valid is False
    hybrid = root.sign_hybrid(INTENT)
    assert vouch.verify(hybrid, key, replay_store=False).valid


@pytest.mark.parametrize(
    "url", ["https://user@status.example/l", "https://user:secret@status.example/l"]
)
def test_a_fetch_url_with_a_user_name_is_refused(url, monkeypatch):
    from vouch.net import ssrf

    monkeypatch.setattr(ssrf, "_resolved_ips", lambda host, port: ["93.184.215.14"])
    ssrf.validate_url("https://status.example/l")
    with pytest.raises(ssrf.SSRFError, match="user name"):
        ssrf.validate_url(url)
