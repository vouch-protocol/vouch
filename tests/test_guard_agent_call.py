"""The composed agent-call trust check, now the guard engine's steps 6 to 9
(ported from vouch/trust_check.py; see _agent_call.py)."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.credential import build_session_voucher
from vouch.status.registry import RevocationRegistry, MemoryRevocationStore
from _agent_call import agent_call as verify_agent_call  # noqa: E402
from _agent_call import agent_call_async as verify_agent_call_async  # noqa: E402

INTENT = {"action": "read", "target": "order:1", "resource": "https://api.example.com/orders/1"}


@pytest.fixture
def agent():
    ident = generate_identity(domain="caller.example.com")
    signer = Signer(private_key=ident.private_key_jwk, did=ident.did)
    cred = signer.sign(intent=INTENT, valid_seconds=300)
    return ident, signer, cred


def test_valid_call_passes(agent):
    ident, signer, cred = agent
    v = verify_agent_call(cred, public_key=signer.get_public_key_multikey())
    assert v.ok is True
    assert v.identity_ok is True
    assert v.revoked is False
    assert v.reasons == []


def test_no_key_means_identity_not_established(agent):
    _, _, cred = agent
    v = verify_agent_call(cred, public_key=None)
    # Without a key only structural checks run; identity cannot be relied on.
    assert v.identity_ok is False
    assert v.ok is False
    assert "no_public_key" in v.reasons


def test_revoked_caller_fails(agent):
    ident, signer, cred = agent
    v = verify_agent_call(cred, public_key=signer.get_public_key_multikey(), revoked=True)
    assert v.ok is False
    assert v.revoked is True
    assert "issuer_revoked" in v.reasons


def test_fresh_voucher_meets_threshold(agent, validator):
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, ident.did)
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
        trust_threshold=0.5,
    )
    assert v.ok is True
    assert v.trust_ok is True


def test_decayed_voucher_below_threshold_fails(agent):
    ident, signer, cred = agent
    voucher = build_session_voucher(
        subject_did=ident.did,
        validator_dids=["did:web:v.example.com"],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        valid_seconds=120,
    )
    # Evaluate far in the future: trust has decayed well below the threshold.
    future = datetime.now(timezone.utc) + timedelta(hours=10)
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        trust_threshold=0.5,
        at_time=future,
    )
    # The credential has expired by then too, and the voucher is unsigned:
    # whichever check comes first, the call is refused.
    assert v.ok is False


# ---------------------------------------------------------------------------
# SessionVoucher checks: proof, validity window, subject binding, safe default
# ---------------------------------------------------------------------------


@pytest.fixture
def validator():
    ident = generate_identity(domain="validator.example.com")
    return Signer(private_key=ident.private_key_jwk, did=ident.did)


def _signed_voucher(validator, subject_did, **kw):
    from vouch.credential import sign_session_voucher

    params = dict(
        subject_did=subject_did,
        validator_dids=[validator.did],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        valid_seconds=120,
    )
    params.update(kw)
    return sign_session_voucher(build_session_voucher(**params), validator)


def test_signed_fresh_voucher_passes(agent, validator):
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, ident.did)
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
    )
    assert v.ok is True, v.reasons
    assert v.voucher_ok is True


def test_expired_voucher_is_refused(agent, validator):
    """A voucher whose validUntil passed long ago must not pass, at any threshold."""
    ident, signer, cred = agent
    voucher = _signed_voucher(
        validator, ident.did, issued_at=datetime(2020, 1, 1, tzinfo=timezone.utc)
    )
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
        trust_threshold=0.0,
    )
    assert v.ok is False
    assert v.voucher_ok is False
    assert "voucher_expired" in v.reasons


def test_unsigned_voucher_is_refused(agent):
    ident, signer, cred = agent
    voucher = build_session_voucher(
        subject_did=ident.did,
        validator_dids=["did:web:v.example.com"],
        decay_lambda=0.01,
        initial_trust=1.0,
        max_ttl_seconds=3600,
        scope=["agent_actions"],
        valid_seconds=120,
    )
    v = verify_agent_call(
        cred, public_key=signer.get_public_key_multikey(), session_voucher=voucher
    )
    assert v.ok is False
    assert any(r.startswith("voucher_unverified") for r in v.reasons)


def test_tampered_voucher_is_refused(agent, validator):
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, ident.did, decay_lambda=0.5)
    voucher["credentialSubject"]["decayLambda"] = 0.0  # try to stop the decay
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
    )
    assert v.ok is False
    assert "voucher_signature_invalid" in v.reasons


def test_voucher_from_wrong_validator_key_is_refused(agent, validator):
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, ident.did)
    other = generate_identity(domain="other-validator.example.com")
    other_signer = Signer(private_key=other.private_key_jwk, did=other.did)
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=other_signer.get_public_key_multikey(),
    )
    assert v.ok is False
    assert "voucher_signature_invalid" in v.reasons


def test_voucher_for_another_agent_is_refused(agent, validator):
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, "did:web:someone-else.example.com")
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
    )
    assert v.ok is False
    assert "voucher_subject_mismatch" in v.reasons


def test_default_threshold_is_not_zero(agent, validator):
    """With no explicit threshold, a decayed but still time-valid voucher fails."""
    from vouch.policy import TierPolicy

    defaults = {
        t: TierPolicy.default(t).trust_threshold for t in ("routine", "sensitive", "critical")
    }
    assert defaults == {"routine": 0.5, "sensitive": 0.75, "critical": 0.9}
    ident, signer, cred = agent
    voucher = _signed_voucher(validator, ident.did, valid_seconds=3600)
    issued = datetime.strptime(voucher["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    # 120 s at lambda 0.01: trust = exp(-1.2) ~ 0.30, inside the validity window.
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
        at_time=issued + timedelta(seconds=120),
    )
    assert v.ok is False
    assert v.trust_ok is False
    assert any(r.startswith("trust_below_threshold") for r in v.reasons)


def test_malformed_voucher_is_a_reason_not_an_exception(agent, validator):
    ident, signer, cred = agent
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher={"type": ["VerifiableCredential"]},
        voucher_public_key=validator.get_public_key_multikey(),
    )
    assert v.ok is False
    assert any(r.startswith("voucher_malformed") for r in v.reasons)


def test_async_checks_revocation_registry(agent):
    ident, signer, cred = agent
    registry = RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)

    async def run():
        # Not revoked yet.
        v1 = await verify_agent_call_async(
            cred, public_key=signer.get_public_key_multikey(), revocation=registry
        )
        assert v1.ok is True and v1.revoked is False
        # Revoke the issuer, then re-check.
        await registry.revoke(did=ident.did, reason="leaked")
        v2 = await verify_agent_call_async(
            cred, public_key=signer.get_public_key_multikey(), revocation=registry
        )
        assert v2.ok is False and v2.revoked is True

    asyncio.run(run())


def test_at_time_applies_to_the_credential_window_too(validator):
    """One evaluation time for the whole decision: credential and voucher."""
    ident = generate_identity(domain="caller.example.com")
    signer = Signer(private_key=ident.private_key_jwk, did=ident.did)
    then = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    cred = signer.sign(intent=INTENT, valid_seconds=300, valid_from=then)
    voucher = _signed_voucher(validator, ident.did, issued_at=then)
    v = verify_agent_call(
        cred,
        public_key=signer.get_public_key_multikey(),
        session_voucher=voucher,
        voucher_public_key=validator.get_public_key_multikey(),
        at_time=then + timedelta(seconds=5),
    )
    assert v.ok is True, v.reasons


# ---------------------------------------------------------------------------
# A registry that cannot answer refuses the call with a clear reason
# ---------------------------------------------------------------------------


class _DownRegistry:
    def __init__(self, error=None):
        from vouch.status.registry import RevocationUnavailable

        self.error = error or RevocationUnavailable("revocation store unavailable")
        self.asked = []

    async def is_revoked(self, did):
        self.asked.append(did)
        raise self.error


def test_async_refuses_when_the_registry_cannot_answer(agent):
    REASON_REVOCATION_UNAVAILABLE = "revocation_unavailable"

    _, signer, cred = agent
    for error in (None, ConnectionError("redis down"), KeyError("x")):
        registry = _DownRegistry(error)
        v = asyncio.run(
            verify_agent_call_async(
                cred, public_key=signer.get_public_key_multikey(), revocation=registry
            )
        )
        assert v.ok is False
        assert v.reasons[0].startswith(REASON_REVOCATION_UNAVAILABLE)
        assert v.decision.reason == "revocation status unavailable"


def test_async_checks_revocation_for_a_json_string_credential(agent):
    import json

    ident, signer, cred = agent
    registry = RevocationRegistry(local_store=MemoryRevocationStore(), check_remote=False)

    async def run():
        await registry.revoke(did=ident.did, reason="leaked")
        return await verify_agent_call_async(
            json.dumps(cred), public_key=signer.get_public_key_multikey(), revocation=registry
        )

    v = asyncio.run(run())
    assert v.ok is False and v.revoked is True


def test_async_refuses_a_credential_without_an_issuer_to_check(agent):
    _, signer, cred = agent
    stripped = {k: v for k, v in cred.items() if k != "issuer"}
    registry = _DownRegistry()
    v = asyncio.run(
        verify_agent_call_async(
            stripped, public_key=signer.get_public_key_multikey(), revocation=registry
        )
    )
    assert v.ok is False and "revocation_unavailable" in v.reasons
    assert registry.asked == []


# ---------------------------------------------------------------------------
# The credential is used up only by a call every check accepted
# ---------------------------------------------------------------------------


def test_registry_outage_does_not_use_up_the_credential(agent):
    from vouch.replay import MemoryNonceTracker

    _, signer, cred = agent
    store = MemoryNonceTracker()

    class Flaky:
        calls = 0

        async def is_revoked(self, did):
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise ConnectionError("registry briefly down")
            return False

    reg = Flaky()
    key = signer.get_public_key_multikey()
    first = asyncio.run(
        verify_agent_call_async(cred, public_key=key, revocation=reg, replay_store=store)
    )
    assert first.ok is False and first.reasons[0].startswith("revocation_unavailable")
    second = asyncio.run(
        verify_agent_call_async(cred, public_key=key, revocation=reg, replay_store=store)
    )
    assert second.ok is True, second.reasons
    third = asyncio.run(
        verify_agent_call_async(cred, public_key=key, revocation=reg, replay_store=store)
    )
    assert third.ok is False and "credential_already_used" in third.reasons


def test_refused_voucher_does_not_use_up_the_credential(agent):
    from vouch.replay import MemoryNonceTracker

    _, signer, cred = agent
    store = MemoryNonceTracker()
    key = signer.get_public_key_multikey()
    refused = verify_agent_call(
        cred,
        public_key=key,
        session_voucher={"bogus": True},
        voucher_public_key=key,
        replay_store=store,
    )
    assert refused.ok is False
    accepted = verify_agent_call(cred, public_key=key, replay_store=store)
    assert accepted.ok is True, accepted.reasons
    again = verify_agent_call(cred, public_key=key, replay_store=store)
    assert again.ok is False and again.reasons == ["credential_already_used"]


def test_replay_store_off_and_broken_store(agent):
    _, signer, cred = agent
    key = signer.get_public_key_multikey()
    assert verify_agent_call(cred, public_key=key, replay_store=False).ok
    assert verify_agent_call(cred, public_key=key, replay_store=False).ok

    class Broken:
        def check_and_mark_sync(self, key, expires_at, now=None):
            from vouch.replay import NonceStoreError

            raise NonceStoreError("down")

    v = verify_agent_call(cred, public_key=key, replay_store=Broken())
    assert v.ok is False and v.reasons == ["replay_store_unavailable"]
    v = verify_agent_call(cred, public_key=key, replay_store=object())
    assert v.ok is False and v.reasons == ["replay_store_unavailable"]


def test_json_string_credential_is_marked_too(agent):
    import json

    from vouch.replay import MemoryNonceTracker

    _, signer, cred = agent
    store = MemoryNonceTracker()
    key = signer.get_public_key_multikey()
    assert verify_agent_call(json.dumps(cred), public_key=key, replay_store=store).ok
    assert not verify_agent_call(cred, public_key=key, replay_store=store).ok


# ---------------------------------------------------------------------------
# Equivocation proofs (round 6 L-4): checked under the key the credential
# verified under; a proof for a DID whose key is unknown refuses.
# ---------------------------------------------------------------------------


def _equivocation_proof(agent):
    from vouch.heartbeat.session import HeartbeatSession
    from vouch.heartbeat.validator import HeartbeatValidator

    class Clock:
        t = datetime(2026, 12, 3, tzinfo=timezone.utc)

        def __call__(self):
            return self.t

        def advance(self, s):
            self.t += timedelta(seconds=s)

    clock = Clock()
    v = HeartbeatValidator(
        validator_did="did:web:v.example",
        clock=clock,
        session_lineage="enforce",
        key_resolver=lambda d: agent.get_public_key_multikey(),
    )
    s = HeartbeatSession(subject_did=agent.did, signer=agent)
    v.validate(s.build_request(now=clock()).to_dict())
    one = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="urn:uuid:one")
    two = HeartbeatSession(subject_did=agent.did, signer=agent, session_id="urn:uuid:two")
    one.predecessor = two.predecessor = {"session": s.session_id}
    clock.advance(5)
    v.validate(one.build_request(now=clock()).to_dict())
    return v.validate(two.build_request(now=clock()).to_dict()).equivocation


def _equivocation_guard(trust, proofs, keys=None, did_fetch=None):
    from vouch.guard import AuthorityFacts, Guard
    from vouch.replay import MemoryNonceTracker
    from vouch.policy import Policy

    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "t",
            "trust": trust,
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )
    return Guard(
        policy,
        replay_store=MemoryNonceTracker(),
        did_fetch=did_fetch,
        authority_source=lambda iss, v: AuthorityFacts(
            equivocations=proofs, equivocation_keys=keys
        ),
    )


def test_a_proof_holds_for_a_did_web_caller_under_the_key_it_verified_with():
    from vouch.guard import Call
    from vouch.tools.onboard import _ed25519_did_document

    ident = generate_identity()
    web = Signer(private_key=ident.private_key_jwk, did="did:web:agent.example")
    proof = _equivocation_proof(web)
    assert proof is not None
    doc = _ed25519_did_document(web.did, ident.public_key_jwk)
    g = _equivocation_guard({"issuers": [web.did]}, [proof], did_fetch=lambda d: doc)
    decision = g.check(
        web.sign(intent={"action": "read", "target": "t", "resource": "r"}), Call("read", "r")
    )
    assert (decision.reason, decision.note) == ("authority not fresh", "agent_equivocated")


def test_the_seventeenth_agent_in_a_published_list_is_refused():
    from vouch.guard import Call

    agents = [
        Signer(private_key=k.private_key_jwk, did=k.did)
        for k in (generate_identity() for _ in range(17))
    ]
    proofs = [_equivocation_proof(a) for a in agents]
    target = agents[16]
    g = _equivocation_guard({"issuers": [target.did]}, proofs)
    decision = g.check(
        target.sign(intent={"action": "read", "target": "t", "resource": "r"}), Call("read", "r")
    )
    assert decision.note == "agent_equivocated"


def test_a_proof_for_a_chain_did_with_no_known_key_refuses():
    from vouch.guard import Call
    from vouch.tools.onboard import _ed25519_did_document

    root_ident = generate_identity()
    root = Signer(private_key=root_ident.private_key_jwk, did="did:web:root.example")
    agent_ident = generate_identity()
    agent = Signer(private_key=agent_ident.private_key_jwk, did=agent_ident.did)
    intent = {"action": "read", "target": "t", "resource": "r"}
    grant = root.sign(intent={**intent, "delegatee": agent.did}, valid_seconds=3600)
    cred = agent.sign(intent=intent, parent_credential=grant)
    proof = _equivocation_proof(root)
    trust = {"roots": [root.did], "keys": {root.did: root.get_public_key_multikey()}}
    unknown = _equivocation_guard(
        {"roots": [root.did]},
        [proof],
        did_fetch=lambda d: _ed25519_did_document(d, root_ident.public_key_jwk),
    )
    decision = unknown.check(cred, Call("read", "r"))
    assert decision.note == "equivocation_key_unknown"
    known = _equivocation_guard(trust, [proof], keys={root.did: root.get_public_key_multikey()})
    assert (
        known.check(agent.sign(intent=intent, parent_credential=grant), Call("read", "r")).note
        == "agent_equivocated"
    )
    clean = _equivocation_guard(
        trust,
        [
            _equivocation_proof(
                Signer(private_key=generate_identity().private_key_jwk, did="did:web:other.example")
            )
        ],
    )
    assert clean.check(
        agent.sign(intent=intent, parent_credential=grant), Call("read", "r")
    ).allowed


def test_an_attached_state_that_is_not_utf8_is_refused():
    from vouch.guard import AuthorityFacts, Call, Guard
    from vouch.policy import Policy
    from vouch.replay import MemoryNonceTracker

    ident = generate_identity()
    agent = Signer(private_key=ident.private_key_jwk, did=ident.did)
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "t",
            "trust": {"issuers": [agent.did]},
            "checks": {"revocation": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )

    def guard(state):
        return Guard(
            policy,
            replay_store=MemoryNonceTracker(),
            authority_source=lambda iss, v: AuthorityFacts(state=state),
        )

    intent = {"action": "read", "target": "t", "resource": "r"}
    assert guard(None).check(agent.sign(intent=intent), Call("read", "r")).allowed
    for state in (b"\xff\xfe{}", bytearray(b'{"a": "\xc3\x28"}')):
        decision = guard(state).check(agent.sign(intent=intent), Call("read", "r"))
        assert not decision.allowed
        assert (decision.reason, decision.note) == (
            "authority not fresh",
            "authority_state_missing",
        )
