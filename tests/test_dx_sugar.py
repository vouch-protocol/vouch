"""
Tests for the additive developer-experience sugar:

  1. vouch.AgentIdentity              - one object holding identity + signer
  2. vouch.sign / vouch.verify - top-level one-liners
  3. Signer.sign(action=, target=, resource=) named-arg intent
  4. vouch.verify default DID resolution, including did:key (offline)
  5. CredentialPassport accessors + vouch.Credential wrapper
  6. vouch.guard.require / vouch.guard.require_all
  7. Signer.from_keypair

Everything here is sugar over the canonical dict credential. The tests assert
the sugar produces and accepts exactly the same credential as the existing
Signer/Verifier path.
"""

import json

import pytest

import vouch
from vouch import AgentIdentity, Signer, Verifier, generate_identity, sign, verify
from vouch.credential import Credential
from vouch.verifier import REASON_UNPINNED_DID_KEY

INTENT = {"action": "read", "target": "did:web:files", "resource": "https://files/x"}


# ---------------------------------------------------------------------------
# Item 7: Signer.from_keypair
# ---------------------------------------------------------------------------


def test_from_keypair_matches_manual_construction(keypair):
    s1 = Signer.from_keypair(keypair)
    cred = s1.sign(intent=INTENT)
    ok, passport = Verifier.verify(cred, public_key=keypair.public_key_jwk)
    assert ok
    assert passport.issuer == keypair.did


def test_from_keypair_requires_did():
    kp = generate_identity()
    kp.did = None  # a keypair that names no DID
    with pytest.raises(ValueError):
        Signer.from_keypair(kp)


def test_generate_identity_without_a_domain_is_a_did_key():
    from vouch.agent import _did_key_from_pub_jwk

    kp = generate_identity()
    assert kp.did.startswith("did:key:z6Mk")
    assert kp.did == _did_key_from_pub_jwk(kp.public_key_jwk)
    assert generate_identity("agent.example.org").did == "did:web:agent.example.org"
    # It signs at once, and anyone who names the DID verifies it offline.
    credential = Signer.from_keypair(kp).sign(intent=INTENT)
    ok, passport = vouch.verify(
        credential, trusted_root=[kp.did], allow_did_resolution=False, replay_store=False
    )
    assert ok and passport.issuer == kp.did


# ---------------------------------------------------------------------------
# Item 3: named-argument intent on sign
# ---------------------------------------------------------------------------


def test_named_args_equivalent_to_intent_dict(signer, keypair):
    by_dict = signer.sign(intent=INTENT)
    by_named = signer.sign(action="read", target="did:web:files", resource="https://files/x")
    assert by_dict["credentialSubject"]["intent"] == by_named["credentialSubject"]["intent"]
    ok, _ = Verifier.verify(by_named, public_key=keypair.public_key_jwk)
    assert ok


def test_named_args_override_intent_dict(signer):
    cred = signer.sign(intent=INTENT, resource="https://files/override")
    intent = cred["credentialSubject"]["intent"]
    assert intent["resource"] == "https://files/override"
    assert intent["action"] == "read"


def test_missing_required_intent_field_raises(signer):
    with pytest.raises(ValueError):
        signer.sign(action="read")  # no target/resource


def test_intent_dict_is_not_mutated(signer):
    original = dict(INTENT)
    signer.sign(intent=INTENT, action="write")
    assert INTENT == original  # named arg did not leak back into the caller dict


# ---------------------------------------------------------------------------
# Item 2: top-level sign / verify
# ---------------------------------------------------------------------------


def test_top_level_sign_and_verify(keypair):
    signed = sign(keypair, action="read", target="did:web:files", resource="https://files/x")
    ok, who = verify(signed, keypair.public_key_jwk)
    assert ok
    assert who.action == "read"
    assert who.resource == "https://files/x"


def test_top_level_sign_matches_signer_output(keypair):
    via_helper = sign(keypair, intent=INTENT)
    via_signer = Signer.from_keypair(keypair).sign(intent=INTENT)
    # Same structure (ids/proofs differ); the intent and issuer must match.
    assert via_helper["credentialSubject"]["intent"] == via_signer["credentialSubject"]["intent"]
    assert via_helper["issuer"] == via_signer["issuer"]


def test_verify_rejects_wrong_key(keypair):
    signed = sign(keypair, intent=INTENT)
    other = generate_identity("other.example")
    ok, _ = verify(signed, other.public_key_jwk)
    assert not ok


def test_verify_accepts_json_string(keypair):
    signed = sign(keypair, intent=INTENT)
    ok, who = verify(json.dumps(signed), keypair.public_key_jwk)
    assert ok
    assert who.resource == INTENT["resource"]


# ---------------------------------------------------------------------------
# Item 1: Agent wrapper
# ---------------------------------------------------------------------------


def test_agent_mint_sign_self_verify():
    agent = AgentIdentity("agent.example", persist=False)
    assert agent.did == "did:web:agent.example"
    signed = agent.sign(action="read", target="did:web:files", resource="https://files/x")
    ok, who = agent.verify(signed)  # knows its own key, no network
    assert ok
    assert who.issuer == agent.did
    assert who.action == "read"


def test_agent_did_key_when_no_domain():
    agent = AgentIdentity(persist=False)
    assert agent.did.startswith("did:key:")
    signed = agent.sign(action="write", target="t", resource="r")
    # A named did:key resolves offline through the default verify path.
    ok, who = verify(signed, trusted_root=[agent.did])
    assert ok
    assert who.issuer == agent.did


def test_agent_load_roundtrip():
    agent = AgentIdentity("agent.example", persist=False, allow_key_export=True)
    signed = agent.sign(intent=INTENT)
    reloaded = AgentIdentity.load(agent.private_key_jwk, agent.did)
    assert reloaded.did == agent.did
    assert reloaded.public_key_jwk == agent.public_key_jwk
    ok, _ = reloaded.verify(signed)
    assert ok


def test_agent_from_keypair(keypair):
    agent = AgentIdentity.from_keypair(keypair)
    signed = agent.sign(intent=INTENT)
    ok, _ = Verifier.verify(signed, public_key=keypair.public_key_jwk)
    assert ok


def test_agent_verify_other_issuer_offline_key():
    a = AgentIdentity("a.example", persist=False)
    b = AgentIdentity("b.example", persist=False)
    signed_by_b = b.sign(intent=INTENT)
    # a does not know b's key and b is did:web (no network here); an explicit
    # key still verifies offline.
    ok, who = a.verify(signed_by_b, public_key=b.public_key_jwk)
    assert ok
    assert who.issuer == b.did


def test_agent_delegate_and_chain():
    principal = AgentIdentity("principal.example", persist=False)
    worker = AgentIdentity("worker.example", persist=False)
    # A grant names its delegatee; only that agent can chain under it.
    grant = principal.delegate(
        action="charge", target="api.bank", resource="https://api.bank/invoices", to=worker.did
    )
    child = worker.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    chain = child["credentialSubject"]["delegationChain"]
    assert len(chain) == 1
    assert chain[0]["issuer"] == principal.did


# ---------------------------------------------------------------------------
# Item 4: did:key resolution in the default verify path
# ---------------------------------------------------------------------------


def test_did_key_resolves_without_network():
    agent = AgentIdentity(persist=False)  # did:key
    signed = agent.sign(intent=INTENT)
    # Not named, a did:key is refused: anyone can make one.
    assert verify(signed).reason == REASON_UNPINNED_DID_KEY
    ok, who = verify(signed, trusted_root=[agent.did])  # named -> resolved from did:key
    assert ok
    assert who.issuer == agent.did


def test_did_key_resolution_allowed_even_offline_flag():
    agent = AgentIdentity(persist=False)
    signed = agent.sign(intent=INTENT)
    # did:key needs no network, so it works with resolution disabled too.
    ok, _ = verify(signed, trusted_root=[agent.did], allow_did_resolution=False)
    assert ok


def test_did_key_tampered_credential_fails():
    agent = AgentIdentity(persist=False)
    signed = agent.sign(intent=INTENT)
    signed["credentialSubject"]["intent"]["resource"] = "https://files/evil"
    ok, _ = verify(signed)
    assert not ok


# ---------------------------------------------------------------------------
# Item 5: result accessors + Credential wrapper
# ---------------------------------------------------------------------------


def test_passport_accessors(keypair):
    signed = sign(keypair, intent=INTENT)
    ok, p = verify(signed, keypair.public_key_jwk)
    assert ok
    assert p.action == "read"
    assert p.target == "did:web:files"
    assert p.resource == "https://files/x"
    assert p.issuer == p.issuer == keypair.did
    assert p.is_expired is False


def test_passport_is_expired_true(keypair):
    from datetime import datetime, timedelta, timezone

    expired = Signer(private_key=keypair.private_key_jwk, did=keypair.did).sign(
        intent=INTENT,
        valid_from=datetime.now(timezone.utc) - timedelta(seconds=120),
        valid_seconds=60,
    )
    # It expired 60 seconds ago; the largest allowed skew (120 s) still admits it.
    ok, p = Verifier.verify(expired, public_key=keypair.public_key_jwk, clock_skew_seconds=120)
    assert ok
    assert p.is_expired is True


def test_credential_wrapper_accessors(keypair):
    signed = sign(keypair, intent=INTENT)
    c = Credential(signed)
    assert c.action == "read"
    assert c.target == "did:web:files"
    assert c.resource == "https://files/x"
    assert c.issuer == keypair.did
    assert c.intent == INTENT
    assert c.is_expired is False


def test_credential_wrapper_verify_and_json(keypair):
    signed = sign(keypair, intent=INTENT)
    c = Credential(signed)
    ok, p = c.verify(keypair.public_key_jwk)
    assert ok
    assert p.action == "read"
    # to_json round-trips to the same dict
    assert json.loads(c.to_json()) == signed
    assert c.to_dict() is signed


def test_credential_wrapper_from_json_string(keypair):
    signed = sign(keypair, intent=INTENT)
    c = Credential(json.dumps(signed))
    assert c.resource == "https://files/x"
    assert "proof" in c


def test_credential_wrapper_rejects_bad_input():
    with pytest.raises(TypeError):
        Credential(12345)  # not a dict or JSON string


# ---------------------------------------------------------------------------
# Item 6: vouch.guard.require / require_all
# ---------------------------------------------------------------------------


@pytest.fixture
def did_key_agent():
    """A did:key agent whose credentials verify offline (no network)."""
    return AgentIdentity(persist=False)


def _guard_for(*dids, any_issuer=False, action="*"):
    from vouch.guard import Guard
    from vouch.replay import MemoryReplayStore
    from vouch.policy import Policy

    trust = {"allowAnyIssuer": True} if any_issuer else {"issuers": list(dids)}
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": INTENT["target"],
                "trust": trust,
                "checks": {"revocation": False},
                "rules": [{"did": "*", "allow": [{"action": action, "resource": "**"}]}],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )


def _resource(args):
    return INTENT["resource"]


def test_require_allows_trusted(did_key_agent):
    from vouch.guard import require

    signed = did_key_agent.sign(intent=INTENT)

    @require(_guard_for(did_key_agent.did), action="read", resource=_resource)
    def write_file(path):
        return f"wrote {path}"

    assert write_file("/x", credential=signed) == "wrote /x"


def test_require_rejects_unsigned(did_key_agent):
    from vouch.guard import require

    @require(_guard_for(did_key_agent.did), action="read", resource=_resource)
    def write_file(path):
        return "ran"

    with pytest.raises(PermissionError):
        write_file("/x")


def test_require_rejects_untrusted_issuer(did_key_agent):
    from vouch.guard import require

    other = AgentIdentity(persist=False)

    @require(_guard_for(did_key_agent.did), action="read", resource=_resource)
    def write_file(path):
        return "ran"

    with pytest.raises(PermissionError):
        write_file("/x", credential=other.sign(intent=INTENT))


def test_require_gives_the_passport_to_the_body(did_key_agent):
    from vouch.guard import current_passport, require

    @require(_guard_for(did_key_agent.did), action="read", resource=_resource)
    def handler(path):
        return current_passport().action

    assert handler("/x", credential=did_key_agent.sign(intent=INTENT)) == "read"


def test_require_always_checks_the_action(did_key_agent):
    from vouch.guard import require

    @require(_guard_for(did_key_agent.did), action="read", resource=_resource)
    def handler(path):
        return "ok"

    assert handler("/x", credential=did_key_agent.sign(intent=INTENT)) == "ok"
    bad = did_key_agent.sign(action="delete", target=INTENT["target"], resource=INTENT["resource"])
    with pytest.raises(PermissionError):
        handler("/x", credential=bad)


def test_a_guard_that_names_no_one_is_refused_and_open_is_explicit(did_key_agent):
    from vouch.exceptions import PolicyError
    from vouch.guard import require

    with pytest.raises(PolicyError, match="who may call"):
        _guard_for()

    @require(_guard_for(any_issuer=True), action="read", resource=_resource)
    def handler(path):
        return "ok"

    assert handler("/x", credential=did_key_agent.sign(intent=INTENT)) == "ok"


def test_require_all_guards_a_list(did_key_agent):
    from vouch.guard import require_all

    def a(x):
        return "a"

    def b(x):
        return "b"

    guarded = require_all(_guard_for(did_key_agent.did), [a, b])
    with pytest.raises(PermissionError):
        guarded[0](1)
    with pytest.raises(PermissionError):
        guarded[1](1)


def test_new_symbols_exported():
    from vouch.credential import Credential

    assert Credential.__module__ == "vouch.credential"
    for name in (
        "AgentIdentity",
        "sign",
        "verify",
        "Guard",
        "Policy",
        "PolicyError",
    ):
        assert hasattr(vouch, name), name
        assert name in vouch.__all__, name


# ---------------------------------------------------------------------------
# Widening through the public Agent API
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent",
    [
        {"action": "refund", "target": "api.bank", "resource": "https://api.bank/invoices/42"},
        {"action": "charge", "target": "api.payroll", "resource": "https://api.bank/invoices/42"},
        {"action": "charge", "target": "api.bank", "resource": "https://api.bank/payroll"},
    ],
    ids=["action", "target", "resource"],
)
def test_agent_cannot_sign_wider_than_its_grant(intent):
    principal = AgentIdentity("principal.example", persist=False)
    worker = AgentIdentity(persist=False)
    grant = principal.delegate(
        action="charge", target="api.bank", resource="https://api.bank/invoices", to=worker.did
    )
    with pytest.raises(ValueError):
        worker.sign(parent_credential=grant, **intent)


def test_agent_chain_verifies_and_widened_chain_does_not():
    from vouch.verifier import verify_delegation_chain

    principal = AgentIdentity("principal.example", persist=False)
    worker = AgentIdentity(persist=False)
    grant = principal.delegate(
        action="charge", target="api.bank", resource="https://api.bank/invoices", to=worker.did
    )
    roots = {principal.did: principal.public_key_jwk}
    good = worker.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
    )
    assert verify_delegation_chain(good, trusted_root=roots) is None
    # The key resolves, but the root is not one the verifier trusts.
    assert (
        verify_delegation_chain(
            good,
            key_resolver=lambda did: roots.get(did),
            trusted_root=["did:web:someone.else"],
        )
        == "untrusted_principal"
    )

    # A hand-built chain that widens the action, signed by the worker itself.
    links = good["credentialSubject"]["delegationChain"]
    widened = worker.signer.sign(
        action="refund",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        delegation_chain=links,
    )
    assert verify_delegation_chain(widened, trusted_root=roots) == "scope_exceeds_parent:action"
