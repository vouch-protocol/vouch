"""An action under a spend cap states what it spends, and a tool can bind it.

`policy.maxSpend` caps the `intent.amount` of every action under a grant
(Specification 9.3). An action is a credential whose intent names no
delegatee. Under an effective cap (one the grant writes, or one it inherits
from a grant above it) the action must state a number amount from zero up to
the cap, and every verifier refuses it otherwise. A sub-grant hands the cap
on and states no amount.

A stated amount is still the signer's word. A tool that knows what it will
really spend passes it as ``Call.amount``, and the guard refuses a call whose
``intent.amount`` is missing or different.
"""

from __future__ import annotations

import base64
import json
import math
from typing import Any, Dict, List, Optional

import pytest

from vouch import Signer, generate_identity, grant_chain
from vouch.crypto import data_integrity, multikey
from vouch.delegation.grants import chain_links
from vouch.guard import Call, Guard
from vouch.guard._engine import DETAIL_AMOUNT, DETAIL_CALL_AMOUNT, DETAIL_SCOPE
from vouch.identity.fleet import verify_delegated_chain
from vouch.policy import Policy
from vouch.replay import MemoryNonceTracker
from vouch.verifier import Verifier, verify_delegation_chain

BANK = "https://bank.example/accounts/7"
PAY = {"action": "pay", "target": "bank", "resource": BANK}


def _signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


class Capped:
    """root grants pay to a, capped at 100; a hands pay on to b."""

    def __init__(self, a_policy: Optional[Dict[str, Any]] = None, root_cap: Any = 100) -> None:
        self.root, self.a, self.b = _signer(), _signer(), _signer()
        root_intent = dict(PAY, delegatee=self.a.did)
        if root_cap is not None:
            root_intent["policy"] = {"maxSpend": root_cap}
        self.root_grant = self.root.sign(intent=root_intent, valid_seconds=3600)
        a_intent = dict(PAY, delegatee=self.b.did)
        if a_policy is not None:
            a_intent["policy"] = a_policy
        self.a_grant = self.a.sign(
            intent=a_intent, parent_credential=self.root_grant, valid_seconds=3600
        )
        self.grants = grant_chain(self.root_grant, self.a_grant)

    def raw_action(self, intent: Dict[str, Any]) -> Dict[str, Any]:
        """b signs ``intent`` with hand-built links, as a key holder can, so
        no signer-side check runs."""
        return self.b.sign(
            intent=intent, delegation_chain=chain_links(self.grants, intent), valid_seconds=60
        )

    def verdict(self, credential: Dict[str, Any]) -> Optional[str]:
        return verify_delegation_chain(credential, trusted_roots=[self.root.did])

    def verifies(self, credential: Dict[str, Any]) -> bool:
        return Verifier.verify(
            credential, public_key=self.b.get_public_key_multikey(), trusted_roots=[self.root.did]
        )[0]


REFUSED = "scope_exceeds_parent:policy"


# ---------------------------------------------------------------------------
# Every verifier: an action under a cap must state its amount
# ---------------------------------------------------------------------------


def test_an_action_with_no_amount_under_a_cap_is_refused():
    world = Capped()
    credential = world.raw_action(dict(PAY))
    assert world.verdict(credential) == REFUSED
    assert world.verifies(credential) is False


def test_an_action_with_no_amount_under_an_inherited_cap_is_refused():
    # a's grant writes no policy, so the root's cap still binds b.
    world = Capped(a_policy=None)
    assert world.verdict(world.raw_action(dict(PAY))) == REFUSED


def test_an_action_with_no_amount_under_a_cap_the_middle_grant_lowers_is_refused():
    world = Capped(a_policy={"maxSpend": 20})
    assert world.verdict(world.raw_action(dict(PAY))) == REFUSED
    assert world.verdict(world.raw_action(dict(PAY, amount=20))) is None
    assert world.verdict(world.raw_action(dict(PAY, amount=21))) == REFUSED


@pytest.mark.parametrize(
    "amount",
    [None, "15", True, False, [15], {"value": 15}, -1, 101, 100.5],
    ids=["null", "string", "true", "false", "list", "object", "negative", "over", "over-fraction"],
)
def test_an_amount_that_is_not_a_number_within_the_cap_is_refused(amount):
    world = Capped()
    assert world.verdict(world.raw_action(dict(PAY, amount=amount))) == REFUSED


@pytest.mark.parametrize("amount", [0, 15, 100, 99.5, 100.0])
def test_an_amount_within_the_cap_verifies(amount):
    world = Capped()
    credential = world.raw_action(dict(PAY, amount=amount))
    assert world.verdict(credential) is None
    assert world.verifies(credential) is True


@pytest.mark.parametrize("delegatee", ["", None], ids=["empty", "null"])
def test_an_action_dressed_as_a_grant_is_refused(delegatee):
    # A delegatee that names nobody does not make a credential a grant. The
    # signer will not write one, so a key holder writes it and signs by hand.
    world = Capped()
    credential = world.raw_action(dict(PAY))
    del credential["proof"]
    credential["credentialSubject"]["intent"]["delegatee"] = delegatee
    credential["proof"] = data_integrity.build_proof(
        credential, world.b._raw_priv, world.b.verification_method_id()
    )
    assert world.verdict(credential) is not None
    assert world.verifies(credential) is False
    assert not _guard(world).check(credential, _call()).allowed


def test_a_cap_written_in_a_form_that_cannot_be_compared_refuses_a_missing_amount():
    world = Capped(root_cap=None, a_policy={"maxSpend": "lots"})
    assert world.verdict(world.raw_action(dict(PAY))) == REFUSED


def test_a_sub_grant_under_a_cap_states_no_amount():
    world = Capped()
    c = _signer()
    # b hands the authority on: a grant, not an action, so no amount.
    sub = world.b.sign(
        intent=dict(PAY, delegatee=c.did), parent_credential=world.grants, valid_seconds=600
    )
    assert world.verdict(sub) is None
    # c's own action under the inherited cap must state its amount.
    c_grants = grant_chain(world.grants, sub)
    ok = c.sign(intent=dict(PAY, amount=40), parent_credential=c_grants, valid_seconds=60)
    assert world.verdict(ok) is None
    missing = c.sign(
        intent=dict(PAY), delegation_chain=chain_links(c_grants, dict(PAY)), valid_seconds=60
    )
    assert world.verdict(missing) == REFUSED


def test_no_cap_anywhere_needs_no_amount():
    world = Capped(root_cap=None)
    credential = world.raw_action(dict(PAY))
    assert world.verdict(credential) is None
    assert world.verifies(credential) is True


def test_other_policy_keys_do_not_ask_for_an_amount():
    world = Capped(root_cap=None, a_policy={"minHeartbeatAgeSeconds": 300})
    assert world.verdict(world.raw_action(dict(PAY))) is None


# ---------------------------------------------------------------------------
# The signer refuses to sign one (every SDK signs under a parent in the core)
# ---------------------------------------------------------------------------


def test_the_signer_refuses_an_action_with_no_amount_under_a_cap():
    world = Capped()
    with pytest.raises(ValueError, match="must state what it spends"):
        world.b.sign(intent=dict(PAY), parent_credential=world.grants)
    signed = world.b.sign(intent=dict(PAY, amount=15), parent_credential=world.grants)
    assert world.verdict(signed) is None


# ---------------------------------------------------------------------------
# Fleet chains: the leaf action under a capped grant
# ---------------------------------------------------------------------------


def test_a_fleet_leaf_with_no_amount_under_a_cap_is_refused():
    world = Capped(root_cap=50, a_policy=None)
    roots = {world.root.did: world.root.get_public_key_multikey()}
    links: List[Dict[str, Any]] = chain_links(world.grants, dict(PAY))
    leaf = world.b.sign(intent=dict(PAY), delegation_chain=links, valid_seconds=60)
    result = verify_delegated_chain(
        [world.root_grant, world.a_grant, leaf],
        trusted_roots=roots,
        allow_did_resolution=False,
        check_status=False,
        replay_store=False,
    )
    assert not result.ok
    honest = world.b.sign(intent=dict(PAY, amount=50), parent_credential=world.grants)
    result = verify_delegated_chain(
        [world.root_grant, world.a_grant, honest],
        trusted_roots=roots,
        allow_did_resolution=False,
        check_status=False,
        replay_store=False,
    )
    assert result.ok, result.reason


# ---------------------------------------------------------------------------
# The guard: the cap at the tool, and Call.amount binds the real amount
# ---------------------------------------------------------------------------


def _guard(world: Capped) -> Guard:
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": "bank",
                "trust": {"issuers": [world.b.did], "roots": [world.root.did]},
                "rules": [{"did": world.b.did, "allow": [{"action": "pay", "resource": "**"}]}],
                "checks": {"revocation": False},
            },
            env={},
        ),
        replay_store=MemoryNonceTracker(),
    )


def _call(amount: Any = None) -> Call:
    return Call(action="pay", resource=BANK, amount=amount)


def test_the_guard_refuses_an_action_with_no_amount_under_a_cap():
    world = Capped()
    decision = _guard(world).check(world.raw_action(dict(PAY)), _call())
    assert not decision.allowed
    assert decision.detail == DETAIL_SCOPE


def test_the_guard_allows_a_stated_amount_that_matches_the_call():
    world = Capped()
    g = _guard(world)
    assert g.check(world.raw_action(dict(PAY, amount=15)), _call(15)).allowed
    assert g.check(world.raw_action(dict(PAY, amount=15.0)), _call(15)).allowed
    assert g.check(world.raw_action(dict(PAY, amount=7.25)), _call(7.25)).allowed


def test_without_call_amount_the_guard_does_not_compare():
    world = Capped()
    assert _guard(world).check(world.raw_action(dict(PAY, amount=15)), _call()).allowed


@pytest.mark.parametrize(
    "stated, real",
    [(1, 1000), (15, 15.5), (100, 99), (0, 1)],
    ids=["understated", "fraction", "overstated", "zero"],
)
def test_the_guard_refuses_a_stated_amount_that_differs_from_the_call(stated, real):
    world = Capped(root_cap=10_000)
    g = _guard(world)
    decision = g.check(world.raw_action(dict(PAY, amount=stated)), _call(real))
    assert not decision.allowed
    assert decision.detail == DETAIL_AMOUNT
    # The refused credential was not used up: the honest call still runs.
    assert g.check(world.raw_action(dict(PAY, amount=real)), _call(real)).allowed


@pytest.mark.parametrize(
    "stated",
    ["15", True, None, [15], 2**53, float("inf")],
    ids=["string", "bool", "null", "list", "unsafe-int", "infinite"],
)
def test_the_guard_refuses_a_stated_amount_it_cannot_compare(stated):
    world = Capped(root_cap=None)
    intent = dict(PAY, amount=stated)
    if isinstance(stated, float) and math.isinf(stated):
        # JSON has no infinity: a key holder can only write it by hand.
        credential = world.raw_action(dict(PAY))
        credential["credentialSubject"]["intent"]["amount"] = stated
    else:
        credential = world.raw_action(intent)
    decision = _guard(world).check(credential, _call(15))
    assert not decision.allowed


def test_the_guard_refuses_a_missing_amount_when_the_call_spends():
    # No cap anywhere, but the tool says it spends: the credential must say so too.
    world = Capped(root_cap=None)
    decision = _guard(world).check(world.raw_action(dict(PAY)), _call(15))
    assert not decision.allowed
    assert decision.detail == DETAIL_AMOUNT


@pytest.mark.parametrize(
    "real",
    [True, "15", float("nan"), float("inf"), 2**53, -(2**53), [15]],
    ids=["bool", "string", "nan", "inf", "unsafe-int", "unsafe-negative", "list"],
)
def test_a_call_amount_the_guard_cannot_compare_refuses_the_call(real):
    world = Capped()
    decision = _guard(world).check(world.raw_action(dict(PAY, amount=15)), _call(real))
    assert not decision.allowed
    assert decision.detail == DETAIL_CALL_AMOUNT
