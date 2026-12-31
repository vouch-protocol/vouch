"""
A proof of possession (PoP) is accepted once. The bridge refuses a replayed
PoP by default, and it remembers each PoP only while it could still be
accepted, in a store that never grows past its limit.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integrations.aat import (
    AatVouchBridge,
    PopReplayStore,
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    derive_token,
    ed25519_public_jwk,
    mint_root_token,
    sign_pop_jwt,
    verify_presentation,
)

NOW = 1767225600
WINDOW = 30


def _chain(now: int = NOW) -> Dict[str, Any]:
    root_priv = Ed25519PrivateKey.generate()
    lead_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    tools = {"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}}
    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(lead_priv),
        tools=tools,
        iat=now - 60,
        exp=now + 7200,
        del_max_depth=2,
    )
    leaf = derive_token(
        root,
        lead_priv,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools=tools,
        iat=now - 30,
        exp=now + 7000,
        del_max_depth=1,
    )
    return {
        "root": root,
        "leaf": leaf,
        "leaf_priv": leaf_priv,
        "anchor": TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv)),
    }


def _bridge(fx: Dict[str, Any], policy: Optional[VerificationPolicy] = None, **kw: Any):
    return AatVouchBridge.from_root_token(
        fx["root"],
        trust_anchors=[fx["anchor"]],
        job_body={
            "title": "Lookups",
            "endsIn": 7200,
            "lines": [{"action": "crm_lookup", "max": 10_000}],
        },
        params=VerificationParams(pop_window=WINDOW),
        policy=policy,
        now=NOW,
        **kw,
    )


def _pop(fx: Dict[str, Any], iat: int, customer: str = "c1", jti: Optional[str] = None) -> str:
    return sign_pop_jwt(
        fx["leaf"],
        fx["leaf_priv"],
        tool="crm_lookup",
        args={"customer_id": customer},
        iat=iat,
        jti=jti,
    )


def _call(bridge: AatVouchBridge, fx: Dict[str, Any], pop: str, now: int, customer: str = "c1"):
    return bridge.authorize(
        [fx["root"], fx["leaf"]],
        pop,
        tool="crm_lookup",
        args_json=json.dumps({"customer_id": customer}),
        now=now,
    )


# ---------------------------------------------------------------------------
# Replay protection is on by default
# ---------------------------------------------------------------------------


def test_the_policy_tracks_pop_jti_by_default():
    assert VerificationPolicy().track_pop_jti is True


@pytest.mark.parametrize(
    "policy", [None, VerificationPolicy(), VerificationPolicy(require_chain_aud=False)]
)
def test_the_bridge_refuses_a_replayed_pop_by_default(policy):
    fx = _chain()
    bridge = _bridge(fx, policy)
    pop = _pop(fx, NOW)
    assert _call(bridge, fx, pop, NOW).allowed
    again = _call(bridge, fx, pop, NOW + 1)
    assert not again.allowed
    assert again.code == "aat_step_7i"
    assert "replayed" in (again.reason or "")


def test_a_replay_is_refused_before_the_job_allowance_is_spent():
    fx = _chain()
    bridge = _bridge(fx)
    pop = _pop(fx, NOW)
    assert _call(bridge, fx, pop, NOW).allowed
    for n in range(5):
        assert _call(bridge, fx, pop, NOW + n).code == "aat_step_7i"
    # A fresh PoP still works.
    assert _call(bridge, fx, _pop(fx, NOW + 6), NOW + 6).allowed


def test_turning_tracking_off_is_explicit():
    fx = _chain()
    bridge = _bridge(fx, VerificationPolicy(track_pop_jti=False))
    pop = _pop(fx, NOW)
    assert _call(bridge, fx, pop, NOW).allowed
    assert _call(bridge, fx, pop, NOW).allowed


def test_verify_presentation_needs_a_store_to_track_replays():
    fx = _chain()
    pop = _pop(fx, NOW)
    kw: Dict[str, Any] = {
        "trust_anchors": [fx["anchor"]],
        "tool": "crm_lookup",
        "args_json": json.dumps({"customer_id": "c1"}),
        "now": NOW,
    }
    alone = verify_presentation([fx["root"], fx["leaf"]], pop, **kw)
    assert not alone.allowed and alone.step == "7i"
    store = PopReplayStore()
    assert verify_presentation([fx["root"], fx["leaf"]], pop, replay_store=store, **kw).allowed
    replay = verify_presentation([fx["root"], fx["leaf"]], pop, replay_store=store, **kw)
    assert not replay.allowed and replay.step == "7i"
    plain: set = set()
    assert verify_presentation([fx["root"], fx["leaf"]], pop, replay_store=plain, **kw).allowed
    assert not verify_presentation([fx["root"], fx["leaf"]], pop, replay_store=plain, **kw).allowed


# ---------------------------------------------------------------------------
# Each jti is kept only while its PoP could be accepted, within a limit
# ---------------------------------------------------------------------------


def test_a_jti_is_forgotten_once_its_pop_window_has_passed():
    store = PopReplayStore()
    assert store.remember("a", NOW, NOW, WINDOW) is None
    assert store.remember("a", NOW, NOW + WINDOW, WINDOW) is not None
    assert "a" in store
    assert store.remember("b", NOW + WINDOW + 1, NOW + WINDOW + 1, WINDOW) is None
    assert "a" not in store and len(store) == 1


def test_a_forgotten_pop_replayed_later_is_still_refused():
    store = PopReplayStore()
    assert store.remember("a", NOW, NOW, WINDOW) is None
    assert store.remember("b", NOW + 100, NOW + 100, WINDOW) is None
    assert "a" not in store
    # A caller that says it is earlier than it is cannot bring "a" back.
    assert store.remember("a", NOW, NOW, WINDOW) is not None
    assert store.remember("a", NOW, NOW, WINDOW * 10) is not None


def test_a_full_store_refuses_rather_than_forgets():
    store = PopReplayStore(max_entries=3)
    for n in range(3):
        assert store.remember(f"j{n}", NOW, NOW, WINDOW) is None
    full = store.remember("new", NOW, NOW, WINDOW)
    assert full is not None and "full" in full
    for n in range(3):
        assert store.remember(f"j{n}", NOW, NOW + 1, WINDOW) is not None
    # Once the old PoPs have expired there is room again.
    assert store.remember("new", NOW + WINDOW + 1, NOW + WINDOW + 1, WINDOW) is None
    assert len(store) == 1


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "10"])
def test_the_limit_must_be_a_positive_whole_number(bad):
    with pytest.raises(ValueError):
        PopReplayStore(max_entries=bad)
    with pytest.raises(ValueError):
        PopReplayStore(max_per_holder=bad)


def test_a_full_bridge_store_refuses_new_pops_until_old_ones_expire():
    fx = _chain()
    bridge = _bridge(fx, replay_store=PopReplayStore(max_entries=2))
    assert _call(bridge, fx, _pop(fx, NOW, "c1"), NOW, "c1").allowed
    assert _call(bridge, fx, _pop(fx, NOW, "c2"), NOW, "c2").allowed
    full = _call(bridge, fx, _pop(fx, NOW, "c3"), NOW, "c3")
    assert not full.allowed and full.code == "aat_pop_share_full"
    later = NOW + WINDOW + 1
    assert _call(bridge, fx, _pop(fx, later, "c3"), later, "c3").allowed


def test_the_bridge_store_stays_small_over_a_long_run():
    fx = _chain()
    bridge = _bridge(fx)
    for n in range(300):
        moment = NOW + n * 10
        assert _call(bridge, fx, _pop(fx, moment, f"c{n}"), moment, f"c{n}").allowed
    # Only the PoPs from the last window are kept.
    assert len(bridge._replay_store) <= WINDOW // 10 + 1


def test_a_new_pop_older_than_one_let_go_is_refused():
    store = PopReplayStore()
    assert store.remember("a", NOW, NOW, WINDOW) is None
    assert store.remember("b", NOW + 100, NOW + 100, WINDOW) is None
    assert "a" not in store
    # A jti never seen, dated at or before the PoP that was let go.
    for iat in (NOW, NOW - 5):
        refused = store.remember(f"fresh-{iat}", iat, NOW + 100, WINDOW * 10)
        assert refused is not None and "too old" in refused
    # One dated after it is fine.
    assert store.remember("fresh-new", NOW + 1, NOW + 100, WINDOW * 10) is None


def test_the_bridge_refuses_a_new_pop_older_than_one_let_go():
    fx = _chain()
    bridge = AatVouchBridge.from_root_token(
        fx["root"],
        trust_anchors=[fx["anchor"]],
        job_body={"title": "Lookups", "endsIn": 7200, "lines": [{"action": "crm_lookup"}]},
        params=VerificationParams(pop_window=WINDOW * 10),
        now=NOW,
    )
    bridge._replay_store.remember("old", NOW + 10, NOW + 10, WINDOW)
    assert bridge._replay_store.remember("x", NOW + 100, NOW + 100, WINDOW) is None
    late = NOW + 100
    refused = _call(bridge, fx, _pop(fx, NOW + 10, "c9"), late, "c9")
    assert not refused.allowed and refused.code == "aat_step_7i"
    assert _call(bridge, fx, _pop(fx, late, "c8"), late, "c8").allowed


# ---------------------------------------------------------------------------
# One holder filling its share is refused on its own
# ---------------------------------------------------------------------------


def test_one_holder_at_its_cap_is_refused_and_others_go_on():
    store = PopReplayStore(max_entries=100, max_per_holder=5)
    for n in range(5):
        assert store.remember(f"m{n}", NOW, NOW, WINDOW, "mallory") is None
    refused = store.remember("m-more", NOW, NOW, WINDOW, "mallory")
    assert refused is not None and "this holder" in refused
    assert store.held_by("mallory") == 5
    for n in range(5):
        assert store.remember(f"h{n}", NOW, NOW, WINDOW, "honest") is None
    # Once the window passes, the holder has room again.
    later = NOW + WINDOW + 1
    assert store.remember("m-later", later, later, WINDOW, "mallory") is None
    assert store.held_by("mallory") == 1


def test_an_honest_holder_passes_while_another_is_at_its_cap():
    root_priv = Ed25519PrivateKey.generate()
    lead_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    tools = {"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}}
    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(lead_priv),
        tools=tools,
        iat=NOW - 60,
        exp=NOW + 7200,
        del_max_depth=2,
    )
    leaves = []
    for _ in range(2):
        priv = Ed25519PrivateKey.generate()
        leaf = derive_token(
            root,
            lead_priv,
            holder_jwk=ed25519_public_jwk(priv),
            tools=tools,
            iat=NOW - 30,
            exp=NOW + 7000,
            del_max_depth=1,
        )
        leaves.append({"root": root, "leaf": leaf, "leaf_priv": priv})
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))
    for leaf in leaves:
        leaf["anchor"] = anchor
    mallory, honest = leaves
    bridge = _bridge(mallory, replay_store=PopReplayStore(max_entries=1_000, max_per_holder=20))
    for n in range(20):
        assert _call(bridge, mallory, _pop(mallory, NOW, f"m{n}"), NOW, f"m{n}").allowed
    capped = _call(bridge, mallory, _pop(mallory, NOW, "m-more"), NOW, "m-more")
    assert not capped.allowed and capped.code == "aat_pop_share_full"
    assert "this holder" in (capped.reason or "")
    for n in range(20):
        assert _call(bridge, honest, _pop(honest, NOW, f"h{n}"), NOW, f"h{n}").allowed


def test_verify_presentation_counts_each_holder_on_its_own():
    fx = _chain()
    store = PopReplayStore(max_per_holder=2)
    kw: Dict[str, Any] = {"trust_anchors": [fx["anchor"]], "tool": "crm_lookup", "now": NOW}
    for n in range(2):
        pop = _pop(fx, NOW, f"c{n}")
        args = json.dumps({"customer_id": f"c{n}"})
        res = verify_presentation(
            [fx["root"], fx["leaf"]], pop, args_json=args, replay_store=store, **kw
        )
        assert res.allowed
    pop = _pop(fx, NOW, "c9")
    res = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        args_json=json.dumps({"customer_id": "c9"}),
        replay_store=store,
        **kw,
    )
    assert not res.allowed and res.step == "7i"


# ---------------------------------------------------------------------------
# A whole delegation tree shares one share
# ---------------------------------------------------------------------------


def test_fresh_delegated_keys_never_get_past_the_trees_share():
    root_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))
    tools = {"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}}

    def root_for(holder: Ed25519PrivateKey) -> str:
        return mint_root_token(
            root_priv,
            iss=iss,
            holder_jwk=ed25519_public_jwk(holder),
            tools=tools,
            iat=NOW - 60,
            exp=NOW + 7200,
            del_max_depth=2,
        )

    store = PopReplayStore(max_entries=1_000, max_per_holder=5, max_per_tree=20)
    kw: Dict[str, Any] = {"trust_anchors": [anchor], "tool": "crm_lookup", "now": NOW}

    def present(chain: list, priv: Ed25519PrivateKey, customer: str):
        pop = sign_pop_jwt(
            chain[-1], priv, tool="crm_lookup", args={"customer_id": customer}, iat=NOW
        )
        args = json.dumps({"customer_id": customer})
        return verify_presentation(chain, pop, args_json=args, replay_store=store, **kw)

    # A delegator makes ten fresh keys offline and delegates to each.
    delegator = Ed25519PrivateKey.generate()
    tree_root = root_for(delegator)
    accepted = 0
    for k in range(10):
        fresh = Ed25519PrivateKey.generate()
        leaf = derive_token(
            tree_root,
            delegator,
            holder_jwk=ed25519_public_jwk(fresh),
            tools=tools,
            iat=NOW - 30,
            exp=NOW + 7000,
            del_max_depth=1,
        )
        for n in range(5):
            res = present([tree_root, leaf], fresh, f"d{k}-{n}")
            if res.allowed:
                accepted += 1
            else:
                assert res.step == "7i"
    assert accepted == 20
    tree = PopReplayStore.tree_of(iss, json.loads(_payload(tree_root))["jti"])
    assert store.held_in_tree(tree) == 20

    # An unrelated holder, under a root token of its own, still passes.
    honest = Ed25519PrivateKey.generate()
    honest_root = root_for(honest)
    for n in range(5):
        assert present([honest_root], honest, f"h{n}").allowed


def _payload(compact: str) -> str:
    import base64

    part = compact.split(".")[1]
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8")


def test_the_tree_share_must_be_a_positive_whole_number():
    with pytest.raises(ValueError):
        PopReplayStore(max_per_tree=0)


def test_a_full_share_and_a_replay_are_told_apart():
    fx = _chain()
    bridge = _bridge(fx, replay_store=PopReplayStore(max_entries=100, max_per_tree=2))
    first = _pop(fx, NOW, "c1")
    assert _call(bridge, fx, first, NOW, "c1").allowed
    assert _call(bridge, fx, _pop(fx, NOW, "c2"), NOW, "c2").allowed
    # The tree's share is full: busy, try again, with the setting named.
    full = _call(bridge, fx, _pop(fx, NOW, "c3"), NOW, "c3")
    assert not full.allowed and full.code == "aat_pop_share_full"
    reason = full.reason or ""
    assert "full" in reason and "max_per_tree" in reason and "seconds" in reason
    assert "no replay" in reason
    assert full.aat_result is not None and full.aat_result.step == "7i"
    # A replay is still a replay.
    replay = _call(bridge, fx, first, NOW + 1, "c1")
    assert not replay.allowed and replay.code == "aat_step_7i"
    assert "replayed" in (replay.reason or "")
    assert not PopReplayStore.is_full(replay.reason)
    # Once the window passes, a new PoP goes through.
    later = NOW + WINDOW + 1
    assert _call(bridge, fx, _pop(fx, later, "c3"), later, "c3").allowed


@pytest.mark.parametrize(
    "limits,setting",
    [
        ({"max_entries": 1}, "max_entries"),
        ({"max_per_holder": 1}, "max_per_holder"),
        ({"max_per_tree": 1}, "max_per_tree"),
    ],
)
def test_each_full_share_names_its_setting(limits, setting):
    store = PopReplayStore(**limits)
    assert store.remember("a", NOW, NOW, WINDOW, "h", "t") is None
    reason = store.remember("b", NOW, NOW, WINDOW, "h", "t")
    assert PopReplayStore.is_full(reason) and setting in (reason or "")
    assert not PopReplayStore.is_full(store.remember("a", NOW, NOW, WINDOW, "h", "t"))
