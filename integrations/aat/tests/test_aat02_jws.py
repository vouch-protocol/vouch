"""Tests for IETF AAT -02 (JWS) verification and Vouch Protocol job-card bridge.

Runs with zero dependency on ``tenuo``. Covers:
1. Full AAT -02 mint -> multi-hop derive -> PoP sign -> Section 8 verify.
2. Adversarial checks: duplicate JSON keys, inadmissible IEEE 754 numbers,
   fraction/exponent integers, alg confusion (none / EdDSA), wrong typ,
   unsupported crit, non-string kid, multi-anchor same-key different-iss,
   500-level nested JSON DoS, lone UTF-16 surrogates, 4301-digit extra-claim
   integers without replay_store corruption, 0e99999999999999999999 in range,
   exclusive range boundaries, bool coercion, producer-side widening refusal,
   and args + args_json conflict rejection.
3. AAT -02 <-> Vouch Protocol bridge: 20 parallel AAT -02 leaf workers sharing
   one Vouch Protocol JobStore limit of 20 under 100 concurrent calls, >300s
   worker child-grant lifetime with injected clock, exact callDigest request_n
   matching across interleaved job_ask/job_full calls, off-card tool and
   call_resource error handling, FileJobStore persistence + stop, shared Total
   spend cap + where/within path traversal refusal, from_root_token verification,
   sign_with_aat_link clock clamping + naive/bool rejection, and README example.
4. Official 229-vector AAT -02 JWS conformance suite, from the copy committed
   in ``integrations/aat/vectors`` (Apache-2.0, see its NOTICE.md).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import AgentIdentity, Verifier
from vouch.job import FileJobStore
from vouch.job._rules import new_ids

from integrations.aat import (
    AAT_AUTH_DETAIL_TYPE,
    AAT_POP_TYP,
    AAT_TYP,
    AatVouchBridge,
    PopReplayStore,
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    build_aat_link,
    derive_token,
    ed25519_public_jwk,
    extract_aat_link,
    is_admissible_number,
    mint_root_token,
    sign_pop_jwt,
    sign_with_aat_link,
    verify_presentation,
    verify_root_token,
)
from integrations.aat.run_aat02_vectors import EXPECTED_SUITE_SHA256, run_suite


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _raw_jws(priv: Ed25519PrivateKey, header_json: str, payload_json: str) -> str:
    h = _b64u(header_json.encode("utf-8"))
    p = _b64u(payload_json.encode("utf-8"))
    sig = _b64u(priv.sign(f"{h}.{p}".encode("ascii")))
    return f"{h}.{p}.{sig}"


def _make_chain_fixture(now: int = 1704067500) -> Dict[str, Any]:
    root_priv = Ed25519PrivateKey.generate()
    lead_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()

    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))

    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(lead_priv),
        tools={
            "crm_lookup": {
                "customer_id": {"constraint_type": "wildcard"},
                "limit": {"constraint_type": "range", "min": 1, "max": 100, "optional": True},
            },
            "send_email": {
                "to": {"constraint_type": "one_of", "values": ["asha@acme.com", "ops@acme.com"]}
            },
        },
        iat=now - 60,
        exp=now + 3600,
        del_max_depth=3,
        aud="https://tools.example.com",
    )

    leaf = derive_token(
        root,
        lead_priv,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={
            "crm_lookup": {
                "customer_id": {"constraint_type": "wildcard"},
                "limit": {"constraint_type": "range", "min": 1, "max": 20, "optional": True},
            },
        },
        iat=now - 30,
        exp=now + 1800,
        del_max_depth=2,
    )

    return {
        "now": now,
        "iss": iss,
        "anchor": anchor,
        "root_priv": root_priv,
        "lead_priv": lead_priv,
        "leaf_priv": leaf_priv,
        "root": root,
        "leaf": leaf,
        "params": VerificationParams(audience="https://tools.example.com"),
    }


# ---------------------------------------------------------------------------
# 1. Core AAT -02 JWS round-trip and adversarial unit tests
# ---------------------------------------------------------------------------


def test_aat02_mint_derive_pop_verify_happy_path():
    fx = _make_chain_fixture()
    args = {"customer_id": "cust-1", "limit": 10}
    pop = sign_pop_jwt(
        fx["leaf"],
        fx["leaf_priv"],
        tool="crm_lookup",
        args=args,
        iat=fx["now"],
        aat_aud="https://tools.example.com",
        nonce="srv-nonce-42",
    )
    replay: set[str] = set()
    res = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json=json.dumps(args),
        now=fx["now"],
        params=fx["params"],
        policy=VerificationPolicy(
            require_chain_aud=True,
            require_pop_aud=True,
            nonce="srv-nonce-42",
            track_pop_jti=True,
        ),
        replay_store=replay,
    )
    assert res.allowed
    assert res.verdict == "PERMIT"
    assert res.step is None
    assert len(res.chain) == 2
    assert res.root is not None and res.leaf is not None
    assert res.leaf.del_depth == 1
    assert res.pop_claims is not None and res.pop_claims["jti"] in replay

    # Second presentation of exact same PoP jti fails at step 7i.
    res2 = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json=json.dumps(args),
        now=fx["now"],
        params=fx["params"],
        policy=VerificationPolicy(
            require_chain_aud=True,
            require_pop_aud=True,
            nonce="srv-nonce-42",
            track_pop_jti=True,
        ),
        replay_store=replay,
    )
    assert not res2.allowed
    assert res2.step == "7i"


def test_aat02_rejects_duplicate_json_keys_in_args_and_payload():
    fx = _make_chain_fixture()
    pop = sign_pop_jwt(
        fx["leaf"],
        fx["leaf_priv"],
        tool="crm_lookup",
        args={"customer_id": "cust-1"},
        iat=fx["now"],
    )
    dup_args = '{"customer_id": "cust-1", "customer_id": "cust-2"}'
    res = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json=dup_args,
        now=fx["now"],
        params=fx["params"],
    )
    assert not res.allowed and res.step == "6b"

    dup_payload = json.dumps(
        {
            "jti": "dup-root",
            "iss": fx["iss"],
            "iat": fx["now"] - 10,
            "exp": fx["now"] + 600,
            "del_depth": 0,
            "del_max_depth": 1,
            "cnf": {"jwk": ed25519_public_jwk(fx["leaf_priv"])},
            "authorization_details": [{"type": AAT_AUTH_DETAIL_TYPE, "tools": {"crm_lookup": {}}}],
        }
    )
    dup_payload = dup_payload[:-1] + ',"jti":"dup-root"}'
    bad_root = _raw_jws(
        fx["root_priv"], json.dumps({"alg": "Ed25519", "typ": AAT_TYP}), dup_payload
    )
    r_h, r_p, _ = bad_root.split(".")
    bad_pop = _raw_jws(
        fx["leaf_priv"],
        json.dumps({"alg": "Ed25519", "typ": AAT_POP_TYP}),
        json.dumps(
            {
                "jti": "pop-dup-root",
                "iat": fx["now"],
                "aat_id": "dup-root",
                "aat_hash": _b64u(hashlib.sha256(f"{r_h}.{r_p}".encode("ascii")).digest()),
                "aat_tool": "crm_lookup",
                "hta": {},
            }
        ),
    )
    res_dup_root = verify_presentation(
        [bad_root],
        bad_pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json="{}",
        now=fx["now"],
        params=fx["params"],
    )
    assert not res_dup_root.allowed and res_dup_root.step == "3b"


def test_aat02_number_admissibility_and_dos_hardening():
    assert is_admissible_number(0)
    assert is_admissible_number(0.1)
    assert is_admissible_number(1e20)
    assert is_admissible_number(9007199254740994)
    assert not is_admissible_number(9007199254740993)
    assert not is_admissible_number(True)

    fx = _make_chain_fixture()
    # Passing both args and args_json raises ValueError instead of silent override.
    pop = sign_pop_jwt(
        fx["leaf"],
        fx["leaf_priv"],
        tool="crm_lookup",
        args={"customer_id": "c1"},
        iat=fx["now"],
    )
    with pytest.raises(ValueError, match="not both"):
        verify_presentation(
            [fx["root"], fx["leaf"]],
            pop,
            trust_anchors=[fx["anchor"]],
            tool="crm_lookup",
            args_json='{"customer_id": "c1"}',
            args={"customer_id": "evil"},
            now=fx["now"],
            params=fx["params"],
        )

    # 500-level deep nesting in args_json -> clean DENY at 6b (no RecursionError).
    deep_args = '{"customer_id":' + "[" * 500 + "1" + "]" * 500 + "}"
    res_deep = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json=deep_args,
        now=fx["now"],
        params=fx["params"],
    )
    assert not res_deep.allowed and res_deep.step == "6b"

    # Lone UTF-16 surrogate in args_json -> clean DENY at 6b (no UnicodeEncodeError).
    res_surr = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json='{"customer_id": "\\ud800"}',
        now=fx["now"],
        params=fx["params"],
    )
    assert not res_surr.allowed and res_surr.step == "6b"

    # 4301-digit integer in PoP extra claim -> no crash and replay_store consistent.
    r_h, r_p, _ = fx["leaf"].split(".")
    leaf_hash = _b64u(hashlib.sha256(f"{r_h}.{r_p}".encode("ascii")).digest())
    leaf_jti = json.loads(base64.urlsafe_b64decode(r_p + "==="))["jti"]
    big_num = "1" + "0" * 4300
    big_pop_payload = (
        f'{{"jti":"pop-big","iat":{fx["now"]},"aat_id":"{leaf_jti}",'
        f'"aat_hash":"{leaf_hash}","aat_tool":"crm_lookup",'
        f'"hta":{{"customer_id":"c1"}},"big_extra":{big_num}}}'
    )
    big_pop = _raw_jws(
        fx["leaf_priv"],
        json.dumps({"alg": "Ed25519", "typ": AAT_POP_TYP}),
        big_pop_payload,
    )
    replay_big: set[str] = set()
    res_big = verify_presentation(
        [fx["root"], fx["leaf"]],
        big_pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json='{"customer_id": "c1"}',
        now=fx["now"],
        params=fx["params"],
        policy=VerificationPolicy(track_pop_jti=True),
        replay_store=replay_big,
    )
    assert res_big.allowed
    assert res_big.pop_claims is not None and res_big.pop_claims["big_extra"] == big_num
    assert "pop-big" in replay_big

    # 0e99999999999999999999 against range(-1, 1) -> accepted as mathematical 0.
    zero_root = mint_root_token(
        fx["root_priv"],
        iss=fx["iss"],
        holder_jwk=ed25519_public_jwk(fx["leaf_priv"]),
        tools={"score": {"x": {"constraint_type": "range", "min": -1, "max": 1}}},
        iat=fx["now"] - 10,
        exp=fx["now"] + 600,
    )
    zero_pop = sign_pop_jwt(zero_root, fx["leaf_priv"], tool="score", args={"x": 0}, iat=fx["now"])
    res_zero = verify_presentation(
        [zero_root],
        zero_pop,
        trust_anchors=[fx["anchor"]],
        tool="score",
        args_json='{"x": 0e99999999999999999999}',
        now=fx["now"],
        params=fx["params"],
        replay_store=PopReplayStore(),
    )
    assert res_zero.allowed


def test_aat02_range_exclusive_boundaries_multi_anchor_and_kid():
    now = 1704067500
    shared_root_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()
    shared_jwk = ed25519_public_jwk(shared_root_priv)

    # Same public key registered under two trust anchor issuers -> second issuer must pass!
    anchors = [
        TrustAnchor(iss="https://issuer-a.example", jwk=shared_jwk),
        TrustAnchor(iss="https://issuer-b.example", jwk=shared_jwk),
    ]
    root_b = mint_root_token(
        shared_root_priv,
        iss="https://issuer-b.example",
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={
            "rate": {
                "v": {
                    "constraint_type": "range",
                    "min": 0,
                    "max": 10,
                    "min_inclusive": False,
                    "max_inclusive": False,
                }
            }
        },
        iat=now - 10,
        exp=now + 600,
    )
    pop_in = sign_pop_jwt(root_b, leaf_priv, tool="rate", args={"v": 5}, iat=now)
    assert verify_presentation(
        [root_b],
        pop_in,
        trust_anchors=anchors,
        tool="rate",
        args_json='{"v": 5}',
        now=now,
        replay_store=PopReplayStore(),
    ).allowed

    # Exclusive boundaries 0 and 10 must be denied at step 6b.
    for edge in (0, 10):
        pop_edge = sign_pop_jwt(root_b, leaf_priv, tool="rate", args={"v": edge}, iat=now)
        res_edge = verify_presentation(
            [root_b],
            pop_edge,
            trust_anchors=anchors,
            tool="rate",
            args_json=json.dumps({"v": edge}),
            now=now,
        )
        assert not res_edge.allowed and res_edge.step == "6b"

    # Non-string kid header must be denied at Step 3a.
    bad_kid_payload = json.dumps(
        {
            "jti": "r-bad-kid",
            "iss": "https://issuer-a.example",
            "iat": now - 10,
            "exp": now + 600,
            "del_depth": 0,
            "del_max_depth": 1,
            "cnf": {"jwk": ed25519_public_jwk(leaf_priv)},
            "authorization_details": [{"type": AAT_AUTH_DETAIL_TYPE, "tools": {"rate": {}}}],
        }
    )
    bad_kid_root = _raw_jws(
        shared_root_priv,
        json.dumps({"alg": "Ed25519", "typ": AAT_TYP, "kid": 123}),
        bad_kid_payload,
    )
    pop_bk = sign_pop_jwt(bad_kid_root, leaf_priv, tool="rate", args={}, iat=now)
    res_bk = verify_presentation(
        [bad_kid_root], pop_bk, trust_anchors=anchors, tool="rate", args_json="{}", now=now
    )
    assert not res_bk.allowed and res_bk.step == "3a"


def test_aat02_producer_safety_and_verifier_widening_rejection():
    fx = _make_chain_fixture()

    # Producer refuses bool integers, par_hash on root, and widening derivation by default.
    with pytest.raises(ValueError, match="integer"):
        mint_root_token(
            fx["root_priv"],
            iss=fx["iss"],
            holder_jwk=ed25519_public_jwk(fx["lead_priv"]),
            tools={"crm_lookup": {}},
            iat=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="par_hash"):
        mint_root_token(
            fx["root_priv"],
            iss=fx["iss"],
            holder_jwk=ed25519_public_jwk(fx["lead_priv"]),
            tools={"crm_lookup": {}},
            extra_claims={"par_hash": "forbidden"},
        )
    with pytest.raises(ValueError, match="widens parent"):
        derive_token(
            fx["root"],
            fx["lead_priv"],
            holder_jwk=ed25519_public_jwk(fx["leaf_priv"]),
            tools={
                "crm_lookup": {
                    "customer_id": {"constraint_type": "wildcard"},
                    "limit": {"constraint_type": "range", "min": 1, "max": 500, "optional": True},
                }
            },
            iat=fx["now"] - 10,
            exp=fx["now"] + 600,
        )

    # With enforce_attenuation=False (negative test fixture), verifier rejects at Step 4p4.
    widened_leaf = derive_token(
        fx["root"],
        fx["lead_priv"],
        holder_jwk=ed25519_public_jwk(fx["leaf_priv"]),
        tools={
            "crm_lookup": {
                "customer_id": {"constraint_type": "wildcard"},
                "limit": {"constraint_type": "range", "min": 1, "max": 500, "optional": True},
            }
        },
        iat=fx["now"] - 10,
        exp=fx["now"] + 600,
        enforce_attenuation=False,
    )
    pop_w = sign_pop_jwt(
        widened_leaf,
        fx["leaf_priv"],
        tool="crm_lookup",
        args={"customer_id": "c1", "limit": 200},
        iat=fx["now"],
    )
    res_w = verify_presentation(
        [fx["root"], widened_leaf],
        pop_w,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json='{"customer_id": "c1", "limit": 200}',
        now=fx["now"],
        params=fx["params"],
    )
    assert not res_w.allowed and res_w.step == "4p4"


def test_credential_link_clock_clamping_and_validation():
    now_epoch = 1704067500
    fx = _make_chain_fixture(now=now_epoch)
    args = {"customer_id": "c1"}
    pop = sign_pop_jwt(fx["leaf"], fx["leaf_priv"], tool="crm_lookup", args=args, iat=now_epoch)
    res = verify_presentation(
        [fx["root"], fx["leaf"]],
        pop,
        trust_anchors=[fx["anchor"]],
        tool="crm_lookup",
        args_json=json.dumps(args),
        now=now_epoch,
        params=fx["params"],
        replay_store=PopReplayStore(),
    )
    assert res.allowed

    signer_id = AgentIdentity(persist=False)
    past_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
    cred = sign_with_aat_link(
        signer_id.signer,
        res,
        action="crm_lookup",
        target="acme",
        resource="customers/c1",
        args=args,
        valid_seconds=7200,  # exceeds leaf remaining (1800s) -> must clamp to 1800s at past_dt
        now=past_dt,
    )
    assert cred["validFrom"] == "2024-01-01T00:05:00Z"
    assert cred["validUntil"] == "2024-01-01T00:35:00Z"

    # Naive datetime rejected.
    with pytest.raises(ValueError, match="timezone-aware"):
        sign_with_aat_link(
            signer_id.signer,
            res,
            action="crm_lookup",
            target="acme",
            resource="customers/c1",
            now=datetime(2024, 1, 1, 0, 5, 0),
        )

    # bool valid_seconds rejected (must not coerce True -> 1).
    with pytest.raises(ValueError):
        sign_with_aat_link(
            signer_id.signer,
            res,
            action="crm_lookup",
            target="acme",
            resource="customers/c1",
            valid_seconds=True,  # type: ignore[arg-type]
            now=past_dt,
        )

    # Malformed chain raises TypeError instead of raw AttributeError.
    with pytest.raises(TypeError):
        build_aat_link(None)


# ---------------------------------------------------------------------------
# 2. AAT -02 <-> Vouch Protocol Job Card Bridge tests
# ---------------------------------------------------------------------------


def test_aat02_bridge_20_workers_share_one_pool_and_instant_stop():
    now = int(time.time())
    root_priv = Ed25519PrivateKey.generate()
    lead_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))

    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(lead_priv),
        tools={
            "crm_lookup": {"customer_id": {"constraint_type": "wildcard"}},
            "deploy": {"env": {"constraint_type": "one_of", "values": ["staging", "prod"]}},
        },
        iat=now - 30,
        exp=now + 3600,
        del_max_depth=2,
        aud="https://tools.example.com",
    )

    bridge = AatVouchBridge.from_root_token(
        root,
        trust_anchors=[anchor],
        job_body={
            "title": "Shared 20-lookup allowance across 20 AAT -02 workers",
            "endsIn": 3600,
            "lines": [
                {"action": "crm_lookup", "different": "customer_id", "max": 20},
                {"action": "deploy", "ask": True},
            ],
        },
        params=VerificationParams(audience="https://tools.example.com"),
        policy=VerificationPolicy(require_chain_aud=True, track_pop_jti=True),
        now=now,
    )

    # Spawn 20 distinct AAT -02 leaf workers firing 5 unique lookups each (100 concurrent calls).
    workers: List[Tuple[str, Ed25519PrivateKey]] = []
    for _ in range(20):
        w_priv = Ed25519PrivateKey.generate()
        leaf = derive_token(
            root,
            lead_priv,
            holder_jwk=ed25519_public_jwk(w_priv),
            tools={
                "crm_lookup": {"customer_id": {"constraint_type": "wildcard"}},
                "deploy": {"env": {"constraint_type": "one_of", "values": ["staging", "prod"]}},
            },
            iat=now - 10,
            exp=now + 1800,
            del_max_depth=1,
        )
        workers.append((leaf, w_priv))

    results: List[Any] = [None] * 100
    barrier = threading.Barrier(100)

    def _run_call(idx: int) -> None:
        w_leaf, w_priv = workers[idx // 5]
        args = {"customer_id": f"cust-{idx}"}
        pop = sign_pop_jwt(w_leaf, w_priv, tool="crm_lookup", args=args, iat=now)
        barrier.wait()
        results[idx] = bridge.authorize(
            [root, w_leaf],
            pop,
            tool="crm_lookup",
            args_json=json.dumps(args),
            now=now,
            issue_vouch_credential=True,
        )

    threads = [threading.Thread(target=_run_call, args=(i,)) for i in range(100)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    allowed = [r for r in results if r.allowed]
    full = [r for r in results if not r.allowed and r.code == "job_full"]
    assert len(allowed) == 20
    assert len(full) == 80

    # Every single one of the 20 allowed calls emitted a valid linked credential.
    assert all(r.vouch_credential is not None for r in allowed)
    sample_cred = allowed[0].vouch_credential
    ok, passport = Verifier.verify(
        json.dumps(sample_cred),
        trusted_root=[bridge.owner.did],
        # The worker's record carries Ed25519 alone; the owner's card above it
        # carries both proofs and is checked with the owner's ML-DSA key.
        require_post_quantum=False,
        mldsa_key_resolver={bridge.owner.did: bridge.owner.signer.public_key_mldsa_multikey()}.get,
        allow_did_resolution=False,
        check_status=False,
    )
    assert ok and passport is not None
    link = extract_aat_link(sample_cred)
    assert link is not None
    assert link["scheme"] == "aat-02"
    assert link["chainRoot"] == bridge.expected_root_jti
    assert link["argsDigest"].startswith("sha256:")

    # Interleaved job_ask requests: retry of prod after staging MUST return prod's request_n!
    w0_leaf, w0_priv = workers[0]
    prod_pop = sign_pop_jwt(w0_leaf, w0_priv, tool="deploy", args={"env": "prod"}, iat=now)
    stg_pop = sign_pop_jwt(w0_leaf, w0_priv, tool="deploy", args={"env": "staging"}, iat=now)
    ask_prod = bridge.authorize(
        [root, w0_leaf], prod_pop, tool="deploy", args_json='{"env": "prod"}', now=now
    )
    ask_stg = bridge.authorize(
        [root, w0_leaf], stg_pop, tool="deploy", args_json='{"env": "staging"}', now=now
    )
    ask_prod_retry = bridge.authorize(
        [root, w0_leaf], prod_pop, tool="deploy", args_json='{"env": "prod"}', now=now
    )
    assert not ask_prod.allowed and ask_prod.code == "job_ask" and ask_prod.request_n is not None
    assert not ask_stg.allowed and ask_stg.code == "job_ask" and ask_stg.request_n is not None
    assert ask_prod.request_n != ask_stg.request_n
    assert ask_prod_retry.request_n == ask_prod.request_n

    # Approve ONLY prod -> prod succeeds once, staging stays refused!
    bridge.approve(ask_prod.request_n, now=now)
    approved_prod = bridge.authorize(
        [root, w0_leaf],
        prod_pop,
        tool="deploy",
        args_json='{"env": "prod"}',
        now=now,
        issue_vouch_credential=True,
    )
    assert approved_prod.allowed
    still_blocked_stg = bridge.authorize(
        [root, w0_leaf], stg_pop, tool="deploy", args_json='{"env": "staging"}', now=now
    )
    assert not still_blocked_stg.allowed and still_blocked_stg.code == "job_ask"

    # Replaying the approved PoP jti fails at AAT step 7i.
    replayed_res = bridge.authorize(
        [root, w0_leaf], prod_pop, tool="deploy", args_json='{"env": "prod"}', now=now
    )
    assert not replayed_res.allowed and replayed_res.code == "aat_step_7i"

    # Owner triggers instant cascading stop -> even fresh workers with 30m AAT exp left are stopped.
    bridge.stop(now=now)
    w1_leaf, w1_priv = workers[1]
    fresh_pop = sign_pop_jwt(
        w1_leaf, w1_priv, tool="crm_lookup", args={"customer_id": "cust-after-stop"}, iat=now
    )
    stopped_res = bridge.authorize(
        [root, w1_leaf],
        fresh_pop,
        tool="crm_lookup",
        args_json='{"customer_id": "cust-after-stop"}',
        now=now,
    )
    assert not stopped_res.allowed
    assert stopped_res.refused_by == "vouch"
    assert stopped_res.code == "job_stopped"


def test_aat02_bridge_long_lived_job_past_300s_and_edge_refusals(tmp_path):
    t0 = 1704067500
    current = [t0]

    def _clock() -> datetime:
        return datetime.fromtimestamp(current[0], tz=timezone.utc)

    root_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))

    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={
            "read_file": {"path": {"constraint_type": "wildcard"}},
            "pay": {"amount": {"constraint_type": "range", "min": 1, "max": 500}},
            "extra_aat_tool": {"*": {"constraint_type": "wildcard"}},
        },
        iat=t0 - 10,
        exp=t0 + 3600,
    )

    store = FileJobStore(new_ids()["storeId"], folder=str(tmp_path / "jobstore"), create=True)
    bridge = AatVouchBridge.from_root_token(
        root,
        trust_anchors=[anchor],
        job_body={
            "title": "Long job with FileJobStore, Total spend cap, and folder boundary",
            "endsIn": 3600,
            "lines": [
                {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
                {"action": "pay", "total": {"argument": "amount", "max": 100}},
            ],
        },
        store=store,
        clock=_clock,
        policy=VerificationPolicy(track_pop_jti=True),
    )

    # 1. Call at t=0 succeeds.
    pop0 = sign_pop_jwt(root, leaf_priv, tool="pay", args={"amount": 60}, iat=t0)
    res0 = bridge.authorize([root], pop0, tool="pay", args_json='{"amount": 60}', now=t0)
    assert res0.allowed

    # 2. Advance clock +600s (well past 300s default grant lifetime!) -> child grant STILL valid!
    t1 = t0 + 600
    current[0] = t1
    pop1 = sign_pop_jwt(root, leaf_priv, tool="pay", args={"amount": 40}, iat=t1)
    res1 = bridge.authorize(
        [root], pop1, tool="pay", args_json='{"amount": 40}', now=t1, issue_vouch_credential=True
    )
    assert res1.allowed
    assert res1.vouch_credential is not None
    ok, _ = Verifier.verify(
        json.dumps(res1.vouch_credential),
        trusted_root=[bridge.owner.did],
        # The worker's record carries Ed25519 alone; the owner's card above it
        # carries both proofs and is checked with the owner's ML-DSA key.
        require_post_quantum=False,
        mldsa_key_resolver={bridge.owner.did: bridge.owner.signer.public_key_mldsa_multikey()}.get,
        allow_did_resolution=False,
        check_status=False,
        now=datetime.fromtimestamp(t1, tz=timezone.utc),
    )
    assert ok

    # 3. Shared Total spend cap of 100 reached (60 + 40 = 100) -> +1 refused with job_full!
    pop_over = sign_pop_jwt(root, leaf_priv, tool="pay", args={"amount": 1}, iat=t1)
    res_over = bridge.authorize([root], pop_over, tool="pay", args_json='{"amount": 1}', now=t1)
    assert not res_over.allowed and res_over.code == "job_full"

    # 4. Path traversal inside AAT wildcard -> refused cleanly by Vouch Protocol job card!
    pop_trav = sign_pop_jwt(
        root, leaf_priv, tool="read_file", args={"path": "acme-app/x?/../../etc/passwd"}, iat=t1
    )
    res_trav = bridge.authorize(
        [root],
        pop_trav,
        tool="read_file",
        args_json='{"path": "acme-app/x?/../../etc/passwd"}',
        now=t1,
    )
    assert not res_trav.allowed and res_trav.refused_by == "vouch"

    # 5. Tool allowed in AAT leaf but NOT in job_body["lines"] -> clean job_outside refusal (no crash).
    pop_off = sign_pop_jwt(root, leaf_priv, tool="extra_aat_tool", args={"k": "v"}, iat=t1)
    res_off = bridge.authorize(
        [root], pop_off, tool="extra_aat_tool", args_json='{"k": "v"}', now=t1
    )
    assert not res_off.allowed and res_off.refused_by == "vouch" and res_off.code == "job_outside"

    # 6. Normal read_file call works cleanly on FileJobStore.
    pop_cred = sign_pop_jwt(
        root, leaf_priv, tool="read_file", args={"path": "acme-app/a.txt"}, iat=t1
    )
    assert bridge.authorize(
        [root], pop_cred, tool="read_file", args_json='{"path": "acme-app/a.txt"}', now=t1
    ).allowed

    # Both args and args_json -> ValueError.
    with pytest.raises(ValueError, match="not both"):
        bridge.authorize(
            [root],
            pop_cred,
            tool="read_file",
            args_json='{"path": "acme-app/a.txt"}',
            args={"path": "acme-app/b.txt"},
            now=t1,
        )

    # AAT-admissible large float 1e20 on a wildcard arg -> clean invalid_arguments refusal (no crash).
    bridge_wild = AatVouchBridge.from_root_token(
        root,
        trust_anchors=[anchor],
        job_body={
            "title": "Wildcard tool test",
            "endsIn": 3600,
            "lines": [{"action": "extra_aat_tool", "max": 5}],
        },
        clock=_clock,
    )
    for tricky_args in ({"n": 1e20}, {"credential": "spoof"}):
        pop_t = sign_pop_jwt(root, leaf_priv, tool="extra_aat_tool", args=tricky_args, iat=t1)
        res_t = bridge_wild.authorize(
            [root], pop_t, tool="extra_aat_tool", args_json=json.dumps(tricky_args), now=t1
        )
        assert (
            not res_t.allowed and res_t.refused_by == "vouch" and res_t.code == "invalid_arguments"
        )

    # FileJobStore stop persists cleanly and blocks even free read_file calls.
    bridge.stop(now=t1)
    pop_after_stop = sign_pop_jwt(
        root, leaf_priv, tool="read_file", args={"path": "acme-app/a.txt"}, iat=t1
    )
    res_stop = bridge.authorize(
        [root], pop_after_stop, tool="read_file", args_json='{"path": "acme-app/a.txt"}', now=t1
    )
    assert not res_stop.allowed and res_stop.code == "job_stopped"


def test_aat02_bridge_from_root_token_rejects_untrusted_root_and_second_root(tmp_path):
    now = int(time.time())
    root_priv = Ed25519PrivateKey.generate()
    attacker_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))

    forged_root = mint_root_token(
        attacker_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
        iat=now - 10,
        exp=now + 600,
    )
    with pytest.raises(ValueError, match="step 3b"):
        AatVouchBridge.from_root_token(
            forged_root,
            trust_anchors=[anchor],
            job_body={
                "title": "Forged",
                "endsIn": 600,
                "lines": [{"action": "crm_lookup", "max": 5}],
            },
            now=now,
        )

    root_a = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
        iat=now - 10,
        exp=now + 600,
    )
    root_b = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
        iat=now - 10,
        exp=now + 600,
    )
    store = FileJobStore(new_ids()["storeId"], folder=str(tmp_path / "pin_store"), create=True)
    bridge = AatVouchBridge.from_root_token(
        root_a,
        trust_anchors=[anchor],
        job_body={
            "title": "Pinned to root A only",
            "endsIn": 600,
            "lines": [{"action": "crm_lookup", "max": 5}],
        },
        store=store,
        now=now,
    )
    pop_b = sign_pop_jwt(root_b, leaf_priv, tool="crm_lookup", args={"customer_id": "c1"}, iat=now)
    res_b = bridge.authorize(
        [root_b], pop_b, tool="crm_lookup", args_json='{"customer_id": "c1"}', now=now
    )
    assert not res_b.allowed and res_b.code == "aat_root_mismatch"


def test_aat02_round2_hardening_clock_surrogates_and_helpers():
    # Finding 1: from_root_token(now=historical) without clock= stamps card at historical now.
    t0 = 1704067500
    root_priv = Ed25519PrivateKey.generate()
    leaf_priv = Ed25519PrivateKey.generate()
    iss = "https://auth.example.com"
    anchor = TrustAnchor(iss=iss, jwk=ed25519_public_jwk(root_priv))
    root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
        iat=t0 - 10,
        exp=t0 + 600,
    )
    bridge_hist = AatVouchBridge.from_root_token(
        root,
        trust_anchors=[anchor],
        job_body={
            "title": "Historical job",
            "endsIn": 600,
            "lines": [{"action": "crm_lookup", "max": 5}],
        },
        now=t0,
    )
    pop_hist = sign_pop_jwt(root, leaf_priv, tool="crm_lookup", args={"customer_id": "c1"}, iat=t0)
    dec_hist = bridge_hist.authorize(
        [root],
        pop_hist,
        tool="crm_lookup",
        args_json='{"customer_id": "c1"}',
        now=t0,
        issue_vouch_credential=True,
    )
    assert dec_hist.allowed and dec_hist.vouch_credential is not None

    # Finding 4: Backward clock jitter / out-of-order timestamps (t0 + 100 then t0 + 50).
    pop_later = sign_pop_jwt(
        root, leaf_priv, tool="crm_lookup", args={"customer_id": "c2"}, iat=t0 + 100
    )
    dec_later = bridge_hist.authorize(
        [root],
        pop_later,
        tool="crm_lookup",
        args_json='{"customer_id": "c2"}',
        now=t0 + 100,
        issue_vouch_credential=True,
    )
    assert dec_later.allowed and dec_later.vouch_credential is not None

    pop_earlier = sign_pop_jwt(
        root, leaf_priv, tool="crm_lookup", args={"customer_id": "c3"}, iat=t0 + 50
    )
    dec_earlier = bridge_hist.authorize(
        [root],
        pop_earlier,
        tool="crm_lookup",
        args_json='{"customer_id": "c3"}',
        now=t0 + 50,
        issue_vouch_credential=True,
    )
    assert dec_earlier.allowed and dec_earlier.vouch_credential is not None

    # Finding 2: Sub-second clock in leaf's final second with issue_vouch_credential=True
    # must succeed cleanly (no unhandled ValueError after mutating JobStore / replay_store).
    short_root = mint_root_token(
        root_priv,
        iss=iss,
        holder_jwk=ed25519_public_jwk(leaf_priv),
        tools={"crm_lookup": {"customer_id": {"constraint_type": "wildcard"}}},
        iat=t0 - 10,
        exp=t0 + 1,
    )

    def subsec_clock() -> datetime:
        return datetime.fromtimestamp(t0 + 0.7, tz=timezone.utc)

    bridge_subsec = AatVouchBridge.from_root_token(
        short_root,
        trust_anchors=[anchor],
        job_body={
            "title": "Subsecond leaf expiry",
            "endsIn": 60,
            "lines": [{"action": "crm_lookup", "max": 5}],
        },
        clock=subsec_clock,
    )
    pop_subsec = sign_pop_jwt(
        short_root, leaf_priv, tool="crm_lookup", args={"customer_id": "c1"}, iat=t0
    )
    dec_subsec = bridge_subsec.authorize(
        [short_root],
        pop_subsec,
        tool="crm_lookup",
        args_json='{"customer_id": "c1"}',
        issue_vouch_credential=True,
    )
    assert dec_subsec.allowed and dec_subsec.vouch_credential is not None

    # Finding 3: Lone UTF-16 surrogates in compact JWS strings return clean DENY / ValueError.
    surrogate_tok = "\ud800.b.c"
    res_2a = verify_presentation(
        [surrogate_tok],
        pop_hist,
        trust_anchors=[anchor],
        tool="crm_lookup",
        args_json='{"customer_id": "c1"}',
        now=t0,
    )
    assert res_2a.verdict == "DENY" and res_2a.step == "2a"

    res_7a = verify_presentation(
        [root],
        surrogate_tok,
        trust_anchors=[anchor],
        tool="crm_lookup",
        args_json='{"customer_id": "c1"}',
        now=t0,
    )
    assert res_7a.verdict == "DENY" and res_7a.step == "7a"

    with pytest.raises(ValueError, match="UTF-8"):
        verify_root_token(surrogate_tok, trust_anchors=[anchor], now=t0)

    # Finding 5a: Huge integer >4300 digits returns False in is_admissible_number (no ValueError).
    assert not is_admissible_number(10**5000)
    assert not is_admissible_number(-(10**5000))

    # Finding 5b: Tuple containing non-string-keyed dict is rejected instead of coercing key.
    with pytest.raises(ValueError, match="keys must be strings"):
        sign_pop_jwt(root, leaf_priv, tool="crm_lookup", args={"items": ({1: "a"},)}, iat=t0)
    res_tuple = verify_presentation(
        [root],
        pop_hist,
        trust_anchors=[anchor],
        tool="crm_lookup",
        args={"items": ({1: "a"},)},
        now=t0,
    )
    assert (
        res_tuple.verdict == "DENY"
        and res_tuple.step == "6b"
        and "keys must be strings" in (res_tuple.reason or "")
    )

    # Finding 5c: derive_token against malformed parent constraint raises ValueError (never KeyError).
    bad_parent_payload = {
        "jti": "bad-parent",
        "iss": iss,
        "iat": t0 - 10,
        "exp": t0 + 600,
        "del_depth": 0,
        "del_max_depth": 3,
        "cnf": {"jwk": ed25519_public_jwk(leaf_priv)},
        "authorization_details": [
            {
                "type": AAT_AUTH_DETAIL_TYPE,
                "tools": {"crm_lookup": {"customer_id": {"constraint_type": "exact"}}},
            }
        ],
    }
    bad_parent = _raw_jws(
        root_priv,
        json.dumps({"alg": "Ed25519", "typ": AAT_TYP}),
        json.dumps(bad_parent_payload),
    )
    with pytest.raises(ValueError, match="parent constraints invalid"):
        derive_token(
            bad_parent,
            leaf_priv,
            holder_jwk=ed25519_public_jwk(Ed25519PrivateKey.generate()),
            tools={"crm_lookup": {"customer_id": {"constraint_type": "exact", "value": "c1"}}},
            iat=t0,
            exp=t0 + 300,
        )


def test_readme_quickstart_code_executes_cleanly():
    readme = Path(__file__).resolve().parents[1] / "README.md"
    text = readme.read_text(encoding="utf-8")
    match = re.search(r"```python\n(.*?)\n```", text, flags=re.DOTALL)
    assert match is not None, "README.md missing Python quickstart block"
    ns: Dict[str, Any] = {}
    exec(compile(match.group(1), str(readme), "exec"), ns, ns)
    assert ns["decision"].allowed


# ---------------------------------------------------------------------------
# 3. Official 229-vector AAT -02 conformance suite (committed, gzipped)
# ---------------------------------------------------------------------------

_VECTORS_GZ = Path(__file__).resolve().parents[1] / "vectors" / "aat-jws-vectors.json.gz"


def test_official_aat02_jws_229_vectors(tmp_path):
    import gzip

    suite_path = tmp_path / "aat-jws-vectors.json"
    suite_path.write_bytes(gzip.decompress(_VECTORS_GZ.read_bytes()))

    summary = run_suite(suite_path)
    assert summary["suite_sha256"] == EXPECTED_SUITE_SHA256
    assert summary["total"] == 229
    assert summary["agree"] == 229
    assert summary["differ"] == 0
    assert summary["same_step"] == 175
    assert summary["deny_agreed"] == 175
    assert summary["replay_errors"] == 0
