"""Adversarial tests for delegation attenuation, the signer's chain building and
executable caveats: null and malformed bounds, unsafe resources, exact rates,
strict times, deep and oversized input, and malformed caveat chains."""

import copy
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jwcrypto import jwk

from vouch.crypto import data_integrity, multikey
from vouch.delegation.attenuation import (
    MAX_CHAIN_BYTES,
    chain_budget_exceeded,
    effective_capability,
    encoded_size,
    first_broader_step,
    json_nesting_exceeds,
    non_expansion,
    parse_duration_seconds,
    resource_is_unsafe,
    resource_within,
    validate_chain,
    validate_chain_json,
)
from vouch.profiles.reasoning.caveats import (
    REASON_BROKEN_CHAIN,
    REASON_BUDGET_EXCEEDED,
    REASON_INVALID_LINK_PROOF,
    REASON_MALFORMED_CAVEAT,
    REASON_MALFORMED_LINK,
    CaveatError,
    _digest,
    build_capability,
    chain_caveats,
    evaluate_caveat,
    value_ceiling,
    verify_capability,
)
from vouch.signer import Signer, _is_sub_resource
from vouch.verifier import verify_delegation_chain

T = datetime(2026, 11, 10, 0, 0, tzinfo=timezone.utc)
NOW = T + timedelta(minutes=5)
NOW_ISO = "2026-04-26T10:00:00Z"
CAL = "https://calendar.example.com/team"


def _deep(levels):
    value = "x"
    for _ in range(levels):
        value = [value]
    return value


def _signer(name):
    seed = hashlib.sha256(f"delegation-hardening:{name}".encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    mk = multikey.encode_ed25519_public(raw)
    return Signer(private_key=jwk.JWK.from_pyca(priv).export_private(), did="did:key:" + mk), mk


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

RESOURCE_TABLE = [
    (CAL, CAL, True),
    (CAL + "/events", CAL, True),
    (CAL + "/", CAL, True),
    (CAL, CAL + "/", True),
    (CAL + "2", CAL, False),
    ("https://calendar.example.com", CAL, False),
    (CAL + "/../admin", CAL, False),
    (CAL + "/./events", CAL, False),
    (CAL + "/%2e%2e/admin", CAL, False),
    (CAL + "/%2E./admin", CAL, False),
    (CAL + "/..\\admin", CAL, False),
    (CAL + "/x%2fy", CAL, False),
    (CAL + "/x%5Cy", CAL, False),
    (CAL + "/.\t./admin", CAL, False),
    (CAL + "/a\x00b", CAL, False),
    (CAL + "/..?q=1", CAL, False),
    (CAL + "/..#frag", CAL, False),
    (CAL + "/file..txt", CAL, True),
    (CAL + "/.well-known", CAL, True),
    (CAL + "/b?path=../c", CAL, True),
]


@pytest.mark.parametrize("child,parent,expected", RESOURCE_TABLE)
def test_resource_rule(child, parent, expected):
    assert resource_within(child, parent) is expected


@pytest.mark.parametrize("child,parent,expected", RESOURCE_TABLE)
def test_signer_uses_the_verifier_resource_rule(child, parent, expected):
    assert _is_sub_resource(child, parent) is expected


def test_resource_is_unsafe_reads_only_the_path_for_dot_segments():
    assert resource_is_unsafe("https://x/a/..") is True
    assert resource_is_unsafe("https://x/a?x=..") is False
    assert resource_is_unsafe("https://x/a?x=%2F") is True  # %2F anywhere is refused


# ---------------------------------------------------------------------------
# Durations and rates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,seconds",
    [
        ("PT1H", 3600),
        ("P1D", 86400),
        ("P1M", 2_592_000),
        ("P1DT1H1M1S", 90061),
        ("PT9007199254740991S", 9007199254740991),
    ],
)
def test_duration_valid(text, seconds):
    assert parse_duration_seconds(text) == seconds


@pytest.mark.parametrize(
    "text",
    [
        "",
        "P",
        "PT",
        "P1DT",
        "PT1H1H",
        "PT1M1H",
        "P1H",
        "pt1h",
        "PT١H",
        "PT１H",
        "PT9007199254740992S",
        "P" + "9" * 400 + "D",
        "P" + "9" * 5000 + "D",
        "P1Y",
        "P1W",
        "PT-1H",
        "PT1.5H",
        " PT1H",
        "PT1H\n",
        3600,
        None,
    ],
)
def test_duration_invalid(text):
    with pytest.raises(ValueError):
        parse_duration_seconds(text)


def _rate_link(limit, window):
    return {"intent": {}, "rate": {"limit": limit, "window": window}}


def test_rate_compares_exactly_without_epsilon():
    assert non_expansion(_rate_link(0, "PT1H"), _rate_link(1, "P12000D")) == "rate"
    big = 9007199254740991
    assert non_expansion(_rate_link(big, "PT1S"), _rate_link(big, "PT1S")) is None


@pytest.mark.parametrize(
    "child,window,expected",
    [
        (240, "P1D", False),  # same average, but all 240 can land in one hour
        (10, "P1D", True),  # a longer window may keep the parent's limit
        (11, "P1D", False),
        (1, "PT1M", False),  # 60 in an hour
        (2, "PT12M", True),  # 10 in an hour
        (3, "PT12M", False),  # 15 in an hour
        (6, "PT40M", False),  # two 40-minute windows fit in an hour: 12
        (5, "PT30M", True),
        (10, "PT1H", True),
        (0, "PT1S", True),
    ],
)
def test_rate_never_allows_a_burst_the_parent_forbids(child, window, expected):
    from vouch.delegation.attenuation import rate_within

    secs = parse_duration_seconds(window)
    assert rate_within(child, secs, 10, 3600) is expected
    verdict = non_expansion(_rate_link(10, "PT1H"), _rate_link(child, window))
    assert (verdict is None) is expected


def test_rate_product_past_int64_is_exact():
    from vouch.delegation.attenuation import rate_within

    big = 9007199254740991
    assert rate_within(big, 1, big, big) is False
    assert rate_within(1, 1, big, big) is True


# ---------------------------------------------------------------------------
# Null, malformed and inherited bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dim", ["action", "target", "resource"])
def test_null_intent_dimension_is_refused_on_a_child(dim):
    parent = {"intent": {"action": "read", "target": "t", "resource": CAL}}
    child = {"intent": {dim: None}}
    assert non_expansion(parent, child) == dim


@pytest.mark.parametrize(
    "key,dim",
    [("rate", "rate"), ("policy", "policy"), ("validFrom", "time"), ("validUntil", "time")],
)
def test_null_top_level_dimension_is_refused_on_a_child(key, dim):
    assert non_expansion({"intent": {}}, {"intent": {}, key: None}) == dim


def test_malformed_parent_bound_refuses_even_when_the_child_inherits():
    parent = {"intent": {"action": ["read", 1]}}
    assert non_expansion(parent, {"intent": {}}) == "action"
    assert first_broader_step([parent]) == "action"


def test_deep_policy_is_refused_without_recursion_error():
    view = {"intent": {"action": "read"}, "policy": {"blob": _deep(5000)}}
    assert first_broader_step([view, view]) == "policy"
    assert non_expansion(view, {"intent": {}}) == "policy"


def test_effective_capability_ignores_a_chain_that_is_not_a_list():
    cred = {"credentialSubject": {"intent": {"action": "read"}, "delegationChain": {"0": {}}}}
    assert effective_capability(cred)["intent"] == {"action": "read"}


# ---------------------------------------------------------------------------
# Budgets and the JSON boundary
# ---------------------------------------------------------------------------


def test_nesting_check_is_iterative():
    assert json_nesting_exceeds(_deep(100_000)) is True
    assert json_nesting_exceeds(_deep(128)) is False
    assert json_nesting_exceeds(_deep(129)) is True


def test_no_default_depth_limit_but_a_size_guard():
    small = [{"issuer": "a", "subject": "a"}] * 1000
    assert chain_budget_exceeded(small) is None
    assert chain_budget_exceeded(small, max_depth=999) == "depth"
    big = [{"issuer": "a", "subject": "a", "note": "x" * MAX_CHAIN_BYTES}]
    assert chain_budget_exceeded(big) == "size"


def test_encoded_size_counts_utf8_bytes():
    assert encoded_size(["é"]) == len('["é"]'.encode("utf-8"))


@pytest.mark.parametrize("value", [[{1, 2}], [float("nan")], [float("inf")], _deep(200)])
def test_encoded_size_refuses_non_json(value):
    with pytest.raises(ValueError):
        encoded_size(value)


def _link(i, s, **extra):
    link = {
        "issuer": i,
        "subject": s,
        "intent": {"action": "read"},
        "validFrom": "2026-04-26T09:00:00Z",
        "validUntil": "2026-04-26T12:00:00Z",
    }
    link.update(extra)
    return link


def test_validate_chain_python_api_refuses_bad_options():
    chain = [_link("r", "a")]
    assert validate_chain(chain, now_iso=NOW_ISO)["valid"] is True
    assert validate_chain(chain, now_iso=NOW_ISO, trusted_roots=("r",))["valid"] is True
    for kwargs in (
        {"clock_skew_seconds": True},
        {"clock_skew_seconds": 121},
        {"trusted_roots": {"r"}},
        {"trusted_roots": "r"},
        {"revoked_indices": [True]},
        {"budget": {"maxDepth": False}},
    ):
        verdict = validate_chain(chain, now_iso=NOW_ISO, **kwargs)
        assert verdict["code"] == "malformed_delegation", kwargs
    assert validate_chain(chain, now_iso="2026-04-26T10:00:00")["code"] == "malformed_delegation"


def test_validate_chain_refuses_deep_values_cleanly():
    chain = [_link("r", "a", policy={"blob": _deep(5000)})]
    assert validate_chain(chain, now_iso=NOW_ISO)["code"] == "malformed_delegation"
    text = '{"chain": ' + "[" * 200_000 + "]" * 200_000 + "}"
    assert json.loads(validate_chain_json(text))["code"] == "malformed_delegation"


def test_validate_chain_json_refuses_huge_integers_and_constants():
    for text in (
        '{"chain": [], "budget": {"maxDepth": ' + "9" * 5000 + "}}",
        '{"chain": [{"issuer": "r", "subject": "a", "rate": {"limit": NaN}}]}',
        '{"chain": [{"issuer": "r", "subject": "a", "policy": {"m": -Infinity}}]}',
    ):
        assert json.loads(validate_chain_json(text))["code"] == "malformed_delegation"
    assert json.loads(validate_chain_json(b"null"))["code"] == "malformed_delegation"
    assert json.loads(validate_chain_json(None))["code"] == "malformed_delegation"


def _random_value(rng, depth=0):
    roll = rng.random()
    if depth > 6 or roll < 0.35:
        return rng.choice(
            [
                None,
                True,
                False,
                0,
                -1,
                1.5,
                2.0,
                2**60,
                "",
                "read",
                "PT1H",
                "P" + "9" * 30 + "D",
                "2026-04-26T10:00:00Z",
                "2026-02-31T00:00:00Z",
                CAL + "/../x",
                "\x00",
            ]
        )
    if roll < 0.65:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    keys = [
        "issuer",
        "subject",
        "intent",
        "action",
        "target",
        "resource",
        "rate",
        "limit",
        "window",
        "policy",
        "maxSpend",
        "amount",
        "validFrom",
        "validUntil",
        "chain",
        "trustedRoots",
        "revokedIndices",
        "budget",
        "maxDepth",
        "nowIso",
        "clockSkewSeconds",
    ]
    return {rng.choice(keys): _random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def test_validate_chain_json_never_raises_on_random_requests():
    rng = random.Random(20261129)
    base = json.loads(json.dumps([_link("r", "a"), _link("a", "b")]))
    for _ in range(3000):
        if rng.random() < 0.5:
            request = _random_value(rng)
        else:
            chain = copy.deepcopy(base)
            target = rng.choice(chain)
            container = target if rng.random() < 0.5 else target["intent"]
            container[rng.choice(["action", "resource", "rate", "policy", "validUntil", "x"])] = (
                _random_value(rng)
            )
            request = {"chain": chain, "nowIso": NOW_ISO}
        verdict = json.loads(validate_chain_json(json.dumps(request)))
        assert isinstance(verdict["valid"], bool)


# ---------------------------------------------------------------------------
# Signer chain building
# ---------------------------------------------------------------------------


@pytest.fixture()
def grant_and_agent():
    root, _ = _signer("root")
    agent, _ = _signer("agent")
    grant = root.sign(
        intent={"action": "read", "target": "calendar", "resource": CAL, "delegatee": agent.did},
        valid_from=T,
        valid_seconds=86400,
    )
    return root, agent, grant


def test_signer_refuses_a_dot_segment_child(grant_and_agent):
    _, agent, grant = grant_and_agent
    for res in (CAL + "/../admin", CAL + "/%2e%2e/admin", CAL + "/..%2Fadmin"):
        with pytest.raises(ValueError, match="resource-narrowing"):
            agent.sign(
                action="read",
                target="calendar",
                resource=res,
                parent_credential=grant,
                valid_from=T,
            )


def test_signer_refuses_a_child_that_writes_null(grant_and_agent):
    _, agent, grant = grant_and_agent
    with pytest.raises(ValueError, match="non-expansion"):
        agent.sign(
            intent={"action": "read", "target": "calendar", "resource": CAL, "rate": None},
            parent_credential=grant,
            valid_from=T,
        )


def test_signer_refuses_a_naive_valid_from(grant_and_agent):
    _, agent, grant = grant_and_agent
    with pytest.raises(ValueError):
        agent.sign(
            action="read",
            target="calendar",
            resource=CAL,
            parent_credential=grant,
            valid_from=datetime(2026, 11, 10, 1, 0),
        )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda g: g.__setitem__("validUntil", "2026-11-11 00:00:00Z"),
        lambda g: g.__setitem__("validUntil", "2026-11-11T00:00:00"),
        lambda g: g.__setitem__("credentialSubject", "x"),
        lambda g: g["credentialSubject"].__setitem__("delegationChain", {"0": {}}),
    ],
)
def test_signer_refuses_a_malformed_parent(grant_and_agent, mutate):
    _, agent, grant = grant_and_agent
    bad = copy.deepcopy(grant)
    mutate(bad)
    with pytest.raises(ValueError):
        agent.sign(
            action="read", target="calendar", resource=CAL, parent_credential=bad, valid_from=T
        )


def test_trailing_slash_parent_round_trips():
    _now = datetime.now(timezone.utc)
    root, _ = _signer("root-slash")
    agent, _ = _signer("agent-slash")
    grant = root.sign(
        intent={"action": "read", "target": "c", "resource": CAL + "/", "delegatee": agent.did},
        valid_from=_now,
        valid_seconds=86400,
    )
    child = agent.sign(
        action="read", target="c", resource=CAL, parent_credential=grant, valid_from=_now
    )
    assert (
        verify_delegation_chain(child, now=_now + timedelta(minutes=1), trusted_roots=[root.did])
        is None
    )


def test_long_signed_chain_has_no_depth_limit():
    _now = datetime.now(timezone.utc)
    from vouch import grant_chain

    signers = [_signer(f"hop-{i}")[0] for i in range(8)]
    grants = [
        signers[0].sign(
            intent={"action": "read", "target": "c", "resource": CAL, "delegatee": signers[1].did},
            valid_from=_now,
            valid_seconds=86400,
        )
    ]
    resource = CAL
    for i in range(1, 8):
        resource += f"/h{i}"
        intent = {"action": "read", "target": "c", "resource": resource}
        if i < 7:
            intent["delegatee"] = signers[i + 1].did
        cred = signers[i].sign(intent=intent, parent_credential=grants, valid_from=_now)
        if i < 7:
            grants = grant_chain(grants, cred)
    assert len(cred["credentialSubject"]["delegationChain"]) == 7
    assert (
        verify_delegation_chain(
            cred, now=_now + timedelta(minutes=1), trusted_roots=[signers[0].did]
        )
        is None
    )


# ---------------------------------------------------------------------------
# Executable caveats
# ---------------------------------------------------------------------------


@pytest.fixture()
def parties():
    ceo, ceo_mk = _signer("ceo")
    mgr, mgr_mk = _signer("mgr")
    agent, agent_mk = _signer("agent-cav")
    keys = {ceo.get_did(): ceo_mk, mgr.get_did(): mgr_mk, agent.get_did(): agent_mk}
    root = build_capability(
        ceo,
        to=mgr.get_did(),
        attenuation={"action": "refund", "resource": "/orders"},
        caveats=[value_ceiling("cap", limit=100)],
        valid_from=T,
    )
    return ceo, mgr, agent, keys, root


def _resign(link, signer, purpose="assertionMethod"):
    link = copy.deepcopy(link)
    link.pop("proof", None)
    link["proof"] = data_integrity.build_proof(
        link, signer._raw_priv, signer.verification_method_id(), proof_purpose=purpose
    )
    return link


def _verify(chain, keys, ctx, ceo, **kw):
    return verify_capability(chain, keys.get, ctx, root_issuer=ceo.get_did(), now=NOW, **kw)


def test_caveat_chain_inherits_bounds_across_a_link_that_omits_them(parties):
    ceo, mgr, agent, keys, root = parties
    mid = build_capability(mgr, to=mgr.get_did(), attenuation={}, parent=root, valid_from=T)
    leaf = build_capability(
        mgr,
        to=agent.get_did(),
        attenuation={"action": ["refund", "wire"], "resource": "/"},
        parent=mid,
        valid_from=T,
    )
    assert _verify([root, mid, leaf], keys, {"amount": 5}, ceo) == "scope_exceeds_parent:action"


def test_caveat_chain_refuses_null_bounds(parties):
    ceo, mgr, agent, keys, root = parties
    mid = build_capability(
        mgr, to=mgr.get_did(), attenuation={"action": None}, parent=root, valid_from=T
    )
    leaf = build_capability(
        mgr, to=agent.get_did(), attenuation={"action": "wire"}, parent=mid, valid_from=T
    )
    assert _verify([root, mid, leaf], keys, {"amount": 5}, ceo) == "scope_exceeds_parent:action"


def _child(mgr, agent, root, **subject_over):
    child = build_capability(
        mgr, to=agent.get_did(), attenuation={"action": "refund"}, parent=root, valid_from=T
    )
    child["credentialSubject"].update(subject_over)
    return _resign(child, mgr)


@pytest.mark.parametrize(
    "over,reason",
    [
        ({"caveats": [{"id": {"x": 1}, "type": "value_ceiling"}]}, REASON_MALFORMED_LINK),
        ({"caveats": {"a": 1}}, REASON_MALFORMED_LINK),
        ({"caveats": [{"id": "k", "type": "value_ceiling"}]}, REASON_MALFORMED_LINK),
        (
            {
                "caveats": [
                    {"id": "k", "type": "value_ceiling", "params": {"field": "a", "max": "9"}}
                ]
            },
            REASON_MALFORMED_LINK,
        ),
        ({"caveats": ["k"]}, REASON_MALFORMED_LINK),
        ({"parent": "x"}, REASON_BROKEN_CHAIN),
        ({"attenuation": "refund"}, REASON_MALFORMED_LINK),
        ({"attenuation": {"resource": "/orders/../admin"}}, "scope_exceeds_parent:resource"),
    ],
)
def test_malformed_caveat_links_refuse_cleanly(parties, over, reason):
    ceo, mgr, agent, keys, root = parties
    assert _verify([root, _child(mgr, agent, root, **over)], keys, {"amount": 5}, ceo) == reason


def test_links_that_are_not_capability_objects_refuse_cleanly(parties):
    ceo, mgr, agent, keys, root = parties
    assert _verify([root, "x"], keys, {"amount": 5}, ceo) == REASON_INVALID_LINK_PROOF
    odd_type = dict(root, type=5)
    assert _verify([odd_type], keys, {"amount": 5}, ceo) == REASON_INVALID_LINK_PROOF


def test_caveat_link_signed_for_another_purpose_is_refused(parties):
    ceo, mgr, agent, keys, root = parties
    other = _resign(root, ceo, purpose="authentication")
    assert _verify([other], keys, {"amount": 5}, ceo) == REASON_INVALID_LINK_PROOF


@pytest.mark.parametrize(
    "valid_until",
    ["2026-11-10 01:00:00Z", "2026-11-10T01:00:00", "2026-11-10T00:00:00Z", 5],
)
def test_caveat_link_times_follow_the_strict_grammar(parties, valid_until):
    ceo, mgr, agent, keys, root = parties
    root = dict(root, validFrom="2026-11-10T00:00:01Z", validUntil=valid_until)
    assert _verify([_resign(root, ceo)], keys, {"amount": 5}, ceo) == REASON_MALFORMED_LINK


def test_caveat_chain_rejects_naive_now_and_bad_skew(parties):
    ceo, mgr, agent, keys, root = parties
    with pytest.raises(CaveatError):
        verify_capability([root], keys.get, {}, now=datetime(2026, 11, 10, 0, 5))
    with pytest.raises(CaveatError):
        verify_capability([root], keys.get, {}, now=NOW, clock_skew_seconds=121)
    with pytest.raises(CaveatError):
        verify_capability([root], keys.get, "ctx", now=NOW)
    with pytest.raises(CaveatError):
        build_capability(ceo, to=mgr.get_did(), attenuation={}, valid_from=datetime(2026, 1, 1))


def test_caveat_chain_refuses_deep_and_oversized_links(parties):
    ceo, mgr, agent, keys, root = parties
    deep = dict(root)
    deep["credentialSubject"] = dict(root["credentialSubject"], attenuation={"policy": _deep(5000)})
    assert _verify([deep], keys, {"amount": 5}, ceo) == REASON_MALFORMED_LINK
    big = dict(root, note="x" * (MAX_CHAIN_BYTES + 1))
    assert _verify([big], keys, {"amount": 5}, ceo) == REASON_BUDGET_EXCEEDED


def test_descendant_caveats_are_never_dropped(parties):
    ceo, mgr, agent, keys, root = parties
    reuse = build_capability(
        mgr,
        to=agent.get_did(),
        attenuation={"action": "refund"},
        caveats=[value_ceiling("cap", limit=10), {"type": "flag_true", "params": {"field": "ok"}}],
        parent=root,
        valid_from=T,
    )
    cavs = chain_caveats([root, reuse])
    assert len(cavs) == 3
    scope = {"action": "refund", "resource": "/orders"}
    assert _verify([root, reuse], keys, dict(scope, amount=50, ok=True), ceo) == "caveat_denied:cap"
    assert _verify([root, reuse], keys, dict(scope, amount=5, ok=False), ceo) == "caveat_denied"
    assert _verify([root, reuse], keys, dict(scope, amount=5, ok=True), ceo) is None
    same = build_capability(
        mgr,
        to=agent.get_did(),
        attenuation={"action": "refund"},
        caveats=[value_ceiling("cap", limit=100)],
        parent=root,
        valid_from=T,
    )
    assert len(chain_caveats([root, same])) == 1


def test_id_less_caveats_on_one_link_are_all_evaluated(parties):
    ceo, mgr, agent, keys, _ = parties
    root = build_capability(
        ceo,
        to=mgr.get_did(),
        attenuation={"action": "refund"},
        caveats=[
            {"type": "flag_true", "params": {"field": "shipped"}},
            {"type": "value_ceiling", "params": {"field": "amount", "max": 100}},
        ],
        valid_from=T,
    )
    ctx = {"action": "refund", "shipped": True}
    assert _verify([root], keys, dict(ctx, amount=10**6), ceo) == "caveat_denied"
    assert _verify([root], keys, dict(ctx, amount=10), ceo) is None


@pytest.mark.parametrize(
    "ctx,reason",
    [
        ({"amount": 5, "action": "wire", "resource": "/orders"}, "outside_capability:action"),
        ({"amount": 5, "action": 7, "resource": "/orders"}, "outside_capability:action"),
        ({"amount": 5, "action": "refund", "resource": "/admin"}, "outside_capability:resource"),
        (
            {"amount": 5, "action": "refund", "resource": "/orders/../admin"},
            "outside_capability:resource",
        ),
        ({"amount": 5, "action": "refund", "resource": "/orders/42"}, None),
        ({"amount": 5, "resource": "/orders"}, "context_missing:action"),
        ({"amount": 5, "action": "refund"}, "context_missing:resource"),
        ({"amount": 5}, "context_missing:action"),
    ],
)
def test_context_action_and_resource_are_checked(parties, ctx, reason):
    ceo, mgr, agent, keys, root = parties
    assert _verify([root], keys, ctx, ceo) == reason


def test_inherited_scope_binds_the_context(parties):
    ceo, mgr, agent, keys, root = parties
    leaf = build_capability(mgr, to=agent.get_did(), attenuation={}, parent=root, valid_from=T)
    ctx = {"amount": 5, "action": "wire", "resource": "/orders"}
    assert _verify([root, leaf], keys, ctx, ceo) == "outside_capability:action"
    assert _verify([root, leaf], keys, {"amount": 5}, ceo) == "context_missing:action"


@pytest.mark.parametrize(
    "cav,ctx,expected",
    [
        (
            {"id": "a", "type": "value_ceiling", "params": {"field": "amount"}},
            {},
            REASON_MALFORMED_CAVEAT,
        ),
        ({"id": "a", "type": "value_ceiling", "params": "x"}, {}, REASON_MALFORMED_CAVEAT),
        ({"id": 5, "type": "flag_true", "params": {"field": "f"}}, {}, REASON_MALFORMED_CAVEAT),
        (
            {"id": "a", "type": "value_ceiling", "params": {"field": "amount", "max": 1}},
            {},
            "caveat_denied:a",
        ),
        (
            {"id": "a", "type": "value_ceiling", "params": {"field": "amount", "max": 1}},
            {"amount": True},
            "caveat_denied:a",
        ),
        (
            {"id": "a", "type": "allowlist", "params": {"field": "r", "values": [1]}},
            {"r": True},
            "caveat_denied:a",
        ),
        (
            {"id": "a", "type": "allowlist", "params": {"field": "r", "values": [1]}},
            {"r": 1.0},
            None,
        ),
        (
            {"id": "a", "type": "time_window", "params": {"field": "h", "start": 9, "end": 17}},
            {"h": "10"},
            "caveat_denied:a",
        ),
    ],
)
def test_evaluate_caveat_never_raises(cav, ctx, expected):
    allow, reason = evaluate_caveat(cav, ctx)
    assert allow is (expected is None)
    assert reason == expected


def test_digest_still_pins_the_parent(parties):
    ceo, mgr, agent, keys, root = parties
    child = build_capability(
        mgr, to=agent.get_did(), attenuation={"action": "refund"}, parent=root, valid_from=T
    )
    assert child["credentialSubject"]["parent"]["digest"] == _digest(root)


# ---------------------------------------------------------------------------
# Round 2: trusted starts, resolvers, link proofs, the JSON boundary
# ---------------------------------------------------------------------------


def test_caveat_roots_are_checked_before_any_key_is_resolved(parties):
    ceo, mgr, agent, keys, root = parties
    asked = []

    def resolver(did):
        asked.append(did)
        return keys.get(did)

    ctx = {"action": "refund", "resource": "/orders", "amount": 5}
    assert verify_capability([root], resolver, ctx, now=NOW) == (
        "the chain's starting point is not trusted: pass trusted roots"
    )
    assert verify_capability([root], resolver, ctx, now=NOW, root_issuer=mgr.get_did()) == (
        "unrooted_capability"
    )
    stranger = build_capability(
        agent, to=agent.get_did(), attenuation={"action": "refund"}, parent=root, valid_from=T
    )
    assert (
        verify_capability([root, stranger], resolver, ctx, root_issuer=ceo.get_did(), now=NOW)
        == "not_delegatee"
    )
    assert asked == []
    with pytest.raises(CaveatError):
        verify_capability([root], resolver, ctx, now=NOW, trusted_roots="did:web:x")
    with pytest.raises(CaveatError):
        verify_capability([root], resolver, ctx, now=NOW, trusted_roots=["not a root"])


def test_caveat_key_resolver_failures_refuse(parties):
    ceo, mgr, agent, keys, root = parties
    ctx = {"action": "refund", "resource": "/orders", "amount": 5}

    def raises(did):
        raise KeyError(did)

    other_mk = _signer("someone-else")[1]
    assert verify_capability([root], raises, ctx, root_issuer=ceo.get_did(), now=NOW) == (
        REASON_INVALID_LINK_PROOF
    )
    # did:key: the resolver must answer with the DID's own key, or not at all.
    assert verify_capability(
        [root], lambda d: other_mk, ctx, root_issuer=ceo.get_did(), now=NOW
    ) == (REASON_INVALID_LINK_PROOF)
    assert (
        verify_capability([root], lambda d: None, ctx, root_issuer=ceo.get_did(), now=NOW) is None
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda link: link["proof"].__setitem__("created", 5),
        lambda link: link["proof"].__setitem__("created", "2026-11-10 00:00:00Z"),
        lambda link: link["proof"].__setitem__("expires", None),
        lambda link: link["proof"].__setitem__("expires", "2026-11-09T00:00:00Z"),
        lambda link: link["proof"].__setitem__("expires", "soon"),
        lambda link: link["proof"].__setitem__("cryptosuite", "eddsa-rdfc-2022"),
        lambda link: link["proof"].__setitem__("type", "Ed25519Signature2020"),
        lambda link: link.__setitem__("proof", [link["proof"]]),
    ],
)
def test_caveat_link_proofs_follow_the_proof_rules(parties, mutate):
    ceo, mgr, agent, keys, root = parties
    link = copy.deepcopy(root)
    link.pop("proof")
    link["proof"] = data_integrity.build_proof(
        link, ceo._raw_priv, ceo.verification_method_id(), created=T
    )
    mutate(link)
    ctx = {"action": "refund", "resource": "/orders", "amount": 5}
    assert _verify([link], keys, ctx, ceo) == REASON_INVALID_LINK_PROOF


def test_caveat_null_caveats_are_malformed(parties):
    ceo, mgr, agent, keys, root = parties
    child = _child(mgr, agent, root, caveats=None)
    ctx = {"action": "refund", "resource": "/orders", "amount": 5}
    assert _verify([root, child], keys, ctx, ceo) == REASON_MALFORMED_LINK


def test_json_boundary_refuses_raw_surrogates_and_bad_bytes():
    link = json.dumps(_link("r", "a"))[:-1]
    text = '{"chain": [' + link + ', "note": "\ud800"}], "nowIso": "' + NOW_ISO + '"}'
    assert json.loads(validate_chain_json(text))["code"] == "malformed_delegation"
    raw = ('{"chain": [' + link + '], "nowIso": "' + NOW_ISO + '"}').encode() + b"\xff"
    assert json.loads(validate_chain_json(raw))["code"] == "malformed_delegation"
    with pytest.raises(ValueError):
        encoded_size(["\ud800"])
