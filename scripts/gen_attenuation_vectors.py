#!/usr/bin/env python3
"""
Maintain test-vectors/delegation-attenuation/vector.json.

The base cases were authored with the Rust core, which owns the request/verdict
schema (core::attenuation). This script adds, or replaces by name, the cases for
numeric policy direction, spend caps, and inherited dimensions, then rewrites
the file. It is idempotent: running it twice produces the same bytes.

Numeric policy rule (Specification 9.3, policy dimension):
  - "max" followed by an ASCII uppercase letter, an ASCII digit, "_" or nothing
    (maxSpend, max_calls, max) is a ceiling: the child may lower it, never raise it;
  - "min" by the same rule (minScore, min_age, min) is a floor: the child may
    raise it, never lower it;
  - any other numeric key (minutesPerDay, maximumSpend, MAXspend) must be
    restated unchanged.
Currency: under a policy that names a currency, a link that states an amount
states the same intent.currency (reason currency_mismatch). A link that
fails an earlier check (action, target, resource, time, rate or a weaker
policy) is refused for that, with no reason.
Spend: a child whose intent carries `amount` may not exceed the parent's
`policy.maxSpend`. Inheritance: a dimension a link omits is inherited from its
parent, so a later link is compared against the inherited value.

It also adds the hardening cases for the rules every language shares: a
dimension written as null or with the wrong type, a malformed parent bound,
unsafe resources (dot segments, backslash, %2F, %5C, control characters), exact
integer rate comparison, integer-only budget numbers, the trustedRoot shapes,
the strict time grammar, JSON equality in policies, nesting and size guards, and
a long chain that stays valid because there is no fixed depth limit.

Two optional case fields let a runner build requests that a plain `request`
object cannot hold:
  - `requestJson`: the exact request text; send it as is.
  - `inflate`: {"path": [...], "char": "a", "count": N}; before sending, set the
    value at `path` inside `request` to `char` repeated N times.

Every expected verdict is computed by the Python reference
(`vouch.delegation.attenuation.validate_chain_json`) and asserted against the intended one.

Run: python scripts/gen_attenuation_vectors.py
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vouch.delegation.attenuation import validate_chain_json  # noqa: E402

OUT = ROOT / "test-vectors" / "delegation-attenuation" / "vector.json"
NOW = "2026-04-26T10:00:00Z"
VF = "2026-04-26T09:00:00Z"
VU = "2026-04-26T12:00:00Z"


def _link(
    issuer: str, subject: str, intent: Dict[str, Any], policy: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    link: Dict[str, Any] = {
        "issuer": issuer,
        "subject": subject,
        "intent": intent,
        "validFrom": VF,
        "validUntil": VU,
    }
    if policy is not None:
        link["policy"] = policy
    return link


def _matches(got: Dict[str, Any], expect: Dict[str, Any]) -> bool:
    """A verdict matches when every expected key agrees (free-text detail is not pinned)."""
    return all(got.get(k) == v for k, v in expect.items())


def request_text(case: Dict[str, Any]) -> str:
    """The request a runner sends for a case (see the module docstring)."""
    if "requestJson" in case:
        return case["requestJson"]
    request = copy.deepcopy(case["request"])
    inflate = case.get("inflate")
    if inflate:
        *path, last = inflate["path"]
        node = request
        for key in path:
            node = node[key]
        node[last] = inflate["char"] * inflate["count"]
    return json.dumps(request)


def _check(case: Dict[str, Any]) -> Dict[str, Any]:
    got = json.loads(validate_chain_json(request_text(case)))
    expect = case["expect"]
    if not _matches(got, expect) or set(got) - set(expect) - {"detail", "help"}:
        raise SystemExit(f"{case['name']}: reference returned {got}, intended {expect}")
    return case


def _case(name: str, chain: List[Dict[str, Any]], expect: Dict[str, Any]) -> Dict[str, Any]:
    request = {"chain": chain, "nowIso": NOW}
    return _check({"name": name, "request": request, "expect": expect})


def _req(
    name: str, request: Dict[str, Any], expect: Dict[str, Any], **extra: Any
) -> Dict[str, Any]:
    """A case with a full request (options included); `nowIso` defaults to NOW."""
    request = dict(request)
    request.setdefault("nowIso", NOW)
    case: Dict[str, Any] = {"name": name, "request": request, "expect": expect}
    case.update(extra)
    return _check(case)


def _raw(name: str, text: str, expect: Dict[str, Any]) -> Dict[str, Any]:
    return _check({"name": name, "requestJson": text, "expect": expect})


REJECT_POLICY = {"valid": False, "code": "scope_exceeds_parent", "dimension": "policy"}
VALID = {"valid": True}


def new_cases() -> List[Dict[str, Any]]:
    read = {"action": "read"}
    return [
        _case(
            "policy_cap_lowered_valid",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 50}),
                _link("did:web:a", "did:web:b", read, {"maxSpend": 20}),
            ],
            VALID,
        ),
        _case(
            "policy_cap_raised_rejected",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 50}),
                _link("did:web:a", "did:web:b", read, {"maxSpend": 100}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "policy_unnamed_numeric_restated_valid",
            [
                _link("did:web:root", "did:web:a", read, {"retries": 3}),
                _link("did:web:a", "did:web:b", read, {"retries": 3}),
            ],
            VALID,
        ),
        _case(
            "policy_unnamed_numeric_changed_rejected",
            [
                _link("did:web:root", "did:web:a", read, {"retries": 3}),
                _link("did:web:a", "did:web:b", read, {"retries": 5}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "spend_within_parent_cap_valid",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 20}),
                _link("did:web:a", "did:web:b", {"action": "read", "amount": 15}),
            ],
            VALID,
        ),
        _case(
            "spend_over_parent_cap_rejected",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 20}),
                _link("did:web:a", "did:web:b", {"action": "read", "amount": 30}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "spend_amount_not_a_number_rejected",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 20}),
                _link("did:web:a", "did:web:b", {"action": "read", "amount": "15"}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "inherited_cap_binds_grandchild",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 50}),
                _link("did:web:a", "did:web:b", read),
                _link("did:web:b", "did:web:c", read, {"maxSpend": 100}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "inherited_cap_binds_grandchild_spend",
            [
                _link("did:web:root", "did:web:a", read, {"maxSpend": 50}),
                _link("did:web:a", "did:web:b", read),
                _link("did:web:b", "did:web:c", {"action": "read", "amount": 80}),
            ],
            REJECT_POLICY,
        ),
        _case(
            "inherited_action_binds_grandchild",
            [
                _link("did:web:root", "did:web:a", {"action": "read"}),
                _link("did:web:a", "did:web:b", {}),
                _link("did:web:b", "did:web:c", {"action": "delete"}),
            ],
            {"valid": False, "code": "scope_exceeds_parent", "dimension": "action"},
        ),
    ]


CURRENCY = {
    "valid": False,
    "code": "scope_exceeds_parent",
    "dimension": "policy",
    "reason": "currency_mismatch",
}


def limit_name_cases() -> List[Dict[str, Any]]:
    """Which policy names are a ceiling or a floor, and money in one currency.

    A key is a ceiling only when it is "max" followed by an ASCII uppercase
    letter, an ASCII digit, "_" or nothing, and a floor by the same rule with
    "min". Every other numeric key is restated unchanged. Under a policy that
    names a currency, an amount states the same intent.currency.
    """
    pay = {"action": "pay"}
    out: List[Dict[str, Any]] = []

    def pair(name: str, parent: Dict[str, Any], child: Dict[str, Any], expect: Dict[str, Any]):
        out.append(
            _case(
                name,
                [
                    _link("did:web:root", "did:web:a", pay, parent),
                    _link("did:web:a", "did:web:b", pay, child),
                ],
                expect,
            )
        )

    for key, low, high in (
        ("minutesPerDay", 60, 600),
        ("mintLimit", 1, 1000),
        ("minorUnitsCap", 100, 1000000),
    ):
        pair(f"policy_lookalike_{key}_raised_rejected", {key: low}, {key: high}, REJECT_POLICY)
        pair(f"policy_lookalike_{key}_lowered_rejected", {key: high}, {key: low}, REJECT_POLICY)
        pair(f"policy_lookalike_{key}_restated_valid", {key: low}, {key: low}, VALID)
    for key in ("maximumSpend", "MAXspend"):
        pair(f"policy_lookalike_{key}_lowered_rejected", {key: 50}, {key: 10}, REJECT_POLICY)
        pair(f"policy_lookalike_{key}_raised_rejected", {key: 50}, {key: 100}, REJECT_POLICY)
        pair(f"policy_lookalike_{key}_restated_valid", {key: 50}, {key: 50}, VALID)
    for key, low, high in (("maxSpend", 50, 100), ("max_calls", 5, 6), ("max", 5, 6)):
        pair(f"policy_ceiling_{key}_raised_rejected", {key: low}, {key: high}, REJECT_POLICY)
        pair(f"policy_ceiling_{key}_lowered_valid", {key: high}, {key: low}, VALID)
    for key, low, high in (("minScore", 50, 80), ("min_age", 18, 21), ("min", 2, 3)):
        pair(f"policy_floor_{key}_lowered_rejected", {key: high}, {key: low}, REJECT_POLICY)
        pair(f"policy_floor_{key}_raised_valid", {key: low}, {key: high}, VALID)

    inr = {"maxSpend": 5000, "currency": "INR"}

    def spend(name: str, intent: Dict[str, Any], expect: Dict[str, Any]) -> None:
        out.append(
            _case(
                name,
                [
                    _link("did:web:root", "did:web:a", pay, dict(inr)),
                    _link("did:web:a", "did:web:b", intent),
                ],
                expect,
            )
        )

    spend("currency_same_valid", {"action": "pay", "amount": 5000, "currency": "INR"}, VALID)
    spend(
        "currency_switched_rejected", {"action": "pay", "amount": 5000, "currency": "USD"}, CURRENCY
    )
    spend("currency_missing_on_action_rejected", {"action": "pay", "amount": 5000}, CURRENCY)
    spend(
        "currency_other_case_rejected", {"action": "pay", "amount": 1, "currency": "inr"}, CURRENCY
    )
    spend(
        "currency_null_on_action_rejected",
        {"action": "pay", "amount": 1, "currency": None},
        CURRENCY,
    )
    spend(
        "currency_missing_after_action_rejected_names_action",
        {"action": "steal", "amount": 10},
        {"valid": False, "code": "scope_exceeds_parent", "dimension": "action"},
    )
    spend(
        "currency_missing_over_cap_rejected",
        {"action": "pay", "amount": 6000},
        CURRENCY,
    )
    spend(
        "currency_same_over_cap_rejected",
        {"action": "pay", "amount": 5001, "currency": "INR"},
        REJECT_POLICY,
    )
    pair(
        "currency_changed_by_child_rejected",
        dict(inr),
        {"maxSpend": 5000, "currency": "USD"},
        REJECT_POLICY,
    )
    pair("currency_dropped_by_child_rejected", dict(inr), {"maxSpend": 100}, REJECT_POLICY)
    pair("currency_kept_by_child_valid", dict(inr), {"maxSpend": 100, "currency": "INR"}, VALID)
    out.append(
        _case(
            "currency_inherited_binds_grandchild",
            [
                _link("did:web:root", "did:web:a", pay, dict(inr)),
                _link("did:web:a", "did:web:b", pay),
                _link("did:web:b", "did:web:c", {"action": "pay", "amount": 10, "currency": "USD"}),
            ],
            CURRENCY,
        )
    )
    out.append(
        _case(
            "currency_not_named_any_currency_valid",
            [
                _link("did:web:root", "did:web:a", pay, {"maxSpend": 5000}),
                _link(
                    "did:web:a", "did:web:b", {"action": "pay", "amount": 5000, "currency": "USD"}
                ),
            ],
            VALID,
        )
    )
    return out


def _scope(dim: str) -> Dict[str, Any]:
    return {"valid": False, "code": "scope_exceeds_parent", "dimension": dim}


MALFORMED = {"valid": False, "code": "malformed_delegation"}
UNTRUSTED = {"valid": False, "code": "untrusted_principal"}
OUTSIDE = {"valid": False, "code": "outside_validity_window"}
X = "https://x/a"
BASE = {"action": "read", "target": "t", "resource": X}


def _l(issuer: str, subject: str, intent: Dict[str, Any], **top: Any) -> Dict[str, Any]:
    """A link with the default window; `top` sets or removes (None) top-level keys."""
    link: Dict[str, Any] = {
        "issuer": issuer,
        "subject": subject,
        "intent": intent,
        "validFrom": VF,
        "validUntil": VU,
    }
    for k, v in top.items():
        if v is _DROP:
            link.pop(k, None)
        else:
            link[k] = v
    return link


_DROP = object()
R, A, B, C = "did:web:root", "did:web:a", "did:web:b", "did:web:c"


def _three(mid: Dict[str, Any], leaf: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        _l(R, A, dict(BASE), rate={"limit": 10, "window": "PT1H"}, policy={"maxSpend": 50}),
        mid,
        leaf,
    ]


def hardening_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    add = out.append
    rate10 = {"limit": 10, "window": "PT1H"}

    # A dimension written as null on a non-root link is refused; it never
    # erases the parent's bound for the links below it.
    for dim, wide in (("action", "delete"), ("target", "other"), ("resource", "https://evil/")):
        mid = dict(BASE)
        mid[dim] = None
        leaf = dict(BASE)
        leaf[dim] = wide
        add(
            _case(
                f"null_{dim}_on_intermediate_rejected",
                _three(_l(A, B, mid), _l(B, C, leaf)),
                _scope(dim),
            )
        )
    add(
        _case(
            "null_rate_on_intermediate_rejected",
            _three(
                _l(A, B, dict(BASE), rate=None),
                _l(B, C, dict(BASE), rate={"limit": 1000, "window": "PT1H"}),
            ),
            _scope("rate"),
        )
    )
    add(
        _case(
            "null_policy_on_intermediate_rejected",
            _three(
                _l(A, B, dict(BASE), policy=None), _l(B, C, dict(BASE), policy={"maxSpend": 1000})
            ),
            _scope("policy"),
        )
    )
    add(
        _case(
            "null_valid_until_on_intermediate_rejected",
            _three(
                _l(A, B, dict(BASE), validUntil=None),
                _l(B, C, dict(BASE), validUntil="2030-01-01T00:00:00Z"),
            ),
            _scope("time"),
        )
    )
    add(
        _case(
            "null_valid_from_on_intermediate_rejected",
            _three(
                _l(A, B, dict(BASE), validFrom=None),
                _l(B, C, dict(BASE), validFrom="2020-01-01T00:00:00Z"),
            ),
            _scope("time"),
        )
    )
    add(
        _case(
            "null_action_on_leaf_rejected",
            [_l(R, A, dict(BASE)), _l(A, B, dict(BASE, action=None))],
            _scope("action"),
        )
    )

    # The wrong type on a non-root link is refused too.
    for name, field, value, dim in (
        ("action_number_on_intermediate_rejected", "action", 7, "action"),
        ("target_object_on_intermediate_rejected", "target", {"t": True}, "target"),
        ("resource_array_on_intermediate_rejected", "resource", [X], "resource"),
    ):
        add(
            _case(
                name,
                _three(_l(A, B, dict(BASE, **{field: value})), _l(B, C, dict(BASE))),
                _scope(dim),
            )
        )
    add(
        _case(
            "valid_until_number_on_intermediate_rejected",
            _three(
                _l(A, B, dict(BASE), validUntil=0),
                _l(B, C, dict(BASE), validUntil="2030-01-01T00:00:00Z"),
            ),
            _scope("time"),
        )
    )
    add(
        _case(
            "policy_string_on_intermediate_rejected",
            _three(_l(A, B, dict(BASE), policy="strict"), _l(B, C, dict(BASE))),
            _scope("policy"),
        )
    )
    add(
        _case(
            "rate_string_on_intermediate_rejected",
            _three(_l(A, B, dict(BASE), rate="10/h"), _l(B, C, dict(BASE))),
            _scope("rate"),
        )
    )
    add(
        _case("intent_not_an_object_malformed", [_l(R, A, dict(BASE)), _l(A, B, "read")], MALFORMED)
    )  # type: ignore[arg-type]

    # A malformed bound on the root refuses the chain: nothing below it can be
    # shown to sit inside it.
    for name, intent, top, dim in (
        ("root_malformed_action_array_rejected", dict(BASE, action=["read", 1]), {}, "action"),
        ("root_null_action_rejected", dict(BASE, action=None), {}, "action"),
        ("root_malformed_target_number_rejected", dict(BASE, target=5), {}, "target"),
        ("root_malformed_resource_array_rejected", dict(BASE, resource=[X]), {}, "resource"),
        (
            "root_malformed_rate_fraction_rejected",
            dict(BASE),
            {"rate": {"limit": 2.5, "window": "PT1H"}},
            "rate",
        ),
        ("root_malformed_policy_list_rejected", dict(BASE), {"policy": ["maxSpend", 5]}, "policy"),
        (
            "root_malformed_valid_until_rejected",
            dict(BASE),
            {"validUntil": "2026-04-26 12:00:00Z"},
            "time",
        ),
    ):
        add(
            _case(
                name,
                [
                    _l(R, A, intent, **top),
                    _l(A, B, {"action": "delete", "target": "t", "resource": X}),
                ],
                _scope(dim),
            )
        )
    add(
        _case(
            "root_malformed_single_link_rejected",
            [_l(R, A, dict(BASE, action=["read", 1]))],
            _scope("action"),
        )
    )

    # Resources that a normalising server would resolve outside the parent.
    for name, res in (
        ("resource_dot_segments_rejected", X + "/../../admin"),
        ("resource_single_dot_segment_rejected", X + "/./b"),
        ("resource_pct_dot_segments_rejected", X + "/%2e%2e/%2e%2e/admin"),
        ("resource_pct_dot_mixed_case_rejected", X + "/.%2E/admin"),
        ("resource_backslash_rejected", X + "/..\\..\\admin"),
        ("resource_pct_2f_rejected", X + "/..%2F..%2Fadmin"),
        ("resource_pct_5c_rejected", X + "/b%5c..%5cadmin"),
        ("resource_control_char_rejected", X + "/.\t./admin"),
        ("resource_dot_segment_before_query_rejected", X + "/..?next=1"),
    ):
        add(
            _case(
                name, [_l(R, A, dict(BASE)), _l(A, B, dict(BASE, resource=res))], _scope("resource")
            )
        )
    for name, res in (
        ("resource_dots_inside_a_name_valid", X + "/file..txt"),
        ("resource_dot_prefixed_name_valid", X + "/.well-known"),
        ("resource_dots_in_query_valid", X + "/b?path=../c"),
        ("resource_trailing_slash_valid", X + "/"),
    ):
        add(_case(name, [_l(R, A, dict(BASE)), _l(A, B, dict(BASE, resource=res))], VALID))
    add(
        _case(
            "resource_parent_trailing_slash_valid",
            [_l(R, A, dict(BASE, resource=X + "/")), _l(A, B, dict(BASE))],
            VALID,
        )
    )

    # Rates: a child never allows a burst its parent forbids. With the parent at
    # pl per pw and the child at cl per cw, the child must have cl <= pl and
    # cl * ceil(pw / cw) <= pl, in exact integers.
    def rate_case(name, parent_rate, child_rate, expect):
        add(
            _case(
                name,
                [_l(R, A, dict(BASE), rate=parent_rate), _l(A, B, dict(BASE), rate=child_rate)],
                expect,
            )
        )

    rate_case(
        "rate_longer_window_burst_rejected",
        rate10,
        {"limit": 240, "window": "P1D"},
        _scope("rate"),
    )
    rate_case(
        "rate_just_over_other_window_rejected",
        rate10,
        {"limit": 241, "window": "P1D"},
        _scope("rate"),
    )
    rate_case(
        "rate_zero_parent_rejected",
        {"limit": 0, "window": "PT1H"},
        {"limit": 1, "window": "P12000D"},
        _scope("rate"),
    )
    rate_case(
        "rate_month_is_thirty_days_valid",
        {"limit": 30, "window": "P1M"},
        {"limit": 1, "window": "P1D"},
        VALID,
    )
    rate_case(
        "rate_shorter_window_burst_rejected",
        rate10,
        {"limit": 1, "window": "PT1M"},
        _scope("rate"),
    )
    rate_case("rate_shorter_window_fits_valid", rate10, {"limit": 2, "window": "PT12M"}, VALID)
    rate_case(
        "rate_shorter_window_uneven_rejected",
        rate10,
        {"limit": 6, "window": "PT40M"},
        _scope("rate"),
    )
    rate_case("rate_longer_window_same_limit_valid", rate10, {"limit": 10, "window": "P1D"}, VALID)
    rate_case(
        "rate_product_past_int64_rejected",
        {"limit": 9007199254740991, "window": "PT9007199254740991S"},
        {"limit": 9007199254740991, "window": "PT1S"},
        _scope("rate"),
    )
    rate_case(
        "rate_largest_values_restated_valid",
        {"limit": 9007199254740991, "window": "PT9007199254740991S"},
        {"limit": 9007199254740991, "window": "PT9007199254740991S"},
        VALID,
    )
    rate_case("rate_integral_float_limit_valid", rate10, {"limit": 5.0, "window": "PT1H"}, VALID)
    for name, child in (
        ("rate_fraction_limit_rejected", {"limit": 2.5, "window": "PT1H"}),
        ("rate_negative_limit_rejected", {"limit": -1, "window": "PT1H"}),
        ("rate_bool_limit_rejected", {"limit": True, "window": "PT1H"}),
        ("rate_zero_window_rejected", {"limit": 1, "window": "PT0S"}),
        ("rate_unicode_digit_window_rejected", {"limit": 1, "window": "PT١H"}),
        ("rate_lowercase_window_rejected", {"limit": 1, "window": "pt1h"}),
        ("rate_hours_without_t_rejected", {"limit": 1, "window": "P1H"}),
        ("rate_fields_out_of_order_rejected", {"limit": 1, "window": "PT1M1H"}),
        ("rate_empty_time_part_rejected", {"limit": 1, "window": "P1DT"}),
        ("rate_huge_window_rejected", {"limit": 1, "window": "P" + "9" * 400 + "D"}),
        ("rate_window_over_2p53_seconds_rejected", {"limit": 1, "window": "P106751991167301D"}),
    ):
        rate_case(name, rate10, child, _scope("rate"))
    rate_case(
        "rate_parent_window_over_2p53_seconds_rejected",
        {"limit": 1000, "window": "P213503982334602D"},
        {"limit": 58, "window": "PT1H"},
        _scope("rate"),
    )

    # Policies compare in the JSON data model: true is not 1, 9 is 9.0.
    def policy_case(name, parent_policy, child_policy, expect):
        add(
            _case(
                name,
                [
                    _l(R, A, dict(BASE), policy=parent_policy),
                    _l(A, B, dict(BASE), policy=child_policy),
                ],
                expect,
            )
        )

    policy_case(
        "policy_nested_true_vs_one_rejected",
        {"approval": {"required": True}},
        {"approval": {"required": 1}},
        _scope("policy"),
    )
    policy_case(
        "policy_list_true_vs_one_rejected", {"flags": [True]}, {"flags": [1]}, _scope("policy")
    )
    policy_case(
        "policy_nested_int_vs_float_valid", {"hours": [9, 17]}, {"hours": [9.0, 17.0]}, VALID
    )
    deep: Any = "x"
    for _ in range(90):
        deep = [deep]
    policy_case("policy_nested_90_levels_valid", {"blob": deep}, {"blob": deep}, VALID)

    # Budget numbers are integers of the right range (2 and 2.0 are both 2).
    three = [_l(R, A, dict(BASE)), _l(A, B, dict(BASE)), _l(B, C, dict(BASE))]
    add(
        _req(
            "max_depth_integral_float_counts",
            {"chain": three, "budget": {"maxDepth": 2.0}},
            {"valid": False, "code": "verifier_budget_exceeded", "limit": "depth"},
        )
    )
    for name, budget in (
        ("max_depth_fraction_malformed", {"maxDepth": 2.5}),
        ("max_depth_negative_malformed", {"maxDepth": -1}),
        ("max_depth_string_malformed", {"maxDepth": "5"}),
        ("max_depth_null_malformed", {"maxDepth": None}),
        ("max_depth_over_2p53_malformed", {"maxDepth": 9007199254740992}),
        ("ttl_budget_fraction_malformed", {"maxCumulativeTtlSeconds": 60.5}),
    ):
        add(_req(name, {"chain": three, "budget": budget}, MALFORMED))
    add(_req("budget_not_an_object_malformed", {"chain": three, "budget": []}, MALFORMED))
    add(
        _req(
            "ttl_budget_open_window_exceeded",
            {
                "chain": [
                    {"issuer": R, "subject": A, "intent": dict(BASE)},
                    {"issuer": A, "subject": B, "intent": dict(BASE)},
                ],
                "budget": {"maxCumulativeTtlSeconds": 60},
            },
            {"valid": False, "code": "verifier_budget_exceeded", "limit": "cumulative_ttl"},
        )
    )
    two = [_l(R, A, dict(BASE)), _l(A, B, dict(BASE))]
    add(
        _req(
            "revoked_index_integral_float_revokes",
            {"chain": two, "revokedIndices": [1.0]},
            {"valid": False, "code": "delegation_revoked", "linkIndex": 1},
        )
    )
    add(_req("revoked_index_past_the_chain_ignored", {"chain": two, "revokedIndices": [7]}, VALID))
    for name, revoked in (
        ("revoked_index_negative_malformed", [-1]),
        ("revoked_index_fraction_malformed", [0.5]),
        ("revoked_index_string_malformed", ["1"]),
        ("revoked_indices_not_a_list_malformed", 1),
    ):
        add(_req(name, {"chain": two, "revokedIndices": revoked}, MALFORMED))
    for name, skew in (
        ("skew_string_malformed", "30"),
        ("skew_over_120_malformed", 121),
        ("skew_negative_malformed", -1),
        ("skew_fraction_malformed", 1.5),
        ("skew_huge_malformed", 9223372036854775807),
    ):
        add(_req(name, {"chain": two, "clockSkewSeconds": skew}, MALFORMED))
    add(
        _req(
            "skew_120_valid",
            {"chain": two, "clockSkewSeconds": 120, "nowIso": "2026-04-26T12:02:00Z"},
            VALID,
        )
    )

    # trustedRoot is a list of strings; an empty list trusts nobody.
    for name, roots in (
        ("trusted_root_string_malformed", R),
        ("trusted_root_non_string_entry_malformed", [7]),
        ("trusted_root_object_malformed", {R: "key"}),
    ):
        add(_req(name, {"chain": two, "trustedRoot": roots}, MALFORMED))
    add(_req("trusted_root_empty_list_untrusted", {"chain": two, "trustedRoot": []}, UNTRUSTED))
    add(
        _req(
            "trusted_root_listed_root_valid",
            {"chain": two, "trustedRoot": ["did:web:other", R]},
            VALID,
        )
    )

    # Times: the strict grammar, compared to the nanosecond.
    add(
        _case(
            "inverted_window_rejected",
            [
                _l(
                    R,
                    A,
                    dict(BASE),
                    validFrom="2026-04-26T10:00:10Z",
                    validUntil="2026-04-26T10:00:00Z",
                )
            ],
            OUTSIDE,
        )
    )
    add(
        _case(
            "naive_time_on_link_rejected",
            [_l(R, A, dict(BASE)), _l(A, B, dict(BASE), validUntil="2026-04-26T12:00:00")],
            _scope("time"),
        )
    )
    add(_req("naive_now_malformed", {"chain": two, "nowIso": "2026-04-26T10:00:00"}, MALFORMED))
    add(_req("missing_now_malformed", {"chain": two, "nowIso": ""}, MALFORMED))
    add(
        _case(
            "valid_until_one_nanosecond_past_parent_rejected",
            [
                _l(R, A, dict(BASE)),
                _l(A, B, dict(BASE), validUntil="2026-04-26T12:00:00.000000001Z"),
            ],
            _scope("time"),
        )
    )
    add(
        _case(
            "valid_until_equal_with_fraction_valid",
            [_l(R, A, dict(BASE)), _l(A, B, dict(BASE), validUntil="2026-04-26T12:00:00.000Z")],
            VALID,
        )
    )
    add(
        _case(
            "valid_until_offset_equal_instant_valid",
            [_l(R, A, dict(BASE)), _l(A, B, dict(BASE), validUntil="2026-04-26T17:30:00+05:30")],
            VALID,
        )
    )
    add(
        _case(
            "middle_link_without_window_still_bounded",
            [
                _l(R, A, dict(BASE), validUntil="2026-04-26T11:00:00Z"),
                _l(A, B, dict(BASE), validFrom=_DROP, validUntil=_DROP),
                _l(B, C, dict(BASE), validUntil="2026-04-26T12:00:00Z"),
            ],
            _scope("time"),
        )
    )
    add(
        _req(
            "middle_link_without_window_outside_ancestor_window",
            {
                "chain": [
                    _l(R, A, dict(BASE), validUntil="2026-04-26T09:30:00Z"),
                    _l(A, B, dict(BASE), validFrom=_DROP, validUntil=_DROP),
                    _l(B, C, dict(BASE), validFrom=_DROP, validUntil=_DROP),
                ]
            },
            OUTSIDE,
        )
    )

    # Raw requests: not an object, NaN, nesting past 128 levels, null options.
    add(_raw("request_is_null_malformed", "null", MALFORMED))
    add(_raw("request_is_array_malformed", "[]", MALFORMED))
    add(_raw("request_is_not_json_malformed", "{chain:", MALFORMED))
    link_json = json.dumps(_l(R, A, dict(BASE)))
    add(
        _raw(
            "request_nan_malformed",
            '{"chain": [' + link_json[:-1] + ', "rate": {"limit": NaN, "window": "PT1H"}}], '
            f'"nowIso": "{NOW}"}}',
            MALFORMED,
        )
    )
    add(
        _raw(
            "request_infinity_malformed",
            '{"chain": [' + link_json[:-1] + ', "policy": {"maxSpend": Infinity}}], '
            f'"nowIso": "{NOW}"}}',
            MALFORMED,
        )
    )

    # A lone surrogate and a number too large to be finite refuse the request.
    def with_extra(extra: str) -> str:
        return '{"chain": [' + link_json[:-1] + ", " + extra + f'}}], "nowIso": "{NOW}"}}'

    def two_with_policy(policy_json: str) -> str:
        parent = json.dumps(_l(R, A, dict(BASE)))[:-1] + ', "policy": ' + policy_json + "}"
        child = json.dumps(_l(A, B, dict(BASE)))[:-1] + ', "policy": ' + policy_json + "}"
        return '{"chain": [' + parent + ", " + child + f'], "nowIso": "{NOW}"}}'

    for name, text, expect in (
        ("request_lone_high_surrogate_malformed", with_extra('"note": "a\\ud800b"'), MALFORMED),
        ("request_lone_low_surrogate_malformed", with_extra('"note": "\\udc00"'), MALFORMED),
        (
            "request_reversed_surrogates_malformed",
            with_extra('"note": "\\ude00\\ud83d"'),
            MALFORMED,
        ),
        ("request_lone_surrogate_in_a_key_malformed", with_extra('"\\ud800": 1'), MALFORMED),
        ("request_surrogate_pair_valid", with_extra('"note": "\\ud83d\\ude00"'), VALID),
        (
            "request_number_not_finite_malformed",
            with_extra('"rate": {"limit": 1e400, "window": "PT1H"}'),
            MALFORMED,
        ),
        (
            "request_negative_number_not_finite_malformed",
            two_with_policy('{"maxSpend": -1e400}'),
            MALFORMED,
        ),
        ("request_unused_number_not_finite_malformed", with_extra('"note": 1E400'), MALFORMED),
        ("request_large_finite_number_valid", two_with_policy('{"maxSpend": 1e308}'), VALID),
    ):
        add(_raw(name, text, expect))
    add(
        _raw(
            "request_nested_too_deep_malformed",
            '{"chain": ['
            + link_json[:-1]
            + ', "policy": {"blob": '
            + "[" * 3000
            + "]" * 3000
            + f'}}}}], "nowIso": "{NOW}"}}',
            MALFORMED,
        )
    )
    two_json = json.dumps(two)
    # The trusted root has one name: the old one is refused, never skipped.
    add(
        _raw(
            "trusted_root_old_name_malformed",
            f'{{"chain": {two_json}, "nowIso": "{NOW}", "trustedRoots": []}}',
            MALFORMED,
        )
    )
    for key in ("trustedRoot", "revokedIndices", "budget", "clockSkewSeconds", "nowIso"):
        add(
            _raw(
                f"{key}_null_malformed",
                f'{{"chain": {two_json}, "nowIso": "{NOW}", "{key}": null}}'
                if key != "nowIso"
                else f'{{"chain": {two_json}, "nowIso": null}}',
                MALFORMED,
            )
        )

    # No fixed depth limit: a long chain that narrows properly is valid, and a
    # caller's own maxDepth still applies. An encoded chain over 1 MiB is
    # refused before anything else is checked.
    long_chain = []
    res = X
    for i in range(10):
        child_res = res if i == 0 else res + f"/p{i}"
        long_chain.append(
            _l(
                f"did:web:h{i}",
                f"did:web:h{i + 1}",
                dict(BASE, resource=child_res),
                rate={"limit": 100 - i, "window": "PT1H"},
                validUntil=f"2026-04-26T11:{59 - i:02d}:00Z",
            )
        )
        res = child_res
    add(_case("long_narrowing_chain_ten_links_valid", long_chain, VALID))
    add(
        _req(
            "long_chain_caller_max_depth_applies",
            {"chain": long_chain, "budget": {"maxDepth": 9}},
            {"valid": False, "code": "verifier_budget_exceeded", "limit": "depth"},
        )
    )
    add(
        _req(
            "chain_over_one_mib_rejected",
            {"chain": two},
            {"valid": False, "code": "verifier_budget_exceeded", "limit": "size"},
            inflate={"path": ["chain", 0, "note"], "char": "a", "count": 1_100_000},
        )
    )
    add(
        _req(
            "chain_just_under_one_mib_valid",
            {"chain": two},
            VALID,
            inflate={"path": ["chain", 0, "note"], "char": "a", "count": 1_040_000},
        )
    )
    return out


DESCRIPTION = (
    "v1.7 capability-attenuation delegation-chain validation vectors. Each case is a request "
    "to the delegation validator and the expected verdict. Every conforming implementation "
    "(Rust core, Python, Go, TypeScript) MUST produce the expected verdict. Request/verdict "
    "schema is defined in core::attenuation::validate_chain_json. A runner sends "
    "`requestJson` as is when a case has it; otherwise it serialises `request`, first setting "
    "the value at `inflate.path` to `inflate.char` repeated `inflate.count` times when a case "
    "has `inflate`. Only `valid`, `code`, `dimension`, `limit`, `linkIndex` and `reason` are "
    "pinned. "
    "Rules: a dimension a link writes as null or with the wrong type is refused on every "
    "link, and a malformed root bound refuses the chain; a resource with a backslash, %2F or "
    "%5C (any case), an ASCII control character, or a '.' or '..' segment (with %2e read as "
    "'.') before the first '?' or '#' is refused; a child rate (cl per cw seconds) is within "
    "its parent (pl per pw seconds) only if cl <= pl and cl * ceil(pw / cw) <= pl, in exact "
    "integers (no burst the parent forbids), limits are integers 0..2^53-1, windows "
    "are P[nM][nD][T[nH][nM][nS]] with ASCII digits, a month of 30 days and at most 2^53-1 "
    "seconds; budget numbers and revokedIndices are integers 0..2^53-1 and clockSkewSeconds "
    "0..120 (an integral float such as 2.0 counts as 2); a request option that is present "
    "must be well formed (null included); trustedRoot is a list of strings and an empty list "
    "trusts nobody; times follow test-vectors/time and compare to the nanosecond; policies "
    "compare in the JSON data model (true is not 1, 9 equals 9.0); there is no fixed depth "
    "limit, a caller's maxDepth still applies, a chain whose JCS form (RFC 8785, UTF-8) is "
    "larger than 1 MiB is refused with limit 'size', and JSON nested deeper than 128 levels, "
    "a lone surrogate anywhere in the request, or a number that is not finite (1e400) is "
    "malformed; a TTL budget refuses a link whose effective window is open; a numeric policy "
    "key is a ceiling only when it is 'max' followed by an ASCII uppercase letter, an ASCII "
    "digit, '_' or nothing, and a floor by the same rule with 'min', and every other numeric "
    "key is restated unchanged; under a policy that names a currency, a link that states "
    "intent.amount states the same intent.currency, else the reason is 'currency_mismatch', "
    "unless the link fails an earlier check (action, target, resource, time, rate or a "
    "weaker policy), which is then the one named, with no reason."
)


# Cases replaced by a case with a new name (kept out of the file on rewrite).
RETIRED = {
    "rate_same_average_other_window_valid",
    "trustedRoots_null_malformed",
    "trusted_roots_string_malformed",
    "trusted_roots_non_string_entry_malformed",
    "trusted_roots_object_malformed",
    "trusted_roots_empty_list_untrusted",
    "trusted_roots_listed_root_valid",
}


def render() -> str:
    vector = json.loads(OUT.read_text(encoding="utf-8"))
    vector["description"] = DESCRIPTION
    added = new_cases() + hardening_cases() + limit_name_cases()
    names = {c["name"] for c in added} | RETIRED
    vector["cases"] = [c for c in vector["cases"] if c["name"] not in names] + added
    for case in vector["cases"]:
        got = json.loads(validate_chain_json(request_text(case)))
        if not _matches(got, case["expect"]):
            raise SystemExit(
                f"{case['name']}: reference returned {got}, vector says {case['expect']}"
            )
    return json.dumps(vector, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
