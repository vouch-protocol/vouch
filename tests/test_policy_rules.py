"""Policy rules: action / target / resource rules with globs on resource.

The property under test throughout is that nothing is permitted unless a rule
says so, and that a rule says only what it appears to say.
"""

from __future__ import annotations

import json

import pytest

from vouch.policy.rules import (
    RuleDecision as Decision,
    RuleError,
    RuleSet,
    load_policy_rules,
    load_rules,
    load_rules_file,
    normalize_pattern,
    normalize_resource,
    resource_matches,
)

DID = "did:web:agent.example.com"
OTHER = "did:web:someone-else.example.com"


def doc(*allow, did=DID):
    return {"version": 2, "rules": [{"did": did, "allow": list(allow)}], "deny_default": True}


def rule(action="read_file", target="filesystem", resource="reports/**", **kw):
    return {"action": action, "target": target, "resource": resource, **kw}


@pytest.fixture
def rules():
    return load_rules(doc(rule(id="reports-read")))


# ---------------------------------------------------------------------------
# The three fields
# ---------------------------------------------------------------------------


def test_allows_when_all_three_fields_match(rules):
    decision = rules.check(DID, "read_file", "filesystem", "reports/q3.txt")
    assert decision.allow
    assert decision.reason == "allowed"
    assert decision.rule_id == "reports-read"


def test_denies_on_action_mismatch(rules):
    decision = rules.check(DID, "write_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "no matching rule"


def test_denies_on_target_mismatch(rules):
    decision = rules.check(DID, "read_file", "network", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "no matching rule"


def test_denies_on_resource_mismatch_with_a_distinct_reason(rules):
    """'you may not do this' and 'not there' are different things to say."""
    decision = rules.check(DID, "read_file", "filesystem", "secrets/keys.txt")
    assert not decision.allow
    assert decision.reason == "resource outside scope"


def test_unknown_did_is_denied(rules):
    decision = rules.check(OTHER, "read_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "unknown did"


def test_action_and_target_are_case_sensitive(rules):
    assert not rules.check(DID, "READ_FILE", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "Filesystem", "reports/q3.txt").allow


def test_decision_is_falsy_when_denied(rules):
    assert not rules.check(DID, "read_file", "filesystem", "secrets/x")
    assert rules.check(DID, "read_file", "filesystem", "reports/x")


# ---------------------------------------------------------------------------
# Glob depth semantics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern,resource,expected",
    [
        # '**' is any depth, including the bare prefix.
        ("reports/**", "reports", True),
        ("reports/**", "reports/q3.txt", True),
        ("reports/**", "reports/2026/q3.txt", True),
        ("reports/**", "reports/a/b/c/d", True),
        ("reports/**", "secrets/keys.txt", False),
        # A prefix must match a whole segment, not a substring.
        ("reports/**", "reportsX/a", False),
        # '*' is exactly one segment.
        ("reports/*", "reports/q3.txt", True),
        ("reports/*", "reports/2026/q3.txt", False),
        ("reports/*", "reports", False),
        # '**' in the middle.
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("a/**/b", "a/x/c", False),
        # Everything.
        ("**", "anything/at/all", True),
        ("**", "single", True),
        # A resource with no '/' is one segment, which is what makes a
        # non-path resource such as a table name work.
        ("public.*", "public.customers", True),
        ("public.*", "internal.salaries", False),
        # '.' is literal, not a regex wildcard.
        ("a.b", "axb", False),
        ("a.b", "a.b", True),
    ],
)
def test_glob_depth_semantics(pattern, resource, expected):
    assert resource_matches(normalize_pattern(pattern), normalize_resource(resource)) is expected


# ---------------------------------------------------------------------------
# Normalisation and traversal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("reports/q3.txt", "reports/q3.txt"),
        ("/reports/q3.txt", "reports/q3.txt"),
        ("reports//q3.txt", "reports/q3.txt"),
        ("reports/./q3.txt", "reports/q3.txt"),
        ("reports/", "reports"),
        ("a/b/../c", "a/c"),
        # Escapes the root: refused rather than clamped.
        ("../x", None),
        ("..", None),
        ("reports/../..", None),
        ("", None),
        ("a\x00b", None),
        ("a\x1fb", None),
        # A query or fragment is kept as it was written, on the part before it.
        ("a//b/./c?x=/y//z", "a/b/c?x=/y//z"),
        ("a/b#sha256:00ff", "a/b#sha256:00ff"),
        # After a '/', it is a part of its own.
        ("a//b/?x", "a/b/?x"),
        ("a/b/../?x", "a/?x"),
        ("?x", "?x"),
        ("/#x", "#x"),
        # A '.' or '..' part in it, or right before it, is refused.
        ("a/b?x=/../c", None),
        ("a/b#/./c", None),
        ("a/b?x=\\..\\c", None),
        ("a/b/..?x", None),
        ("a/.#x", None),
        ("..?x", None),
        ("?x/../y", None),
        # Dots that are not a whole part are text.
        ("a/b?x=..&y=.", "a/b?x=..&y=."),
        ("a/b?next=%2e%2e%2fc", "a/b?next=%2e%2e%2fc"),
    ],
)
def test_normalisation(raw, expected):
    assert normalize_resource(raw) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("GET https://api.example/items*", "GET https:/api.example/items*"),
        ("GET https://api.example/search?q=*", "GET https:/api.example/search?q=*"),
        ("a//b/?x", "a/b/?x"),
        ("#x", "#x"),
    ],
)
def test_pattern_normalisation_keeps_a_query_whole(raw, expected):
    assert normalize_pattern(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["a?x/**", "a?x/../b", "a?x\\..", "a/.?x", "a/..#x", "a#**"],
)
def test_a_pattern_with_a_dot_part_or_double_star_in_its_query_is_refused(raw):
    with pytest.raises(RuleError):
        normalize_pattern(raw)


# What a query or fragment may never do, checked over many made-up names.
# Before, every "/" counted, also inside a query: _flat_normalize and
# _flat_matches are that reading, kept here only to compare with.


def _flat_normalize(value):
    from vouch.policy.rules import _has_control_chars, _hides_a_climb

    if not value or _has_control_chars(value) or _hides_a_climb(value):
        return None
    parts = []
    for segment in value.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(segment)
    return "/".join(parts) or None


def _flat_matches(pattern, resource):
    from vouch.policy.rules import _match_segments

    segments = [s for s in pattern.split("/") if s]
    if any(s in (".", "..") or ("**" in s and s != "**") for s in segments):
        return False
    return _match_segments(segments, resource.split("/"))


def _made_up(rng, pieces, most):
    return "".join(rng.choice(pieces) for _ in range(rng.randint(1, most)))


_PATTERN_PIECES = ["a", "b", "pub", "*", "**", "/", "/", "?", "#", "x="]
_RESOURCE_PIECES = ["a", "b", "pub", "/", "/", "/", ".", "..", "?", "#", "\\", "x=", "%2e"]


def test_a_query_never_lets_a_rule_cover_more_than_when_every_slash_counted():
    import random

    rng = random.Random(20261223)
    checked = 0
    for _ in range(20000):
        raw_pattern = _made_up(rng, _PATTERN_PIECES, 7)
        raw_resource = _made_up(rng, _RESOURCE_PIECES, 9)
        try:
            pattern = normalize_pattern(raw_pattern)
        except RuleError:
            continue
        resource = normalize_resource(raw_resource)
        if resource is None or not resource_matches(pattern, resource):
            continue
        checked += 1
        flat = _flat_normalize(raw_resource)
        assert flat is not None and _flat_matches(raw_pattern, flat), (raw_pattern, raw_resource)
    assert checked > 500


def test_a_slash_in_a_query_never_helps_a_rule_match():
    """A query's own '/' cannot line its text up with a rule's segments: the
    same name with those '/' left out is covered whenever it is."""
    import random

    rng = random.Random(1223)
    checked = 0
    for _ in range(20000):
        raw_pattern = _made_up(rng, [p for p in _PATTERN_PIECES if p not in "?#"], 7)
        raw_resource = _made_up(rng, _RESOURCE_PIECES, 9)
        try:
            pattern = normalize_pattern(raw_pattern)
        except RuleError:
            continue
        resource = normalize_resource(raw_resource)
        if resource is None or not resource_matches(pattern, resource):
            continue
        path, mark, query = resource.partition("?") if "?" in resource else resource.partition("#")
        if not mark or "#" in path:
            continue
        checked += 1
        flattened = normalize_resource(path + mark + query.replace("/", ""))
        assert flattened is not None and resource_matches(pattern, flattened), (
            raw_pattern,
            raw_resource,
        )
    assert checked > 200


def test_normalising_twice_changes_nothing():
    import random

    rng = random.Random(42)
    for _ in range(20000):
        raw = _made_up(rng, _RESOURCE_PIECES, 9)
        once = normalize_resource(raw)
        if once is not None:
            assert normalize_resource(once) == once, raw


def test_a_query_cannot_move_a_url_under_a_rule():
    rules = load_rules(
        doc(rule(action="GET", target="api", resource="GET https://api.example/public/**"))
    )
    for resource in (
        "GET https://api.example/private/y?q=/../../public/z",
        "GET https://api.example/private/y#/../../public/z",
    ):
        assert rules.check(DID, "GET", "api", resource).reason == "invalid resource", resource
    assert rules.check(DID, "GET", "api", "GET https://api.example/public/z?page=2").allow


def test_traversal_cannot_reach_outside_the_glob():
    """The case the whole normalisation step exists for."""
    rules = load_rules(doc(rule(resource="reports/**")))
    decision = rules.check(DID, "read_file", "filesystem", "reports/../etc/passwd")
    assert not decision.allow
    assert decision.reason == "resource outside scope"


def test_leading_slash_and_double_slash_do_not_change_the_verdict():
    rules = load_rules(doc(rule(resource="reports/**")))
    for variant in ("reports/q3.txt", "/reports/q3.txt", "reports//q3.txt", "reports/./q3.txt"):
        assert rules.check(DID, "read_file", "filesystem", variant).allow, variant


def test_control_characters_are_refused_with_their_own_reason():
    rules = load_rules(doc(rule()))
    decision = rules.check(DID, "read_file", "filesystem", "reports/\x00etc")
    assert not decision.allow
    assert decision.reason == "invalid resource"


def test_a_rule_pattern_is_normalised_too():
    """'/reports/**' and 'reports/**' mean the same thing."""
    rules = load_rules(doc(rule(resource="/reports/**")))
    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------


def test_empty_rules_denies_everything():
    rules = load_rules({"version": 2, "rules": [], "deny_default": True})
    assert rules.ok
    assert not rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


def test_no_rules_key_denies_everything():
    rules = load_rules({"version": 2, "deny_default": True})
    assert not rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


@pytest.mark.parametrize(
    "document",
    [
        {"rules": []},  # no version
        {"version": 1, "rules": []},  # v1
        {"version": 2, "rules": {}},  # rules not a list
        {"version": 2, "rules": [{"did": DID}]},  # no allow
        {"version": 2, "rules": [{"did": "", "allow": []}]},
        {"version": 2, "rules": [{"allow": []}]},  # no did
        {"version": 2, "rules": [{"did": DID, "allow": [{"action": "a", "target": "b"}]}]},
        {"version": 2, "rules": [{"did": DID, "allow": [{}]}]},
        {"version": 2, "rules": [], "deny_default": False},
        "not a mapping",
        None,
    ],
)
def test_malformed_rules_deny_everything(document, caplog):
    rules = load_rules(document)
    assert not rules.ok
    decision = rules.check(DID, "read_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "malformed rules"


def test_malformed_rules_are_logged(caplog):
    with caplog.at_level("ERROR"):
        load_rules({"version": 1, "rules": []})
    assert any("denying all calls" in r.getMessage() for r in caplog.records)


def test_a_typo_in_a_rule_key_is_rejected_not_ignored():
    """'resourse' must not become an allow-anything rule."""
    document = {
        "version": 2,
        "rules": [{"did": DID, "allow": [{"action": "a", "target": "b", "resourse": "x"}]}],
        "deny_default": True,
    }
    rules = load_rules(document)
    assert not rules.ok
    assert not rules.check(DID, "a", "b", "anything").allow


def test_unknown_block_key_is_rejected():
    document = {
        "version": 2,
        "rules": [{"did": DID, "allow": [], "deny": [rule()]}],
        "deny_default": True,
    }
    assert not load_rules(document).ok


@pytest.mark.parametrize("bad", ["a/**b", "a/../b", "a/./b", "", "**b"])
def test_malformed_resource_patterns_are_rejected(bad):
    assert not load_rules(doc(rule(resource=bad))).ok


def test_missing_rules_file_denies_everything(tmp_path):
    rules = load_rules_file(tmp_path / "nope.yaml")
    assert not rules.ok
    assert rules.check(DID, "read_file", "filesystem", "x").reason == "malformed rules"


# ---------------------------------------------------------------------------
# File loading
# ---------------------------------------------------------------------------


def test_loads_json_rules(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(doc(rule())))
    assert load_rules_file(path).check(DID, "read_file", "filesystem", "reports/x").allow


def test_loads_yaml_rules(tmp_path):
    pytest.importorskip("yaml")
    path = tmp_path / "rules.yaml"
    path.write_text(
        "version: 2\n"
        "rules:\n"
        f"  - did: {DID}\n"
        "    allow:\n"
        '      - {action: read_file, target: filesystem, resource: "reports/**"}\n'
        "deny_default: true\n"
    )
    rules = load_rules_file(path)
    assert rules.ok
    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "filesystem", "secrets/x").allow


def test_invalid_json_file_denies_everything(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text("{not json")
    assert not load_rules_file(path).ok


def test_rule_ids_are_assigned_when_absent():
    rules = load_rules(doc(rule(), rule(action="list_dir")))
    decision = rules.check(DID, "list_dir", "filesystem", "reports/x")
    assert decision.allow
    assert decision.rule_id == f"{DID}#1"


def test_several_rules_for_one_did_are_all_considered():
    rules = load_rules(doc(rule(), rule(action="list_dir", resource="logs/**")))
    assert rules.check(DID, "read_file", "filesystem", "reports/x").allow
    assert rules.check(DID, "list_dir", "filesystem", "logs/a/b").allow
    assert not rules.check(DID, "list_dir", "filesystem", "reports/x").allow


# ---------------------------------------------------------------------------
# The rules section of a policy: "*" blocks, "*" actions and targets, tiers
# ---------------------------------------------------------------------------


def test_empty_rules_deny_everything():
    assert not RuleSet().check(DID, "read_file", "filesystem", "reports/q3.txt").allow


def test_rules_file_check(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(doc(rule())))
    rules = load_rules_file(path)

    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "filesystem", "secrets/k").allow


def test_star_block_applies_to_any_issuer_and_star_fields_match_any():
    rules = load_policy_rules(
        [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "public/**"}]}]
    )
    assert rules.check(DID, "anything", "any-target", "public/a").allow
    assert rules.check(OTHER, "read_file", "filesystem", "public/a/b").allow
    assert (
        rules.check(OTHER, "read_file", "filesystem", "private/a").reason
        == "resource outside scope"
    )


def test_own_block_and_star_block_are_both_consulted():
    rules = load_policy_rules(
        [
            {"did": DID, "allow": [{"action": "write", "target": "t", "resource": "mine/**"}]},
            {"did": "*", "allow": [{"action": "read", "target": "t", "resource": "**"}]},
        ]
    )
    assert rules.check(DID, "write", "t", "mine/x").allow
    assert rules.check(DID, "read", "t", "anything").allow
    assert not rules.check(OTHER, "write", "t", "mine/x").allow
    assert rules.check(OTHER, "write", "t", "mine/x").reason == "no matching rule"


def test_a_did_with_no_block_and_no_star_block_is_unknown():
    rules = load_policy_rules([{"did": DID, "allow": [rule()]}])
    assert rules.check(OTHER, "read_file", "filesystem", "reports/a").reason == "unknown did"


def test_policy_rules_take_the_top_level_target_and_carry_a_tier():
    rules = load_policy_rules(
        [
            {
                "did": DID,
                "allow": [{"action": "pay", "resource": "**", "tier": "critical", "id": "pay"}],
            }
        ],
        default_target="billing",
    )
    decision = rules.check(DID, "pay", "billing", "x")
    assert decision.allow and decision.tier == "critical" and decision.rule_id == "pay"
    assert not rules.check(DID, "pay", "other", "x").allow


@pytest.mark.parametrize(
    "blocks",
    [
        [{"did": DID, "allow": [{"action": "pay", "resource": "**"}]}],  # no target anywhere
        [{"did": "not-a-did", "allow": [rule()]}],
        [{"did": DID, "allow": [rule(tier="urgent")]}],
        [{"did": DID, "allow": [rule(resourse="x")]}],
        {"did": DID},
    ],
)
def test_malformed_policy_rules_raise(blocks):
    with pytest.raises(RuleError):
        load_policy_rules(blocks)


def test_decision_is_immutable():
    """A decision is a verdict, not a mutable flag someone can flip later."""
    import dataclasses

    decision = Decision(True, "allowed", "r1")
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.allow = False  # type: ignore[misc]


def test_the_signers_subtree_check_keeps_a_query_whole():
    """A signer that hands authority on checks that a rule covers everything
    under the resource. A query's text cannot line up with that rule either."""
    from vouch.servers._signing_rules import _rules_cover_subtree

    rules = load_rules(
        doc(rule(action="GET", target="api", resource="GET https://api.example/**/public/**"))
    )
    for resource in (
        "GET https://api.example/private/y?x=/public/z",
        "GET https://api.example/private/y#/public/z",
    ):
        assert not _rules_cover_subtree(rules, DID, "GET", "api", resource), resource
    assert _rules_cover_subtree(rules, DID, "GET", "api", "GET https://api.example/v1/public/a?p=2")


def test_a_rule_written_for_a_resource_loads_and_allows_it():
    """`vouch policy init --resource` writes plain text as itself and what is
    under it. A query has nothing under it, so that resource stays as it is."""
    from vouch.cli import _rule_resource

    for resource, written in (
        ("reports", "reports/**"),
        ("GET https://api.example/items?page=2", "GET https://api.example/items?page=2"),
        (
            "POST https://api.example/charge#sha256:00ff",
            "POST https://api.example/charge#sha256:00ff",
        ),
    ):
        assert _rule_resource(resource) == written
        assert resource_matches(normalize_pattern(written), normalize_resource(resource)), resource
