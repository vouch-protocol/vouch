"""Tests for kernel rule sets (``vouch.tools.kernel_rules``).

The shared vectors in ``test-vectors/kernel-rules`` are also checked by the Go
helper (``ebpf/rules``), so both compile every grant to the same bytes.
"""

import json
import os

import pytest

from vouch.crypto.jcs import canonicalize
from vouch.tools.kernel_rules import (
    PROFILE_ID,
    KernelRuleError,
    check_narrower,
    compile_grant,
    compile_scope,
    kernel_scope_of,
    rule_set_digest,
)

VECTORS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "test-vectors",
    "kernel-rules",
    "vectors.json",
)


def _vectors():
    with open(VECTORS, encoding="utf-8") as handle:
        return json.load(handle)


@pytest.mark.parametrize("case", _vectors()["compile"], ids=lambda c: c["name"])
def test_vectors_compile(case):
    rule_set = compile_scope(case["scope"])
    assert rule_set == case["ruleSet"]
    assert canonicalize(rule_set).decode("utf-8") == case["canonical"]
    assert rule_set_digest(rule_set) == case["digest"]


@pytest.mark.parametrize("case", _vectors()["refuse"], ids=lambda c: c["name"])
def test_vectors_refuse(case):
    with pytest.raises(KernelRuleError):
        compile_scope(case["scope"])


@pytest.mark.parametrize("case", _vectors()["narrower"], ids=lambda c: c["name"])
def test_vectors_narrower(case):
    problem = check_narrower(compile_scope(case["child"]), compile_scope(case["parent"]))
    assert (problem is None) == case["ok"], problem


def test_profile_is_in_every_rule_set():
    assert _vectors()["profile"] == PROFILE_ID
    assert compile_scope([])["profile"] == PROFILE_ID


def test_same_scope_written_two_ways_gives_one_digest():
    a = compile_scope(
        [
            {"kind": "file", "path": "/b", "ops": ["read"]},
            {"kind": "file", "path": "/a", "ops": ["write", "read"]},
            {"kind": "connect", "host": "Example.com", "port": 443},
        ]
    )
    b = compile_scope(
        [
            {"kind": "connect", "port": 443, "host": "example.com"},
            {"kind": "file", "path": "/a/", "ops": ["read"]},
            {"kind": "file", "path": "/a", "ops": ["write"]},
            {"kind": "file", "path": "//b", "ops": ["read"]},
        ]
    )
    assert rule_set_digest(a) == rule_set_digest(b)


def test_any_change_changes_the_digest():
    base = compile_scope([{"kind": "file", "path": "/srv", "ops": ["read"]}])
    wider = compile_scope([{"kind": "file", "path": "/srv", "ops": ["read", "write"]}])
    once = compile_scope([{"kind": "file", "path": "/srv", "ops": ["read"], "singleUse": True}])
    digests = {rule_set_digest(r) for r in (base, wider, once)}
    assert len(digests) == 3


def test_kernel_scope_location():
    grant = {"credentialSubject": {"intent": {"kernelScope": []}}}
    assert kernel_scope_of(grant) == []
    assert compile_grant(grant)["rules"] == []
    for bad in (
        None,
        [],
        {},
        {"credentialSubject": {}},
        {"credentialSubject": {"intent": {}}},
        {"credentialSubject": {"intent": {"kernelScope": {}}}},
    ):
        with pytest.raises(KernelRuleError):
            kernel_scope_of(bad)


def test_icmp_rule_names_a_host_and_no_port():
    rule_set = compile_scope(
        [
            {"kind": "icmp", "host": "GW.example.com"},
            {"kind": "icmp", "host": "gw.example.com", "ops": ["ping"]},
            {"kind": "icmp", "host": "2001:DB8::1"},
            {"kind": "file", "path": "/srv", "ops": ["read"]},
        ]
    )
    assert [r["kind"] for r in rule_set["rules"]] == ["file", "icmp", "icmp"]
    assert rule_set["rules"][1:] == [
        {"kind": "icmp", "host": "2001:db8::1", "ops": ["ping"], "singleUse": False},
        {"kind": "icmp", "host": "gw.example.com", "ops": ["ping"], "singleUse": False},
    ]


@pytest.mark.parametrize(
    "entry",
    [
        {"kind": "icmp", "host": "10.0.0.1", "port": 7},
        {"kind": "icmp", "host": "10.0.0.1", "singleUse": True},
        {"kind": "icmp", "host": "10.0.0.1", "ops": ["connect"]},
        {"kind": "icmp", "host": "10.0.0.1", "ops": []},
        {"kind": "icmp"},
        {"kind": "icmp", "host": "fe80::1%eth0"},
    ],
)
def test_icmp_rule_refusals(entry):
    with pytest.raises(KernelRuleError):
        compile_scope([entry])


def test_icmp_changes_the_digest():
    base = compile_scope([{"kind": "connect", "host": "10.0.0.5", "port": 443}])
    with_ping = compile_scope(
        [
            {"kind": "connect", "host": "10.0.0.5", "port": 443},
            {"kind": "icmp", "host": "10.0.0.5"},
        ]
    )
    assert rule_set_digest(base) != rule_set_digest(with_ping)


def test_child_cannot_add_a_ping():
    parent = compile_scope([{"kind": "connect", "host": "10.0.0.5", "port": 443}])
    child = compile_scope([{"kind": "icmp", "host": "10.0.0.5"}])
    assert "ping" in check_narrower(child, parent)
    assert check_narrower(child, compile_scope([{"kind": "icmp", "host": "10.0.0.5"}])) is None
