"""Tests for kernel rule sets (``vouch.tools.kernel_rules``).

The shared vectors in ``test-vectors/kernel-rules`` are also checked by the Go
helper (``ebpf/rules``), so both compile every grant to the same bytes.
"""

import json
import random
import socket
import sys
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
    rule_set = compile_scope(case["scope"], chain_breaker=case.get("chainBreaker", False))
    assert rule_set == case["ruleSet"]
    assert canonicalize(rule_set).decode("utf-8") == case["canonical"]
    assert rule_set_digest(rule_set) == case["digest"]


@pytest.mark.parametrize("case", _vectors()["refuse"], ids=lambda c: c["name"])
def test_vectors_refuse(case):
    with pytest.raises(KernelRuleError):
        compile_scope(case["scope"], chain_breaker=case.get("chainBreaker", False))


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


# ---------------------------------------------------------------------------
# Breaker labels
# ---------------------------------------------------------------------------


def test_labels_off_leave_every_old_digest_alone():
    """A scope without labels, or with only empty lists, compiles exactly as
    before labels existed."""
    plain = [{"kind": "file", "path": "/srv", "ops": ["read"]}]
    empty = [{"kind": "file", "path": "/srv", "ops": ["read"], "labels": []}]
    assert compile_scope(plain) == compile_scope(empty)
    assert "labels" not in compile_scope(plain)["rules"][0]


def test_network_entries_default_to_exfiltration_and_untrusted_input():
    rule_set = compile_scope(
        [
            {"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]},
            {"kind": "connect", "host": "api.example.com", "port": 443},
            {"kind": "icmp", "host": "10.0.0.1"},
        ]
    )
    by_kind = {r["kind"]: r for r in rule_set["rules"]}
    assert by_kind["connect"]["labels"] == ["exfiltration", "untrusted_input"]
    assert by_kind["icmp"]["labels"] == ["exfiltration", "untrusted_input"]
    assert by_kind["file"]["labels"] == ["private_data"]


def test_only_an_address_may_lower_network_labels():
    compile_scope(
        [{"kind": "connect", "host": "10.0.0.5", "port": 5432, "labels": ["private_data"]}]
    )
    with pytest.raises(KernelRuleError, match="must include"):
        compile_scope(
            [
                {
                    "kind": "connect",
                    "host": "db.example.com",
                    "port": 5432,
                    "labels": ["private_data"],
                }
            ]
        )


def test_tree_file_labels():
    from vouch.tools.kernel_rules import tree_file_labels

    sets = [
        compile_scope([{"kind": "file", "path": "/srv", "ops": ["read"], "labels": []}]),
        compile_scope(
            [{"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]}]
        ),
    ]
    assert tree_file_labels(sets, "/srv/secret/key") == ["private_data"]
    assert tree_file_labels(sets, "/srv/other") == []


# A host name that the network stack would read as an IPv4 address.
ATON_HOSTS = [
    "0x7f000001",
    "0X7F000001",
    "0x7F00a001",
    "0xc0000201",
    "0x0",
    "0xffffffff",
    "127.0x1",
    "127.0.0x1",
    "0x7f.0x0.0x0.0x1",
    "0177.0x1",
    "10.0.0xff",
    "10.0xffff",
]


@pytest.mark.parametrize("kind", ["connect", "icmp"])
@pytest.mark.parametrize("host", ATON_HOSTS)
def test_host_written_as_another_ip_form_is_refused(kind, host):
    entry = {"kind": kind, "host": host}
    if kind == "connect":
        entry["port"] = 443
    with pytest.raises(KernelRuleError, match="IP address written another way"):
        compile_scope([entry])


@pytest.mark.parametrize(
    "host",
    [
        "0x7f000001.",
        "127.0x1.",
        "017700000001",
        "0177.0.0.01",
        "0177.0x0.0.1",
        "0x7f.1",
        "127.1",
        "2130706433",
    ],
)
def test_other_ip_forms_stay_refused(host):
    with pytest.raises(KernelRuleError):
        compile_scope([{"kind": "connect", "host": host, "port": 443}])


@pytest.mark.parametrize(
    "host",
    [
        "0x",
        "0xg1",
        "0x7f.example",
        "cafe",
        "09a",
        "0x100000000",
        "1.2.3.0x100",
        "1.2.3.4.0x5",
        "deadbeef",
    ],
)
def test_names_that_only_look_like_numbers_are_kept(host):
    rule_set = compile_scope([{"kind": "connect", "host": host, "port": 443}])
    assert rule_set["rules"][0]["host"] == host


def test_a_child_cannot_sneak_loopback_in_as_a_name():
    parent = compile_scope([{"kind": "connect", "host": "api.example.com", "port": 443}])
    with pytest.raises(KernelRuleError):
        check_narrower(
            compile_scope([{"kind": "connect", "host": "0x7f000001", "port": 443}]), parent
        )


@pytest.mark.skipif(sys.platform != "linux", reason="compares against glibc inet_aton")
def test_address_rule_matches_glibc_inet_aton():
    from vouch.tools.kernel_rules import _is_inet_aton_address

    def aton(text):
        try:
            socket.inet_aton(text)
        except OSError:
            return False
        return True

    rng = random.Random(20270101)
    alphabet = "0123456789abcdefx"
    for _ in range(50000):
        host = ".".join(
            "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 11)))
            for _ in range(rng.randint(1, 5))
        )
        assert _is_inet_aton_address(host) == aton(host), host


@pytest.mark.parametrize(
    "host,want",
    [
        ("0", True),
        ("00", True),
        ("08", False),
        ("0x", False),
        ("0x.1", False),
        ("0xffffffff", True),
        ("0x100000000", False),
        ("4294967295", True),
        ("4294967296", False),
        ("1.16777215", True),
        ("1.16777216", False),
        ("1.2.65535", True),
        ("1.2.65536", False),
        ("1.2.3.255", True),
        ("1.2.3.256", False),
        ("256.1", False),
        ("1.2.3.4.5", False),
        ("1.2.3.4.", False),
        ("", False),
        ("0xffffffffffffffffff", False),
        ("1..2", False),
    ],
)
def test_address_rule_edges_match_the_rust_core(host, want):
    from vouch.tools.kernel_rules import _is_inet_aton_address

    assert _is_inet_aton_address(host) is want


def test_chain_breaker_on_matches_the_core():
    """The Rust core's kernelChainBreaker gives the same chain flag as
    chain_breaker_on, over every vector scope and chains of them."""
    from vouch import _corecall
    from vouch.tools.kernel_rules import chain_breaker_on

    scopes = [c["scope"] for c in _vectors()["compile"] + _vectors()["refuse"]]
    grants = [{"credentialSubject": {"intent": {"kernelScope": s}}} for s in scopes]
    chains = [[g] for g in grants] + [grants[:3], grants[-3:], grants, [], [{"not": "a grant"}]]
    rnd = random.Random(7)
    chains += [rnd.sample(grants, 3) for _ in range(50)]
    for chain in chains:
        texts = [json.dumps(g) for g in chain]
        core = _corecall.call_secret("tool_rules", {"fn": "kernelChainBreaker", "grants": texts})
        assert core["chainBreaker"] is chain_breaker_on(chain), chain
