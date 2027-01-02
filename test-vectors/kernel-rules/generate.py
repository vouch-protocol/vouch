"""
Generate the shared kernel rule set vectors (test-vectors/kernel-rules/vectors.json).

Python (vouch.tools.kernel_rules) is the source of truth. The Go helper
(ebpf/rules) MUST give the same answer for every case:

  - `compile`: compiling `scope` gives exactly `ruleSet`, whose canonical form
    (RFC 8785) is `canonical` and whose digest is `digest`
    ("u" + base64url_nopad(0x12 0x20 || SHA-256(canonical))).
  - `refuse`: compiling `scope` is refused.
  - `narrower`: check_narrower(child, parent) is accepted when `ok` is true and
    refused when it is false. Both sides are given as kernel scopes.

Run from the repo root:  python test-vectors/kernel-rules/generate.py
"""

import json
from pathlib import Path

from vouch.crypto.jcs import canonicalize
from vouch.tools.kernel_rules import (
    KernelRuleError,
    check_narrower,
    compile_scope,
    rule_set_digest,
)

COMPILE = [
    ("one folder", [{"kind": "file", "path": "/srv/project", "ops": ["write", "read"]}]),
    (
        "paths are normalized and merged",
        [
            {"kind": "file", "path": "//srv///project/", "ops": ["read"]},
            {"kind": "file", "path": "/srv/project", "ops": ["write"], "singleUse": False},
            {"kind": "file", "path": "/srv/project/deploy.sh", "ops": ["write"], "singleUse": True},
            {"kind": "file", "path": "/", "ops": ["read"]},
        ],
    ),
    (
        "single use wins when entries merge",
        [
            {"kind": "file", "path": "/data/x", "ops": ["read"]},
            {"kind": "file", "path": "/data/x", "ops": ["read"], "singleUse": True},
        ],
    ),
    (
        "hosts and addresses",
        [
            {"kind": "connect", "host": "API.Example.COM", "port": 443},
            {"kind": "connect", "host": "2001:DB8:0:0:0:0:0:1", "port": 8443, "ops": ["connect"]},
            {"kind": "connect", "host": "2001:db8:0:1:1:1:1:1", "port": 1},
            {"kind": "connect", "host": "10.0.0.5", "port": 8080, "singleUse": True},
            {"kind": "connect", "host": "10.0.0.5", "port": 80},
            {"kind": "connect", "host": "api.example.com", "port": 443, "singleUse": True},
        ],
    ),
    (
        "unicode and escapes in paths",
        [
            {"kind": "file", "path": "/data/café", "ops": ["read"]},
            {"kind": "file", "path": "/data/tab\there", "ops": ["read"]},
            {"kind": "file", "path": '/data/quote"back\\slash', "ops": ["read"]},
            {"kind": "file", "path": "/data/ line", "ops": ["read"]},
        ],
    ),
    (
        "ping hosts",
        [
            {"kind": "icmp", "host": "10.0.0.5"},
            {"kind": "icmp", "host": "2001:DB8::1", "ops": ["ping"]},
            {"kind": "icmp", "host": "Gateway.Example.COM"},
            {"kind": "icmp", "host": "gateway.example.com"},
            {"kind": "connect", "host": "10.0.0.5", "port": 443},
            {"kind": "file", "path": "/srv", "ops": ["read"]},
        ],
    ),
    ("empty scope", []),
    (
        "labels turn the breaker on",
        [
            {"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]},
            {"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []},
            {"kind": "file", "path": "/usr", "ops": ["read"]},
            {"kind": "connect", "host": "API.Example.COM", "port": 443},
            {"kind": "connect", "host": "10.0.0.5", "port": 5432, "labels": ["private_data"]},
            {"kind": "connect", "host": "10.0.0.6", "port": 123, "labels": []},
            {"kind": "icmp", "host": "gateway.example.com"},
            {"kind": "file", "path": "/srv/inbox", "ops": ["read"], "labels": ["untrusted_input"]},
        ],
    ),
    (
        "labels merge by union",
        [
            {"kind": "file", "path": "/srv/shared", "ops": ["read"], "labels": ["private_data"]},
            {
                "kind": "file",
                "path": "/srv/shared/",
                "ops": ["write"],
                "labels": ["exfiltration", "exfiltration"],
            },
            {"kind": "connect", "host": "10.0.0.5", "port": 443, "labels": []},
            {"kind": "connect", "host": "10.0.0.5", "port": 443, "labels": ["private_data"]},
            {
                "kind": "connect",
                "host": "hooks.example.com",
                "port": 443,
                "labels": ["untrusted_input", "private_data", "exfiltration"],
            },
            {"kind": "connect", "host": "hooks.example.com", "port": 443},
        ],
    ),
    (
        "empty labels on name lookups change nothing",
        [
            {"kind": "connect", "host": "10.0.0.53", "port": 53, "labels": []},
            {"kind": "connect", "host": "api.example.com", "port": 443, "labels": []},
        ],
    ),
    (
        "empty labels change nothing",
        [
            {"kind": "file", "path": "/srv/project", "ops": ["write", "read"], "labels": []},
            {"kind": "connect", "host": "10.0.0.5", "port": 8080, "labels": []},
        ],
    ),
    (
        "names that only look like numbers",
        [
            {"kind": "connect", "host": "0xg1", "port": 80},
            {"kind": "connect", "host": "0x", "port": 80},
            {"kind": "connect", "host": "0x7f.example", "port": 80},
            {"kind": "connect", "host": "cafe", "port": 80},
            {"kind": "connect", "host": "09a", "port": 80},
            {"kind": "connect", "host": "0x100000000", "port": 80},
            {"kind": "connect", "host": "1.2.3.0x100", "port": 80},
            {"kind": "icmp", "host": "0xdeadbeef.example"},
        ],
    ),
]

# Cases compiled as one grant of a chain in which another grant turns the
# breaker on ("chainBreaker": true in the vectors). The checks get stricter;
# the rule set and its digest never change.
CHAIN_COMPILE = [
    (
        "a chain with the breaker on leaves this rule set alone",
        [
            {"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []},
            {"kind": "connect", "host": "10.0.0.5", "port": 443},
        ],
    ),
]
CHAIN_REFUSE = [
    (
        "a writable place without labels in a chain with the breaker on",
        [{"kind": "file", "path": "/srv/work", "ops": ["read", "write"]}],
    ),
    (
        "name lookups with empty labels in a chain with the breaker on",
        [{"kind": "connect", "host": "10.0.0.53", "port": 53, "labels": []}],
    ),
    (
        "a host name with empty labels in a chain with the breaker on",
        [{"kind": "connect", "host": "api.example.com", "port": 443, "labels": []}],
    ),
]

# A scope whose labels are all empty lists must compile to exactly the rule set
# of the same scope with no labels at all: the breaker stays off, and every
# digest made before labels existed stays the same.
SAME_AS = {
    "empty labels change nothing": [
        {"kind": "file", "path": "/srv/project", "ops": ["write", "read"]},
        {"kind": "connect", "host": "10.0.0.5", "port": 8080},
    ],
    "empty labels on name lookups change nothing": [
        {"kind": "connect", "host": "10.0.0.53", "port": 53},
        {"kind": "connect", "host": "api.example.com", "port": 443},
    ],
    "a chain with the breaker on leaves this rule set alone": [
        {"kind": "file", "path": "/srv/work", "ops": ["read", "write"]},
        {"kind": "connect", "host": "10.0.0.5", "port": 443},
    ],
}

REFUSE = [
    ("relative path", [{"kind": "file", "path": "srv", "ops": ["read"]}]),
    ("dot dot", [{"kind": "file", "path": "/srv/../etc", "ops": ["read"]}]),
    ("single dot", [{"kind": "file", "path": "/srv/./x", "ops": ["read"]}]),
    ("unknown op", [{"kind": "file", "path": "/srv", "ops": ["execute"]}]),
    ("no ops", [{"kind": "file", "path": "/srv", "ops": []}]),
    ("unknown field", [{"kind": "file", "path": "/srv", "ops": ["read"], "deny": True}]),
    ("unknown kind", [{"kind": "listen", "host": "0.0.0.0", "port": 80}]),
    ("port zero", [{"kind": "connect", "host": "10.0.0.1", "port": 0}]),
    ("port too big", [{"kind": "connect", "host": "10.0.0.1", "port": 65536}]),
    ("port as text", [{"kind": "connect", "host": "10.0.0.1", "port": "443"}]),
    ("port as boolean", [{"kind": "connect", "host": "10.0.0.1", "port": True}]),
    ("singleUse as text", [{"kind": "file", "path": "/srv", "ops": ["read"], "singleUse": "yes"}]),
    ("mapped address", [{"kind": "connect", "host": "::ffff:10.0.0.1", "port": 80}]),
    ("zone", [{"kind": "connect", "host": "fe80::1%eth0", "port": 80}]),
    ("bad host", [{"kind": "connect", "host": "exa mple.com", "port": 80}]),
    ("non-ascii host", [{"kind": "connect", "host": "bücher.example", "port": 80}]),
    ("kelvin sign host", [{"kind": "connect", "host": "Kexample.com", "port": 80}]),
    ("numeric last label", [{"kind": "connect", "host": "1.2.3", "port": 80}]),
    ("leading zero address", [{"kind": "connect", "host": "010.0.0.1", "port": 80}]),
    ("hyphen edge", [{"kind": "connect", "host": "-bad.example", "port": 80}]),
    ("connect ops", [{"kind": "connect", "host": "10.0.0.1", "port": 80, "ops": ["read"]}]),
    ("path too long", [{"kind": "file", "path": "/" + "a" * 200, "ops": ["read"]}]),
    ("icmp with a port", [{"kind": "icmp", "host": "10.0.0.1", "port": 7}]),
    ("icmp single use", [{"kind": "icmp", "host": "10.0.0.1", "singleUse": True}]),
    ("icmp single use false", [{"kind": "icmp", "host": "10.0.0.1", "singleUse": False}]),
    ("icmp connect op", [{"kind": "icmp", "host": "10.0.0.1", "ops": ["connect"]}]),
    ("icmp no host", [{"kind": "icmp"}]),
    ("icmp bad host", [{"kind": "icmp", "host": "exa mple.com"}]),
    ("icmp mapped address", [{"kind": "icmp", "host": "::ffff:10.0.0.1"}]),
    ("not an object", ["/srv"]),
    ("hex address as a name", [{"kind": "connect", "host": "0x7f000001", "port": 80}]),
    ("hex address upper case", [{"kind": "connect", "host": "0X7F000001", "port": 80}]),
    ("hex address mixed case", [{"kind": "connect", "host": "0x7F00a001", "port": 80}]),
    ("hex address other", [{"kind": "connect", "host": "0xc0000201", "port": 80}]),
    ("hex last part, short form", [{"kind": "connect", "host": "127.0x1", "port": 80}]),
    ("hex last part, three parts", [{"kind": "connect", "host": "127.0.0x1", "port": 80}]),
    ("hex parts, full form", [{"kind": "connect", "host": "0x7f.0x0.0x0.0x1", "port": 80}]),
    ("hex first part, short form", [{"kind": "connect", "host": "0x7f.1", "port": 80}]),
    ("octal address as a name", [{"kind": "connect", "host": "017700000001", "port": 80}]),
    ("octal parts", [{"kind": "connect", "host": "0177.0.0.01", "port": 80}]),
    ("octal and hex mixed", [{"kind": "connect", "host": "0177.0x0.0.1", "port": 80}]),
    ("short form two parts", [{"kind": "connect", "host": "127.1", "port": 80}]),
    ("short form three parts", [{"kind": "connect", "host": "10.0.1", "port": 80}]),
    ("single number", [{"kind": "connect", "host": "2130706433", "port": 80}]),
    ("hex zero", [{"kind": "connect", "host": "0x0", "port": 80}]),
    ("hex address trailing dot", [{"kind": "connect", "host": "0x7f000001.", "port": 80}]),
    ("short form trailing dot", [{"kind": "connect", "host": "127.0x1.", "port": 80}]),
    ("icmp hex address as a name", [{"kind": "icmp", "host": "0x7F000001"}]),
    ("icmp octal and short form", [{"kind": "icmp", "host": "0177.0x1"}]),
    (
        "labels not a list",
        [{"kind": "file", "path": "/srv", "ops": ["read"], "labels": "private_data"}],
    ),
    ("unknown label", [{"kind": "file", "path": "/srv", "ops": ["read"], "labels": ["secret"]}]),
    ("label not text", [{"kind": "file", "path": "/srv", "ops": ["read"], "labels": [1]}]),
    (
        "lowered labels on a host name",
        [{"kind": "connect", "host": "api.example.com", "port": 443, "labels": ["private_data"]}],
    ),
    (
        "no labels on a host name",
        [
            {"kind": "connect", "host": "api.example.com", "port": 443, "labels": []},
            {"kind": "file", "path": "/srv", "ops": ["read"], "labels": ["private_data"]},
        ],
    ),
    (
        "ping a host name with one label",
        [{"kind": "icmp", "host": "gateway.example.com", "labels": ["exfiltration"]}],
    ),
    (
        "name lookups with lowered labels",
        [{"kind": "connect", "host": "10.0.0.53", "port": 53, "labels": ["exfiltration"]}],
    ),
    (
        "a writable place without labels while the breaker is on",
        [
            {"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]},
            {"kind": "file", "path": "/srv/work", "ops": ["read", "write"]},
        ],
    ),
    ("hex address as a name", [{"kind": "connect", "host": "0x7f000001", "port": 80}]),
    ("hex address upper case", [{"kind": "connect", "host": "0X7F000001", "port": 80}]),
    ("hex address mixed case", [{"kind": "connect", "host": "0x7F00a001", "port": 80}]),
    ("hex address other", [{"kind": "connect", "host": "0xc0000201", "port": 80}]),
    ("hex last part, short form", [{"kind": "connect", "host": "127.0x1", "port": 80}]),
    ("hex last part, three parts", [{"kind": "connect", "host": "127.0.0x1", "port": 80}]),
    ("hex parts, full form", [{"kind": "connect", "host": "0x7f.0x0.0x0.0x1", "port": 80}]),
    ("hex first part, short form", [{"kind": "connect", "host": "0x7f.1", "port": 80}]),
    ("octal address as a name", [{"kind": "connect", "host": "017700000001", "port": 80}]),
    ("octal parts", [{"kind": "connect", "host": "0177.0.0.01", "port": 80}]),
    ("octal and hex mixed", [{"kind": "connect", "host": "0177.0x0.0.1", "port": 80}]),
    ("short form two parts", [{"kind": "connect", "host": "127.1", "port": 80}]),
    ("short form three parts", [{"kind": "connect", "host": "10.0.1", "port": 80}]),
    ("single number", [{"kind": "connect", "host": "2130706433", "port": 80}]),
    ("hex zero", [{"kind": "connect", "host": "0x0", "port": 80}]),
    ("hex address trailing dot", [{"kind": "connect", "host": "0x7f000001.", "port": 80}]),
    ("short form trailing dot", [{"kind": "connect", "host": "127.0x1.", "port": 80}]),
    ("icmp hex address as a name", [{"kind": "icmp", "host": "0x7F000001"}]),
    ("icmp octal and short form", [{"kind": "icmp", "host": "0177.0x1"}]),
    (
        "too many entries",
        [{"kind": "file", "path": "/f%d" % i, "ops": ["read"]} for i in range(129)],
    ),
]

PARENT = [
    {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
    {"kind": "file", "path": "/srv/project/secret", "ops": ["read"], "singleUse": True},
    {"kind": "file", "path": "/usr", "ops": ["read"]},
    {"kind": "connect", "host": "api.example.com", "port": 443},
    {"kind": "connect", "host": "10.0.0.5", "port": 8080, "singleUse": True},
    {"kind": "icmp", "host": "10.0.0.5"},
]

NARROWER = [
    ("same rules", PARENT, True),
    ("nothing", [], True),
    (
        "a sub-folder, read only",
        [{"kind": "file", "path": "/srv/project/src", "ops": ["read"]}],
        True,
    ),
    (
        "write where the parent only reads",
        [{"kind": "file", "path": "/usr/lib", "ops": ["write"]}],
        False,
    ),
    ("a wider folder", [{"kind": "file", "path": "/srv", "ops": ["read"]}], False),
    (
        "a folder that only shares a name prefix",
        [{"kind": "file", "path": "/srv/projectx", "ops": ["read"]}],
        False,
    ),
    (
        "dropping the single-use limit",
        [{"kind": "file", "path": "/srv/project/secret", "ops": ["read"]}],
        False,
    ),
    (
        "dropping the single-use limit through the folder above",
        [{"kind": "file", "path": "/srv/project", "ops": ["read"]}],
        False,
    ),
    (
        "keeping the single-use limit",
        [{"kind": "file", "path": "/srv/project/secret", "ops": ["read"], "singleUse": True}],
        True,
    ),
    ("another port", [{"kind": "connect", "host": "api.example.com", "port": 80}], False),
    ("another host", [{"kind": "connect", "host": "evil.example", "port": 443}], False),
    (
        "a connect the parent allows once",
        [{"kind": "connect", "host": "10.0.0.5", "port": 8080}],
        False,
    ),
    (
        "the same connect once",
        [{"kind": "connect", "host": "10.0.0.5", "port": 8080, "singleUse": True}],
        True,
    ),
    ("a ping the parent allows", [{"kind": "icmp", "host": "10.0.0.5"}], True),
    ("a ping to another host", [{"kind": "icmp", "host": "10.0.0.6"}], False),
    (
        "a ping where the parent only connects",
        [{"kind": "icmp", "host": "api.example.com"}],
        False,
    ),
    (
        "adding a single-use limit",
        [{"kind": "file", "path": "/usr/lib", "ops": ["read"], "singleUse": True}],
        True,
    ),
]


def main() -> None:
    compile_cases = []
    for chain, cases in ((False, COMPILE), (True, CHAIN_COMPILE)):
        for name, scope in cases:
            rule_set = compile_scope(scope, chain_breaker=chain)
            if name in SAME_AS:
                assert rule_set == compile_scope(SAME_AS[name]), name
            case = {"name": name, "scope": scope}
            if chain:
                case["chainBreaker"] = True
            case.update(
                {
                    "ruleSet": rule_set,
                    "canonical": canonicalize(rule_set).decode("utf-8"),
                    "digest": rule_set_digest(rule_set),
                }
            )
            compile_cases.append(case)
    refuse_cases = []
    for chain, cases in ((False, REFUSE), (True, CHAIN_REFUSE)):
        for name, scope in cases:
            try:
                compile_scope(scope, chain_breaker=chain)
            except KernelRuleError:
                case = {"name": name, "scope": scope}
                if chain:
                    case["chainBreaker"] = True
                    # The same scope alone compiles: only the chain refuses it.
                    compile_scope(scope)
                refuse_cases.append(case)
                continue
            raise SystemExit("expected a refusal: %s" % name)
    parent_set = compile_scope(PARENT)
    narrower_cases = []
    for name, child, ok in NARROWER:
        got = check_narrower(compile_scope(child), parent_set) is None
        if got != ok:
            raise SystemExit("unexpected narrower result: %s" % name)
        narrower_cases.append({"name": name, "parent": PARENT, "child": child, "ok": ok})
    out = {
        "description": __doc__.strip().split("\n\n", 1)[1],
        "profile": parent_set["profile"],
        "compile": compile_cases,
        "refuse": refuse_cases,
        "narrower": narrower_cases,
    }
    path = Path(__file__).with_name("vectors.json")
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
