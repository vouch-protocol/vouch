"""The policy file loader: vouch-policy.json, found, read and checked.

One test (or one parametrised case) per rule of the policy spec, sections 3
to 7: valid files, each kind of invalid file, the search order and the
environment rules, and the JSON Schema agreeing with the loader.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys

import pytest

from vouch.crypto.multikey import decode as multikey_decode
from vouch.exceptions import PolicyError
from vouch.policy import (
    Policy,
    check_signer,
    check_vitals,
    load_policy,
    policy_schema,
    resolve_policy,
)
from vouch.policy._file import parse_policy_text

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLE_A = os.path.join(HERE, "policy_files", "example_a.json")
EXAMPLE_B = os.path.join(HERE, "policy_files", "example_b.json")
REPO = os.path.dirname(HERE)

ED = "z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz"
AGENT = "did:web:agents.acme.com:nightly"


def base(**sections):
    doc = {
        "version": 1,
        "target": "t",
        "trust": {"issuers": [AGENT]},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    doc.update(sections)
    return doc


def errors_of(document, **kwargs):
    with pytest.raises(PolicyError) as caught:
        Policy.from_dict(document, env={}, **kwargs)
    return str(caught.value).splitlines()


def write(tmp_path, name, body, mode=0o600):
    path = tmp_path / name
    path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
    os.chmod(path, mode)
    return str(path)


# ---------------------------------------------------------------------------
# Valid files
# ---------------------------------------------------------------------------


def test_worked_example_a_loads_with_its_meaning():
    p = load_policy(EXAMPLE_A, env={})
    assert p.target == "reports"
    assert p.trust.roots == ("did:web:acme.com",)
    assert p.trust.delegates_accepted
    assert p.credential.max_lifetime == 600
    assert p.network.fetch_hosts == ("acme.com", "agents.acme.com", "status.acme.com")
    assert p.freshness.tier("sensitive").status_max_age == 3600
    assert p.rules.check(AGENT, "read_file", "reports", "reports/q3.txt").allow
    assert p.rules.check("did:web:other", "read_file", "reports", "reports/public/a").allow
    assert not p.rules.check("did:web:other", "read_file", "reports", "reports/q3.txt").allow


def test_worked_example_b_loads_with_its_meaning():
    p = load_policy(EXAMPLE_B, env={})
    payer = p.trust.keys["did:web:agents.example.org:payer"]
    assert payer.mldsa is not None
    assert p.freshness.tier("critical").require_session
    assert p.heartbeat.trusted_vitals == ("did:web:vitals.example.org",)
    v = check_vitals(p)
    assert (v.interval, v.live_pass_validity, v.require_audience) == (30, 45, True)
    assert p.network.allowed_hosts == ("vitals.example.org",)
    decision = p.rules.check(
        "did:web:agents.example.org:payer",
        "pay_invoice",
        "payments",
        "https://pay.example.org/invoices/17/pay",
    )
    assert decision.allow and decision.tier == "critical"


def test_the_smallest_policy_is_just_the_version():
    p = Policy.from_dict({"version": 1}, env={})
    assert p.credential.max_lifetime == 3600
    assert p.signing.default_validity == 300 and p.signing.max_validity == 3600
    assert p.heartbeat.vitals_service is None


@pytest.mark.post_quantum_default
def test_post_quantum_is_on_by_default_and_can_be_turned_off():
    effective = Policy.from_dict({"version": 1}, env={}).to_dict()
    assert effective["credential"]["requirePostQuantum"] is True
    assert effective["signing"]["hybrid"] is True
    off = Policy.from_dict(
        {
            "version": 1,
            "credential": {"requirePostQuantum": False},
            "signing": {"hybrid": False},
        },
        env={},
    )
    assert off.credential.require_post_quantum is False
    assert off.to_dict()["signing"]["hybrid"] is False


def test_defaults_are_filled_in_and_the_effective_policy_loads_again():
    p = load_policy(EXAMPLE_B, env={})
    effective = p.to_dict()
    assert effective["credential"]["maxLifetime"] == "2m"
    assert effective["signing"] == {
        "defaultValidity": "5m",
        "maxValidity": "1h",
        "hybrid": True,
        "consent": "never",
        "allowAnyAction": False,
        "allowGrants": False,
    }
    again = Policy.from_dict(effective, env={})
    assert again.to_dict() == effective


def test_yaml_is_read_when_the_name_says_so(tmp_path):
    path = write(
        tmp_path,
        "vouch-policy.yaml",
        "version: 1\ntarget: t\ntrust:\n  issuers: ['did:web:a.example']\n"
        "rules:\n  - did: '*'\n    allow:\n      - action: read\n        resource: '**'\n",
    )
    p = load_policy(path, env={})
    assert p.rules.check("did:web:a.example", "read", "t", "x").allow


def test_a_policy_is_frozen():
    import dataclasses

    p = Policy.from_dict(base(), env={})
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.signing.hybrid = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# The search order (spec 6.1)
# ---------------------------------------------------------------------------


def test_an_explicit_path_wins_over_vouch_policy_and_the_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, "vouch-policy.json", json.dumps(base(target="cwd")))
    env_file = write(tmp_path, "env.json", json.dumps(base(target="env")))
    explicit = write(tmp_path, "explicit.json", json.dumps(base(target="explicit")))
    assert load_policy(explicit, env={"VOUCH_POLICY": env_file}).target == "explicit"
    assert load_policy(env={"VOUCH_POLICY": env_file}).target == "env"
    assert load_policy(env={}).target == "cwd"


def test_json_comes_before_yaml_in_the_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, "vouch-policy.yml", "version: 1\ntarget: yml\n")
    assert load_policy(env={}).target == "yml"
    write(tmp_path, "vouch-policy.yaml", "version: 1\ntarget: yaml\n")
    assert load_policy(env={}).target == "yaml"
    write(tmp_path, "vouch-policy.json", '{"version": 1, "target": "json"}')
    assert load_policy(env={}).target == "json"


def test_a_missing_vouch_policy_file_is_an_error_not_a_fall_through(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path, "vouch-policy.json", json.dumps(base()))
    with pytest.raises(
        PolicyError, match=r"typo\.json: there is no such file\. To make it: vouch policy init "
    ):
        load_policy(env={"VOUCH_POLICY": str(tmp_path / "typo.json")})


def test_no_policy_names_every_place_to_put_one(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(PolicyError) as caught:
        load_policy(env={})
    text = str(caught.value)
    assert "VOUCH_POLICY" in text and "vouch-policy.json" in text and "in code" in text
    assert "VOUCH_DIR" not in text


def test_services_never_read_the_personal_policy_but_the_cli_does(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "vdir"
    home.mkdir()
    write(home, "policy.json", json.dumps(base(target="personal")))
    env = {"VOUCH_DIR": str(home)}
    with pytest.raises(PolicyError, match="no policy file"):
        load_policy(env=env)
    assert load_policy(env=env, cli=True).target == "personal"
    with pytest.raises(PolicyError, match=r"VOUCH_DIR/policy\.json"):
        load_policy(env={"VOUCH_DIR": str(tmp_path / "empty")}, cli=True)


def test_the_working_directory_comes_before_the_personal_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "vdir"
    home.mkdir()
    write(home, "policy.json", json.dumps(base(target="personal")))
    write(tmp_path, "vouch-policy.json", json.dumps(base(target="cwd")))
    assert load_policy(env={"VOUCH_DIR": str(home)}, cli=True).target == "cwd"


def test_resolve_policy_takes_a_policy_a_dict_or_a_path(tmp_path):
    p = Policy.from_dict(base(), env={})
    assert resolve_policy(p) is p
    assert resolve_policy(base(), env={}).target == "t"
    assert resolve_policy(write(tmp_path, "p.json", json.dumps(base())), env={}).target == "t"
    with pytest.raises(PolicyError):
        resolve_policy(42)


# ---------------------------------------------------------------------------
# Reading the file (spec 6.2 steps 1 and 2)
# ---------------------------------------------------------------------------


def test_a_file_over_one_mebibyte_is_refused(tmp_path):
    body = '{"version": 1, "description": "' + "x" * (1024 * 1024) + '"}'
    with pytest.raises(PolicyError, match="larger than 1 MiB"):
        load_policy(write(tmp_path, "big.json", body), env={})


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
@pytest.mark.parametrize("mode", [0o602, 0o666, 0o646])
def test_a_file_other_users_can_change_is_refused(tmp_path, mode):
    path = write(tmp_path, "p.json", json.dumps(base()), mode=mode)
    fix = rf"can be changed by other users \(to fix it, run: chmod go-w {re.escape(path)}\)"
    with pytest.raises(PolicyError, match=fix):
        load_policy(path, env={})


@pytest.mark.skipif(os.name != "posix", reason="POSIX FIFOs")
def test_a_fifo_is_not_a_policy_file(tmp_path):
    path = str(tmp_path / "fifo.json")
    os.mkfifo(path, 0o600)
    with pytest.raises(PolicyError, match=r"cannot read the policy file \(not a regular file\)"):
        load_policy(path, env={})


def test_a_directory_is_not_a_policy_file(tmp_path):
    with pytest.raises(PolicyError, match="cannot read the policy file"):
        load_policy(str(tmp_path), env={})


@pytest.mark.parametrize(
    "body, message",
    [
        (b"\xef\xbb\xbf" + b'{"version": 1}', "not valid JSON"),
        (b'{"version": 1,}', "not valid JSON"),
        (b"\xff\xfe", "not valid JSON"),
        (b'{"version": 1, "description": "\\ud800"}', "not valid JSON"),
        (b"[" * 65 + b"]" * 65, "nested more than 64 levels"),
        (b'{"version": 1, "credential": {"maxBytes": ' + b"9" * 4301 + b"}}", "not valid JSON"),
    ],
)
def test_text_that_is_not_strict_json_is_refused(tmp_path, body, message):
    with pytest.raises(PolicyError, match=message):
        load_policy(write(tmp_path, "p.json", body), env={})


def test_a_file_that_is_not_json_or_yaml_says_which_line(tmp_path):
    def near(name, text):
        with pytest.raises(PolicyError) as caught:
            load_policy(write(tmp_path, name, text), env={})
        return str(caught.value).rpartition(": not valid ")[2]

    assert near("a.json", '{\n  "version": 1,\n  "target" "a"\n}') == "JSON (near line 3)"
    assert near("b.json", '{\n  "version": 1\n') == "JSON (near line 3)"
    pytest.importorskip("yaml")
    assert near("c.yaml", "version: 1\ntarget: [a\nrules: }\n") == "YAML (near line 3)"


def test_duplicate_keys_are_named_by_pointer(tmp_path):
    body = '{"version": 1, "trust": {"issuers": [], "issuers": []}, "target": "a", "target": "b"}'
    with pytest.raises(PolicyError) as caught:
        load_policy(write(tmp_path, "p.json", body), env={})
    lines = str(caught.value).splitlines()
    assert any(line.endswith(': /trust: duplicate key "issuers"') for line in lines)
    assert any(line.endswith(': /: duplicate key "target"') for line in lines)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_nan_and_infinity_are_refused_with_their_pointer(tmp_path, constant):
    body = '{"version": 1, "heartbeat": {"vitalsService": {"initialTrust": %s}}}' % constant
    with pytest.raises(
        PolicyError, match="/heartbeat/vitalsService/initialTrust: NaN and Infinity"
    ):
        load_policy(write(tmp_path, "p.json", body), env={})


@pytest.mark.parametrize(
    "body",
    [
        "version: 1\na: &x 1\nb: *x\n",
        "version: 1\nbase: &b {k: 1}\nother:\n  <<: *b\n",
        "version: 1\n1: one\n",
        "version: 1\ndescription: 2026-12-03\ntarget: [\n",
    ],
)
def test_yaml_anchors_merge_keys_and_non_string_keys_are_refused(tmp_path, body):
    with pytest.raises(PolicyError, match="not valid YAML"):
        load_policy(write(tmp_path, "p.yaml", body), env={})


def test_a_yaml_date_stays_a_string_and_a_yaml_duplicate_is_named(tmp_path):
    p = load_policy(write(tmp_path, "p.yml", "version: 1\ndescription: 2026-12-03\n"), env={})
    assert p.version == 1
    with pytest.raises(PolicyError, match='/trust: duplicate key "roots"'):
        load_policy(
            write(tmp_path, "q.yml", "version: 1\ntrust:\n  roots: []\n  roots: []\n"), env={}
        )


def test_yaml_nan_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="NaN and Infinity"):
        load_policy(write(tmp_path, "p.yaml", "version: 1\nheartbeat:\n  quorum: .nan\n"), env={})


def test_parse_reports_problems_together_with_the_schema_errors(tmp_path):
    body = '{"version": 1, "version": 1, "trust": {"isuers": []}}'
    with pytest.raises(PolicyError) as caught:
        load_policy(write(tmp_path, "p.json", body), env={})
    lines = str(caught.value).splitlines()
    assert len(lines) == 2
    assert 'duplicate key "version"' in lines[0]
    assert 'unknown key "isuers"' in lines[1]


# ---------------------------------------------------------------------------
# The document (spec 6.2 steps 3 and 4, and section 7)
# ---------------------------------------------------------------------------


def test_every_error_is_collected_and_each_names_source_and_pointer():
    lines = errors_of(
        {
            "version": 2,
            "resourse": 1,
            "trust": {"issuers": ["bogus"]},
            "credential": {"maxLifetime": 3600},
            "rules": [{"did": "x", "allow": [{"action": "a", "resourse": "**"}]}],
        },
        source="vouch-policy.json",
    )
    assert (
        "vouch-policy.json: /version: unsupported version 2; this loader reads version 1" in lines
    )
    assert 'vouch-policy.json: unknown key "resourse"' in lines
    assert "vouch-policy.json: /trust/issuers/0: is not a DID" in lines
    assert any("/credential/maxLifetime: must be a duration" in line for line in lines)
    assert 'vouch-policy.json: /rules/0/did: must be a DID or "*"' in lines
    assert 'vouch-policy.json: /rules/0/allow/0: unknown key "resourse"' in lines
    assert "vouch-policy.json: /rules/0/allow/0/resource: must be a non-empty string" in lines


def test_the_version_is_required():
    assert errors_of({}) == ["<memory>: /version: version is required"]
    assert errors_of({"version": True})[0].endswith(
        "unsupported version True; this loader reads version 1"
    )


@pytest.mark.parametrize("document", [[], "x", 1, None])
def test_a_policy_must_be_an_object(document):
    assert errors_of(document) == ["<memory>: /: policy must be a JSON object"]


@pytest.mark.parametrize(
    "section, key",
    [
        ("trust", "issuer"),
        ("credential", "maxLifeTime"),
        ("checks", "revocations"),
        ("freshness", "tier"),
        ("network", "replay"),
        ("heartbeat", "trustedValidators"),
        ("signing", "allowAny"),
    ],
)
def test_unknown_keys_in_every_section_are_refused(section, key):
    lines = errors_of(base(**{section: {key: True}}))
    assert lines == [f'<memory>: /{section}: unknown key "{key}"']


@pytest.mark.parametrize(
    "where, document",
    [
        ("/freshness/tiers/routine", {"freshness": {"tiers": {"routine": {"max": 1}}}}),
        (
            "/freshness/tiers/critical/authority",
            {"freshness": {"tiers": {"critical": {"authority": {"x": 1}}}}},
        ),
        ("/freshness/tiers", {"freshness": {"tiers": {"urgent": {}}}}),
        ("/heartbeat/client", {"heartbeat": {"client": {"url": "x"}}}),
        ("/heartbeat/vitalsService", {"heartbeat": {"vitalsService": {"agent": []}}}),
        (
            "/trust/keys/did:web:a.example",
            {"trust": {"keys": {"did:web:a.example": {"ed25519": ED, "rsa": "z1"}}}},
        ),
    ],
)
def test_unknown_keys_in_nested_objects_are_refused(where, document):
    lines = errors_of(base(**document))
    assert any(line.startswith(f"<memory>: {where}: unknown key") for line in lines), lines


@pytest.mark.parametrize(
    "document, pointer, message",
    [
        ({"trust": {"allowAnyIssuer": "yes"}}, "/trust/allowAnyIssuer", "must be a boolean"),
        ({"trust": {"issuers": "did:web:a"}}, "/trust/issuers", "must be a list"),
        ({"trust": {"keys": []}}, "/trust/keys", "must be an object"),
        ({"credential": {"maxBytes": "1"}}, "/credential/maxBytes", "must be an integer"),
        ({"credential": {"maxBytes": 1.5}}, "/credential/maxBytes", "must be an integer"),
        (
            {"credential": {"maxBytes": 100}},
            "/credential/maxBytes",
            "must be between 1024 and 4194304",
        ),
        (
            {"credential": {"maxLifetime": "13h"}},
            "/credential/maxLifetime",
            "must be between 1s and 12h",
        ),
        (
            {"credential": {"maxLifetime": "0s"}},
            "/credential/maxLifetime",
            "must be between 1s and 12h",
        ),
        ({"credential": {"clockSkew": "3m"}}, "/credential/clockSkew", "must be between 0s and 2m"),
        (
            {"credential": {"maxPresentationLifetime": "367d"}},
            "/credential/maxPresentationLifetime",
            "must be between 1s and 366d",
        ),
        ({"credential": {"maxLifetime": "05s"}}, "/credential/maxLifetime", "must be a duration"),
        (
            {"checks": {"chain": "always"}},
            "/checks/chain",
            'must be "auto", "required" or "optional"',
        ),
        ({"network": {"workers": 0}}, "/network/workers", "must be between 1 and 256"),
        ({"network": {"maxPending": 70000}}, "/network/maxPending", "must be between 1 and 65536"),
        (
            {"network": {"maxPendingPerHost": 0}},
            "/network/maxPendingPerHost",
            "must be between 1 and 65536",
        ),
        (
            {"network": {"fetchHosts": ["https://a.example"]}},
            "/network/fetchHosts/0",
            "is not a host name",
        ),
        ({"network": {"allowedHosts": ["a b"]}}, "/network/allowedHosts/0", "is not a host name"),
        (
            {"network": {"allowedOrigins": ["app.example.com"]}},
            "/network/allowedOrigins/0",
            "is not an origin",
        ),
        ({"network": {"fetchBudget": "10m"}}, "/network/fetchBudget", "must be between 1s and 5m"),
        (
            {"freshness": {"defaultTier": "urgent"}},
            "/freshness/defaultTier",
            "must be one of routine, sensitive, critical",
        ),
        (
            {"freshness": {"authorityEpochMaxStep": 0}},
            "/freshness/authorityEpochMaxStep",
            "must be between 1 and 1000000",
        ),
        (
            {"freshness": {"tiers": {"routine": {"trustThreshold": 1.5}}}},
            "/freshness/tiers/routine/trustThreshold",
            "must be between 0 and 1",
        ),
        (
            {"freshness": {"tiers": {"routine": {"trustThreshold": True}}}},
            "/freshness/tiers/routine/trustThreshold",
            "must be a number",
        ),
        (
            {"freshness": {"tiers": {"critical": {"intentSealMaxAge": "2d"}}}},
            "/freshness/tiers/critical/intentSealMaxAge",
            "must be between 1s and 1d",
        ),
        ({"heartbeat": {"quorum": 17}}, "/heartbeat/quorum", "must be between 1 and 16"),
        (
            {"heartbeat": {"client": {"vitals": "ftp://v"}}},
            "/heartbeat/client/vitals",
            "must be an http:// or https:// URL",
        ),
        (
            {"heartbeat": {"vitalsService": {"maxMissed": 1001}}},
            "/heartbeat/vitalsService/maxMissed",
            "must be between 0 and 1000",
        ),
        (
            {"heartbeat": {"vitalsService": {"decayLambda": 0}}},
            "/heartbeat/vitalsService/decayLambda",
            "must be between more than 0 and 10",
        ),
        (
            {"heartbeat": {"vitalsService": {"initialTrust": 2}}},
            "/heartbeat/vitalsService/initialTrust",
            "must be between 0 and 1",
        ),
        (
            {"heartbeat": {"vitalsService": {"scope": []}}},
            "/heartbeat/vitalsService/scope",
            "must name at least one scope",
        ),
        (
            {"heartbeat": {"vitalsService": {"agents": ["x"]}}},
            "/heartbeat/vitalsService/agents/0",
            "is not a DID",
        ),
        (
            {"signing": {"consent": "sometimes"}},
            "/signing/consent",
            'must be "never", "first-use" or "always"',
        ),
        ({"signing": {"maxValidity": "13h"}}, "/signing/maxValidity", "must be between 1s and 12h"),
        ({"signing": {"hybrid": 1}}, "/signing/hybrid", "must be a boolean"),
        ({"description": 7}, "/description", "must be a string"),
        ({"target": ""}, "/target", "must be a non-empty string"),
        (
            {"target": "a\nb"},
            "/target",
            "must be at most 256 characters, with no control characters",
        ),
    ],
)
def test_each_value_rule(document, pointer, message):
    lines = errors_of(base(**document))
    assert any(line.startswith(f"<memory>: {pointer}: {message}") for line in lines), lines


@pytest.mark.parametrize(
    "value, message",
    [
        ('{"kty": "OKP"}', "is not an Ed25519 Multikey"),
        ("z6Mk", "is not an Ed25519 Multikey"),
        # A did:key style ML-DSA key where an Ed25519 one belongs.
        (None, "is not an Ed25519 Multikey"),
    ],
)
def test_a_pinned_key_must_be_an_ed25519_multikey(value, message):
    lines = errors_of(base(trust={"keys": {AGENT: value}}))
    assert lines == [f"<memory>: /trust/keys/{AGENT}: {message}"]


def test_a_weak_ed25519_key_is_named_as_weak():
    from vouch.crypto.ed25519_check import small_order_encodings
    from vouch.crypto.multikey import _b58encode

    weak = "z" + _b58encode(b"\xed\x01" + sorted(small_order_encodings())[0])
    assert errors_of(base(trust={"keys": {AGENT: weak}})) == [
        f"<memory>: /trust/keys/{AGENT}: is a weak Ed25519 key"
    ]


def test_an_mldsa_key_must_be_an_mldsa_multikey_and_ed25519_is_required():
    from vouch.crypto.multikey import REASON_PQ_KEY_NOT_BASE64URL, _b58encode
    from vouch.keys import new_post_quantum_key

    # An Ed25519 key is base58btc ("z"), which an ML-DSA key never is.
    lines = errors_of(base(trust={"keys": {AGENT: {"ed25519": ED, "mldsa": ED}}}))
    assert lines == [f"<memory>: /trust/keys/{AGENT}/mldsa: {REASON_PQ_KEY_NOT_BASE64URL}"]
    # An Ed25519 key in base64url is not an ML-DSA key either.
    raw = multikey_decode(ED)[1]
    as_u = "u" + base64.urlsafe_b64encode(b"\xed\x01" + raw).decode().rstrip("=")
    lines = errors_of(base(trust={"keys": {AGENT: {"ed25519": ED, "mldsa": as_u}}}))
    assert lines == [f"<memory>: /trust/keys/{AGENT}/mldsa: is not an ML-DSA Multikey"]
    # A real ML-DSA key in base58btc is refused with the plain reason.
    real = new_post_quantum_key().public_key
    body = real[1:]
    z = "z" + _b58encode(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    lines = errors_of(base(trust={"keys": {AGENT: {"ed25519": ED, "mldsa": z}}}))
    assert lines == [f"<memory>: /trust/keys/{AGENT}/mldsa: {REASON_PQ_KEY_NOT_BASE64URL}"]
    # The same key in base64url is accepted.
    pinned = Policy.from_dict(base(trust={"keys": {AGENT: {"ed25519": ED, "mldsa": real}}}), env={})
    assert pinned.trust.keys[AGENT].mldsa is not None
    lines = errors_of(base(trust={"keys": {AGENT: {}}}))
    assert lines == [f"<memory>: /trust/keys/{AGENT}: ed25519 is required"]


def test_lists_must_not_repeat():
    lines = errors_of(base(trust={"issuers": [AGENT, AGENT]}))
    assert lines == [f'<memory>: /trust/issuers/1: "{AGENT}" is listed twice']


@pytest.mark.parametrize(
    "rules, pointer, message",
    [
        ("x", "/rules", "must be a list"),
        ([1], "/rules/0", "must be an object"),
        ([{"did": "*"}], "/rules/0/allow", "must be a list"),
        ([{"did": "x", "allow": []}], "/rules/0/did", 'must be a DID or "*"'),
        ([{"allow": []}], "/rules/0/did", 'must be a DID or "*"'),
        ([{"did": "*", "allow": [1]}], "/rules/0/allow/0", "must be an object"),
        (
            [{"did": "*", "allow": [{"resource": "**"}]}],
            "/rules/0/allow/0/action",
            "must be a non-empty string",
        ),
        (
            [{"did": "*", "allow": [{"action": "", "resource": "**"}]}],
            "/rules/0/allow/0/action",
            "must be a non-empty string",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "target": "", "resource": "**"}]}],
            "/rules/0/allow/0/target",
            "must be a non-empty string",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "/".join(["x"] * 65)}]}],
            "/rules/0/allow/0/resource",
            "pattern has more than 64 segments",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "a/../b"}]}],
            "/rules/0/allow/0/resource",
            'pattern is not a valid resource pattern, because it has a "." or ".." part; '
            "write the path it leads to instead",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "a**"}]}],
            "/rules/0/allow/0/resource",
            'pattern is not a valid resource pattern, because it has a "**" inside a part; '
            'write "*" there, or "**" alone between "/"',
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "https://h:x/**"}]}],
            "/rules/0/allow/0/resource",
            "pattern is not a valid resource pattern, because a web address is written "
            "scheme://host/path or METHOD scheme://host/path, but its port is not a number",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "**", "tier": "urgent"}]}],
            "/rules/0/allow/0/tier",
            "must be one of",
        ),
        (
            [{"did": "*", "allow": [{"action": "a", "resource": "**", "id": 3}]}],
            "/rules/0/allow/0/id",
            "must be a string",
        ),
    ],
)
def test_each_rules_rule(rules, pointer, message):
    lines = errors_of(base(rules=rules))
    assert any(line.startswith(f"<memory>: {pointer}: {message}") for line in lines), lines


def test_a_rule_with_no_target_needs_a_top_level_target():
    doc = base(rules=[{"did": "*", "allow": [{"action": "a", "resource": "**"}]}])
    del doc["target"]
    assert errors_of(doc) == [
        "<memory>: /rules/0/allow/0: has no target and the policy has no top-level target"
    ]


@pytest.mark.parametrize(
    "document, pointer, message",
    [
        (
            {"checks": {"chain": "required"}},
            "/checks/chain",
            "a chain is required but trust.roots is empty",
        ),
        (
            {"trust": {"issuers": [AGENT], "acceptDelegates": True}},
            "/trust/acceptDelegates",
            "accepting delegates needs trust.roots",
        ),
        (
            {"heartbeat": {"vitals": ["did:web:v.example"], "quorum": 2}},
            "/heartbeat/quorum",
            "quorum is larger than the number of trusted vitals services",
        ),
        ({"heartbeat": {"quorum": 2}}, "/heartbeat/quorum", "quorum is larger"),
        (
            {"heartbeat": {"vitalsService": {"interval": "60s", "livePassValidity": "30s"}}},
            "/heartbeat/vitalsService/livePassValidity",
            "a live pass must last at least one interval",
        ),
        (
            {"heartbeat": {"vitalsService": {"quorumMembers": ["did:web:v.example"]}}},
            "/heartbeat/vitalsService/quorumMembers",
            "must name no vitals services, or 2 to 16",
        ),
        (
            {"signing": {"defaultValidity": "2h", "maxValidity": "1h"}},
            "/signing/defaultValidity",
            "default validity is longer than the maximum",
        ),
    ],
)
def test_each_cross_field_rule(document, pointer, message):
    lines = errors_of(base(**document))
    assert any(line.startswith(f"<memory>: {pointer}: {message}") for line in lines), lines


def test_messages_cut_long_values_to_80_characters():
    lines = errors_of(base(**{"x" * 200: 1}))
    assert lines == ['<memory>: unknown key "' + "x" * 77 + '..."']


def test_intent_seal_null_means_no_requirement():
    p = Policy.from_dict(
        base(freshness={"tiers": {"critical": {"intentSealMaxAge": None}}}), env={}
    )
    assert p.freshness.tier("critical").intent_seal_max_age is None
    assert p.freshness.tier("sensitive").intent_seal_max_age is None


# ---------------------------------------------------------------------------
# The environment (spec rule 2.4)
# ---------------------------------------------------------------------------


def test_vouch_replay_store_overrides_the_file_and_is_never_echoed():
    p = Policy.from_dict(base(), env={"VOUCH_REPLAY_STORE": "rediss://:hunter2@cache:6380/0"})
    assert p.network.replay_store.startswith("rediss://")
    assert "hunter2" not in json.dumps(p.to_dict())
    with pytest.raises(PolicyError) as caught:
        Policy.from_dict(base(), env={"VOUCH_REPLAY_STORE": "http://:hunter2@x"})
    assert "hunter2" not in str(caught.value)
    assert "/network/replayStore: must be" in str(caught.value)


def test_a_blank_vouch_replay_store_leaves_the_file_in_charge():
    p = Policy.from_dict(base(network={"replayStore": "memory"}), env={"VOUCH_REPLAY_STORE": "  "})
    assert p.network.replay_store == "memory"


@pytest.mark.parametrize(
    "name",
    [
        "VOUCH_TRUSTED_ISSUERS",
        "VOUCH_TRUSTED_ROOTS",
        "VOUCH_TRUSTED_DIDS",
        "VOUCH_RULES",
        "VOUCH_TARGET",
        "VOUCH_CHECK_REVOCATION",
        "VOUCH_REQUIRE_CHAIN",
        "VOUCH_MAX_CREDENTIAL_SECONDS",
        "VOUCH_AUTHORITY_EPOCH_MAX_STEP",
        "VOUCH_SIDECAR_MAX_VALIDITY",
        "VOUCH_SIDECAR_DEFAULT_VALIDITY",
        "VOUCH_CONSENT_MODE",
    ],
)
def test_no_other_environment_variable_changes_the_policy(name, tmp_path):
    path = write(tmp_path, "p.json", json.dumps(base()))
    plain = load_policy(path, env={}).to_dict()
    env = {name: "did:web:evil.example" if "TRUST" in name else "1"}
    assert load_policy(path, env=env).to_dict() == plain


def test_vouch_dir_moves_the_personal_policy(tmp_path):
    from vouch.policy import cli_policy_path, vouch_dir

    assert cli_policy_path({"VOUCH_DIR": str(tmp_path)}) == str(tmp_path / "policy.json")
    assert vouch_dir({}) == os.path.expanduser("~/.vouch")


# ---------------------------------------------------------------------------
# Component start-up checks (spec 7 and 8)
# ---------------------------------------------------------------------------


def test_a_signer_needs_rules_for_its_own_did_or_allow_any_action():
    p = Policy.from_dict({"version": 1}, env={})
    with pytest.raises(
        PolicyError, match="the signer has no rules for its own DID did:web:s.example"
    ):
        check_signer(p, "did:web:s.example")
    check_signer(
        Policy.from_dict({"version": 1, "signing": {"allowAnyAction": True}}, env={}),
        "did:web:s.example",
    )
    named = {
        "version": 1,
        "target": "t",
        "rules": [{"did": "did:web:s.example", "allow": [{"action": "a", "resource": "**"}]}],
    }
    check_signer(Policy.from_dict(named, env={}), "did:web:s.example")
    with pytest.raises(PolicyError):
        check_signer(Policy.from_dict(named, env={}), "did:web:other.example")
    # A "*" rule is for the callers trust names, so it lets nobody else sign.
    star = Policy.from_dict(base(), env={})
    with pytest.raises(PolicyError, match="this DID is not one") as refused:
        check_signer(star, "did:web:anyone.example")
    check_signer(star, star.trust.issuers[0])
    # What the message says to add is what it takes.
    example = json.loads(str(refused.value).split("for example ")[1])
    check_signer(Policy.from_dict(base(rules=[example]), env={}), "did:web:anyone.example")


def test_a_star_rule_is_for_callers_and_not_for_the_signer():
    """A signer is held to what trust would accept from it as a caller."""
    root, own = "did:web:root.example", "did:web:s.example"
    everything = {"did": "*", "allow": [{"action": "*", "resource": "**"}]}

    def may(policy, did=own, under=None):
        rules = policy.signer_rules(did, root=under)
        return rules.check(did, "wire_money", "t", "x").allow

    rooted = Policy.from_dict(base(trust={"roots": [root]}, rules=[everything]), env={})
    assert not may(rooted)
    assert not may(rooted, under="did:web:stranger.example")
    assert not may(rooted, under="*")
    assert may(rooted, under=root)
    assert may(rooted, did=root)
    assert rooted.rules.check("did:web:caller.example", "wire_money", "t", "x").allow

    named = {"did": own, "allow": [{"action": "wire_money", "resource": "x"}]}
    both = Policy.from_dict(base(trust={"roots": [root]}, rules=[everything, named]), env={})
    assert may(both)
    assert not both.signer_rules(own).check(own, "read", "t", "x").allow
    # Without roots it counts for the callers trust names, and no one else.
    for trust, yes in (
        ({}, False),
        ({"issuers": [root]}, False),
        ({"issuers": [own]}, True),
        ({"keys": {own: "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}}, True),
        ({"allowAnyIssuer": True}, True),
        ({"roots": [own]}, True),
        ({"roots": [root], "acceptDelegates": False}, False),
    ):
        policy = Policy.from_dict(base(trust=trust, rules=[everything]), env={})
        assert may(policy) is yes, trust
        assert policy.signer_may_sign(own) is yes, trust
    assert not may(policy, under=root)  # it takes no grants
    assert rooted.signer_may_sign(own)  # it may, under a grant
    assert rooted.rules_naming("*").by_did == {}


def test_the_vitals_needs_its_section():
    with pytest.raises(PolicyError, match="the vitals service needs heartbeat.vitalsService"):
        check_vitals(Policy.from_dict({"version": 1}, env={}))
    v = check_vitals(Policy.from_dict({"version": 1, "heartbeat": {"vitalsService": {}}}, env={}))
    assert v.require_audience is True and v.live_pass_validity == 120


# ---------------------------------------------------------------------------
# The JSON Schema agrees with the loader
# ---------------------------------------------------------------------------


def test_the_schema_ships_in_the_package_and_matches_the_repository_copy():
    with open(os.path.join(REPO, "schemas", "vouch-policy-1.json"), encoding="utf-8") as handle:
        assert json.load(handle) == policy_schema()
    assert policy_schema()["$id"] == "https://vouch-protocol.com/schemas/vouch-policy-1.json"


SCHEMA_CASES = [
    (base(), True),
    (json.load(open(EXAMPLE_A, encoding="utf-8")), True),
    (json.load(open(EXAMPLE_B, encoding="utf-8")), True),
    ({"version": 1}, True),
    ({}, False),
    ({"version": 2}, False),
    (base(extra=1), False),
    (base(trust={"issuers": ["bogus"]}), False),
    (base(credential={"maxLifetime": 3600}), False),
    (base(rules=[{"did": "*", "allow": [{"action": "a", "resourse": "**"}]}]), False),
    (base(network={"replayStore": "http://x"}), False),
    (base(checks={"chain": "always"}), False),
    (base(signing={"consent": "sometimes"}), False),
    (base(heartbeat={"vitalsService": {"quorumMembers": ["did:web:v.example"]}}), False),
    (base(trust={"issuers": [AGENT, AGENT]}), False),
    (base(network={"allowedOrigins": ["app.example.com"]}), False),
]


@pytest.mark.parametrize("document, valid", SCHEMA_CASES)
def test_the_schema_and_the_loader_agree(document, valid):
    jsonschema = pytest.importorskip("jsonschema")
    schema_ok = jsonschema.Draft202012Validator(policy_schema()).is_valid(document)
    try:
        Policy.from_dict(document, env={})
        loader_ok = True
    except PolicyError:
        loader_ok = False
    assert (schema_ok, loader_ok) == (valid, valid)


def test_the_effective_policy_matches_the_schema():
    jsonschema = pytest.importorskip("jsonschema")
    effective = load_policy(EXAMPLE_B, env={}).to_dict()
    jsonschema.Draft202012Validator(policy_schema()).validate(effective)


def test_parse_policy_text_returns_problems_with_pointers():
    doc, problems = parse_policy_text(b'{"a": {"b": 1, "b": 2}}', "x")
    assert doc == {"a": {"b": 2}}
    assert problems == [("/a", 'duplicate key "b"')]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_a_group_writable_file_on_a_private_group_is_accepted(tmp_path):
    import grp
    import pwd

    me = pwd.getpwuid(os.geteuid())
    if os.stat(tmp_path).st_gid != me.pw_gid or any(
        m != me.pw_name for m in grp.getgrgid(me.pw_gid).gr_mem
    ):
        pytest.skip("not a private group here")
    path = write(tmp_path, "p.json", json.dumps(base()), mode=0o660)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
    assert load_policy(path, env={}).target == "t"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_group_write_counts_users_whose_primary_group_it_is(tmp_path, monkeypatch):
    import grp
    import pwd

    from vouch.policy._file import _others_can_write

    me = pwd.getpwuid(os.geteuid())
    path = write(tmp_path, "p.json", json.dumps(base()), mode=0o660)
    st = os.stat(path)
    if st.st_gid != me.pw_gid:
        pytest.skip("the file is not on the owner's primary group here")
    lone = grp.struct_group(("me", "x", st.st_gid, []))
    monkeypatch.setattr(grp, "getgrgid", lambda gid: lone)
    monkeypatch.setattr(pwd, "getpwall", lambda: [me])
    assert _others_can_write(st) is False
    other = pwd.struct_passwd(("other", "x", me.pw_uid + 1, st.st_gid, "", "/", "/bin/sh"))
    monkeypatch.setattr(pwd, "getpwall", lambda: [me, other])
    assert _others_can_write(st) is True

    def missing(gid):
        raise KeyError(gid)

    monkeypatch.setattr(grp, "getgrgid", missing)
    assert _others_can_write(st) is True


# ---------------------------------------------------------------------------
# The shared error vectors (TypeScript and Go read the same file)
# ---------------------------------------------------------------------------


def _vectors():
    with open(os.path.join(HERE, "policy_files", "error_vectors.json"), encoding="utf-8") as handle:
        return json.load(handle)["cases"]


@pytest.mark.parametrize("case", _vectors(), ids=lambda c: c["name"])
def test_error_vectors(case):
    try:
        if "text" in case:
            # The file text itself, for what a parsed document cannot carry.
            document, problems = parse_policy_text(
                case["text"].encode("utf-8"), "vouch-policy.json"
            )
            Policy.from_dict(document, source="vouch-policy.json", env={}, _problems=problems)
        else:
            Policy.from_dict(case["document"], source="vouch-policy.json", env={})
        got = []
    except PolicyError as e:
        got = str(e).splitlines()
    assert sorted(got) == sorted(case["errors"])


def test_an_origin_counts_as_a_browser_writes_it():
    listed = ["https://App.Example.com", "https://app.example.com:443", "http://a.example:80"]
    listed += ["http://a.example:443", "https://b.example:08443", "chrome-extension://" + "a" * 32]
    policy = Policy.from_dict({"version": 1, "network": {"allowedOrigins": listed}})
    assert policy.network.allowed_origins == (
        "https://app.example.com",
        "http://a.example",
        "http://a.example:443",
        "https://b.example:8443",
        "chrome-extension://" + "a" * 32,
    )
