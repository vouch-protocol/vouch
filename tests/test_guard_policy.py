"""The policy a guard reads, and the MCP signer server's own startup checks.

Ported from the vouch.mcp settings suite: the environment no longer decides
trust, so the same refusals now come from the policy loader.
"""

from __future__ import annotations

import json
import sys

import pytest
from _guard_kit import identity

from vouch.exceptions import PolicyError
from vouch.policy import Policy, load_policy, replay_store_for


def doc(**sections):
    did, _ = identity()
    out = {
        "version": 1,
        "trust": {"issuers": [did]},
        "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    }
    out.update(sections)
    return out


def test_a_domain_root_means_its_did_web_in_lower_case():
    p = Policy.from_dict(doc(trust={"roots": ["Agent.Example", "localhost:8443"]}), env={})
    assert p.trust.roots == ("did:web:agent.example", "did:web:localhost%3A8443")


@pytest.mark.parametrize("value", ["not-a-root", "examplecom", "root", "did:", "a b.example"])
def test_a_root_that_looks_like_a_typo_is_refused(value):
    with pytest.raises(PolicyError, match="is not a DID or a domain name"):
        Policy.from_dict(doc(trust={"roots": [value]}), env={})


@pytest.mark.parametrize("value", ["bogus", "did:", "example.com", 7])
def test_an_issuer_must_be_a_did(value):
    with pytest.raises(PolicyError, match="is not a DID"):
        Policy.from_dict(doc(trust={"issuers": [value]}), env={})


def test_a_pinned_key_must_be_an_ed25519_multikey():
    did, _ = identity()
    with pytest.raises(PolicyError, match="is not an Ed25519 Multikey"):
        Policy.from_dict(doc(trust={"keys": {did: '{"kty": "OKP"}'}}), env={})


@pytest.mark.parametrize("value", ["1h", "90s", "30d", "5m"])
def test_durations_are_strings_with_a_unit(value):
    Policy.from_dict(doc(credential={"maxPresentationLifetime": value}), env={})


@pytest.mark.parametrize("value", [3600, "3600", "1w", "-1s", "1.5h"])
def test_bare_numbers_and_other_units_are_refused(value):
    with pytest.raises(PolicyError, match="duration"):
        Policy.from_dict(doc(credential={"maxLifetime": value}), env={})


def test_a_rule_without_a_resource_says_what_is_missing():
    with pytest.raises(PolicyError, match="/rules/0/allow/0/resource: must be a non-empty string"):
        Policy.from_dict(
            doc(rules=[{"did": "*", "allow": [{"action": "a", "target": "t"}]}]), env={}
        )


def test_a_rule_with_no_target_needs_a_top_level_target():
    with pytest.raises(PolicyError, match="no top-level target"):
        Policy.from_dict(
            doc(rules=[{"did": "*", "allow": [{"action": "a", "resource": "**"}]}]), env={}
        )
    p = Policy.from_dict(
        doc(target="t", rules=[{"did": "*", "allow": [{"action": "a", "resource": "**"}]}]), env={}
    )
    assert p.rules.check("did:key:z", "a", "t", "x").allow


def test_the_replay_store_comes_from_the_environment_when_set_and_is_never_echoed():
    p = Policy.from_dict(doc(), env={"VOUCH_REPLAY_STORE": "redis://:secret@localhost:6379/0"})
    assert p.network.replay_store.startswith("redis://")
    assert "secret" not in json.dumps(p.to_dict())
    with pytest.raises(PolicyError) as caught:
        Policy.from_dict(doc(network={"replayStore": "http://x"}), env={})
    assert 'must be "memory"' in str(caught.value)


def test_a_redis_store_without_the_package_says_how_to_install_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "redis", None)
    p = Policy.from_dict(doc(network={"replayStore": "redis://localhost:6379/0"}), env={})
    with pytest.raises(PolicyError, match="pip install redis"):
        replay_store_for(p)


def test_a_redis_store_that_does_not_answer_stops_startup(monkeypatch):
    import types

    class Client:
        def ping(self):
            raise ConnectionError("refused: redis://:secret@host")

    fake = types.SimpleNamespace(Redis=types.SimpleNamespace(from_url=lambda url: Client()))
    monkeypatch.setitem(sys.modules, "redis", fake)
    p = Policy.from_dict(doc(network={"replayStore": "redis://:secret@host:6379/0"}), env={})
    with pytest.raises(PolicyError) as caught:
        replay_store_for(p)
    assert "did not answer" in str(caught.value) and "secret" not in str(caught.value)


def test_load_policy_reads_the_file_vouch_policy_names(tmp_path, monkeypatch):
    path = tmp_path / "p.json"
    path.write_text(json.dumps(doc()))
    monkeypatch.setenv("VOUCH_POLICY", str(path))
    assert load_policy().source == str(path)
    path.write_text("{not json")
    with pytest.raises(PolicyError, match="not valid JSON"):
        load_policy()


def test_load_policy_never_reads_the_home_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vouch").mkdir()
    (tmp_path / ".vouch" / "policy.json").write_text(json.dumps(doc()))
    with pytest.raises(PolicyError, match="no policy file"):
        load_policy()


def test_a_policy_is_immutable():
    import dataclasses

    p = Policy.from_dict(doc(), env={})
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.target = "x"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# The MCP signer server (vouch-mcp-signer) still reads its own settings at startup
# ---------------------------------------------------------------------------


def _refuse():
    raise PolicyError("vouch-policy.json: /trust/roots/0: is not a DID or a domain name")


def test_vouch_mcp_command_prints_a_configuration_error_without_a_traceback(monkeypatch, capsys):
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer as notary

    monkeypatch.setattr(sys, "argv", ["vouch-mcp-signer"])
    monkeypatch.setattr(notary, "_check_config_at_startup", _refuse)
    with pytest.raises(SystemExit) as info:
        notary.main()
    assert info.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("Vouch Protocol: the MCP server cannot start: vouch-policy.json: /trust")
    # One refusal line, then the fixed "What to do:" line.
    lines = err.splitlines()
    assert len(lines) == 2 and lines[1].startswith("What to do: ") and "Traceback" not in err


def test_vouch_mcp_keeps_the_traceback_when_asked(monkeypatch):
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer as notary

    monkeypatch.setattr(sys, "argv", ["vouch-mcp-signer", "--traceback"])
    monkeypatch.setattr(notary, "_check_config_at_startup", _refuse)
    with pytest.raises(PolicyError):
        notary.main()


def test_vouch_mcp_server_refuses_to_start_on_an_unusable_policy(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer as notary
    from vouch.keys import generate_identity

    keys = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", keys.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", keys.did)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    reset_default_signer()
    monkeypatch.setattr(notary, "_POLICY_PATH", None)
    try:
        with pytest.raises(PolicyError, match="no policy file"):
            notary._check_config_at_startup()
        path = tmp_path / "vouch-policy.json"
        path.write_text(
            json.dumps({"version": 1, "trust": {"roots": ["not-a-root"]}, "rules": "x"})
        )
        with pytest.raises(PolicyError) as caught:
            notary._check_config_at_startup()
        lines = str(caught.value).splitlines()
        assert lines == [
            "vouch-policy.json: /trust/roots/0: is not a DID or a domain name",
            "vouch-policy.json: /rules: must be a list",
        ]
        other = generate_identity().did
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "target": "t",
                    "rules": [{"did": other, "allow": [{"action": "a", "resource": "**"}]}],
                }
            )
        )
        with pytest.raises(
            PolicyError, match=f"the signer has no rules for its own DID {keys.did}"
        ):
            notary._check_config_at_startup()
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "target": "t",
                    "rules": [{"did": keys.did, "allow": [{"action": "a", "resource": "**"}]}],
                }
            )
        )
        notary._check_config_at_startup()
        assert notary._policy().source == "vouch-policy.json"
        monkeypatch.setattr(notary, "_POLICY_PATH", str(tmp_path / "missing.json"))
        with pytest.raises(
            PolicyError,
            match=r"missing\.json, and there is no such file\. To make it: vouch policy init .*missing\.json"
            " --signer --action ACTION",
        ):
            notary._check_config_at_startup()
    finally:
        notary._policy_cache.clear()
        reset_default_signer()
