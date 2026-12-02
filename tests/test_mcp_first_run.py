"""
What vouch-mcp tells a new user when it cannot sign.

Signing stays deny by default: with no rules file the sign tool signs
nothing. Its refusal says exactly how to fix that, with a minimal rules file
for the action asked for. A rules file that cannot be loaded (for example
YAML without PyYAML) gives its cause in the tool result.
With several saved identities and none named, the tool says which ones and
what to set.
"""

from __future__ import annotations

import json
import sys

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.integrations.mcp import server as notary  # noqa: E402
from vouch.keys import KeyManager, generate_identity  # noqa: E402

ACTION = {"action": "read", "target": "calendar", "resource": "calendar/alice"}
FIX_START = (
    "no rules file is set, so this server signs nothing: set VOUCH_RULES to a rules file; "
    "minimal JSON example: "
)


@pytest.fixture
def server(tmp_path, monkeypatch):
    """The server with a fresh keystore, no identity settings and no rules."""
    folder = tmp_path / "keys"
    folder.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(folder): orig_init(self, str(folder))
    )
    for name in (
        "VOUCH_PRIVATE_KEY",
        "VOUCH_DID",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_KEY_PASSWORD",
        "VOUCH_AUTO_IDENTITY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(notary, "_RULES_PATH", None)
    notary._shield_cache.clear()
    reset_default_signer()
    yield tmp_path
    notary._shield_cache.clear()
    reset_default_signer()


def _use_rules(monkeypatch, path):
    monkeypatch.setattr(notary, "_RULES_PATH", str(path))
    notary._shield_cache.clear()


def test_without_rules_the_refusal_gives_the_exact_fix(server, monkeypatch):
    keys = generate_identity()
    KeyManager().save_identity(keys)

    refusal = json.loads(notary.sign(**ACTION))
    assert refusal["error"] == "refused" and "proof" not in refusal
    # The reason stays the stable Shield string; the fix says what to do.
    assert refusal["reason"] == "unknown did"
    assert refusal["fix"].startswith(FIX_START)

    # The example is a working rules file for exactly this action.
    example = json.loads(refusal["fix"][len(FIX_START) :])
    assert example == {
        "version": 2,
        "deny_default": True,
        "rules": [{"did": keys.did, "allow": [ACTION]}],
    }
    rules = server / "rules.json"
    rules.write_text(json.dumps(example))
    _use_rules(monkeypatch, rules)
    credential = json.loads(notary.sign(**ACTION))
    assert credential["issuer"] == keys.did and "proof" in credential
    # Anything else is still refused, and with rules set there is no fix to give.
    other = json.loads(notary.sign(action="update", target="calendar", resource="calendar/alice"))
    assert other["error"] == "refused" and "fix" not in other


def test_check_action_without_rules_gives_the_fix(server):
    did = generate_identity().did
    answer = notary.check_action(did=did, **ACTION)
    assert answer.startswith(
        "DENY: unknown did. No rules file is set, so this server signs nothing"
    )
    assert "set VOUCH_RULES to a rules file; minimal JSON example: " in answer


def test_yaml_rules_without_pyyaml_say_so_in_the_tool_result(server, monkeypatch):
    keys = generate_identity()
    KeyManager().save_identity(keys)
    rules = server / "rules.yaml"
    rules.write_text(
        "version: 2\n"
        "deny_default: true\n"
        "rules:\n"
        f"  - did: {keys.did}\n"
        "    allow:\n"
        "      - {action: read, target: calendar, resource: calendar/alice}\n"
    )
    monkeypatch.setitem(sys.modules, "yaml", None)  # PyYAML is not installed
    _use_rules(monkeypatch, rules)

    refusal = json.loads(notary.sign(**ACTION))
    assert refusal["reason"] == "malformed rules"
    assert "YAML rules need PyYAML: pip install pyyaml" in refusal["fix"]
    assert str(rules) in refusal["fix"]
    answer = notary.check_action(did=keys.did, **ACTION)
    assert answer.startswith("DENY: malformed rules. ")
    assert "YAML rules need PyYAML: pip install pyyaml" in answer


def test_a_missing_rules_file_says_so(server, monkeypatch):
    KeyManager().save_identity(generate_identity())
    _use_rules(monkeypatch, server / "nowhere.json")
    refusal = json.loads(notary.sign(**ACTION))
    assert refusal["reason"] == "malformed rules"
    assert refusal["fix"] == f"rules file not found: {server / 'nowhere.json'}"


def test_several_identities_are_named_in_the_tool_result(server, monkeypatch):
    first, second = generate_identity(), generate_identity("agent.example.org")
    for keys in (first, second):
        KeyManager().save_identity(keys)
    dids = ", ".join(sorted([first.did, second.did]))
    expected = f"Error: several identities are saved ({dids}): set VOUCH_DID to the one to sign as."
    assert notary.sign(**ACTION) == expected
    assert notary.get_identity() == expected

    reset_default_signer()
    monkeypatch.setenv("VOUCH_DID", second.did)
    assert notary.get_identity() == f"Agent DID: {second.did}"


def test_no_identity_keeps_the_plain_message(server):
    assert notary.sign(**ACTION) == notary._NO_IDENTITY


def test_rules_without_this_server_name_its_own_did(server, monkeypatch):
    keys = generate_identity()
    KeyManager().save_identity(keys)
    someone_else = generate_identity().did
    rules = server / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "version": 2,
                "deny_default": True,
                "rules": [{"did": someone_else, "allow": [ACTION]}],
            }
        )
    )
    _use_rules(monkeypatch, rules)

    refusal = json.loads(notary.sign(**ACTION))
    assert refusal["error"] == "refused" and "proof" not in refusal
    assert refusal["reason"] == "unknown did"
    start = (
        f"the rules file ({rules}) has no rules for {keys.did}, the DID this server signs as: "
        "add an entry for it; minimal JSON example: "
    )
    assert refusal["fix"].startswith(start)
    example = json.loads(refusal["fix"][len(start) :])
    assert example["rules"] == [{"did": keys.did, "allow": [ACTION]}]
    # check_action is about a DID the caller names, so its answer stays the plain reason.
    assert notary.check_action(did="did:web:stranger.example", **ACTION) == "DENY: unknown did"
