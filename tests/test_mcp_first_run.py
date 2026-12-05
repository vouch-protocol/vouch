"""
What vouch-mcp tells a new user when it cannot sign.

Signing stays deny by default: with no policy the sign tool signs nothing.
Its refusal says exactly how to fix that, with a minimal policy file for the
action asked for. A policy file that cannot be loaded (for example YAML
without PyYAML) is refused outright, naming its cause.
With several saved identities and none named, the tool says which ones and
what to set.
"""

from __future__ import annotations

import json
import re
import sys

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.servers import mcp_signer as notary
from vouch.keys import KeyManager, generate_identity  # noqa: E402

ACTION = {"action": "read", "target": "calendar", "resource": "calendar/alice"}
FIX_START = (
    "no policy file is loaded, so this server signs nothing: start it with --policy, set "
    "VOUCH_POLICY, or save one at $VOUCH_DIR/policy.json; minimal JSON example: "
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
        "VOUCH_KEY",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_DID",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_KEY_PASSWORD",
        "VOUCH_AUTO_IDENTITY",
    ):
        monkeypatch.delenv(name, raising=False)
    notary._use_policy(None)
    reset_default_signer()
    yield tmp_path
    notary._policy_cache.clear()
    reset_default_signer()


def _use_rules(monkeypatch, path):
    notary._use_policy(str(path))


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
        "version": 1,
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
        "DENY: unknown did. No policy file is loaded, so this server signs nothing"
    )
    assert (
        "set VOUCH_POLICY, or save one at $VOUCH_DIR/policy.json; minimal JSON example: " in answer
    )


def test_a_yaml_policy_without_pyyaml_is_refused_naming_the_cause(server, monkeypatch):
    from vouch.exceptions import PolicyError

    keys = generate_identity()
    rules = server / "vouch-policy.yaml"
    rules.write_text(
        "version: 1\n"
        "rules:\n"
        f"  - did: {keys.did}\n"
        "    allow:\n"
        "      - {action: read, target: calendar, resource: calendar/alice}\n"
    )
    monkeypatch.setitem(sys.modules, "yaml", None)  # PyYAML is not installed
    with pytest.raises(
        PolicyError, match=re.escape('needs PyYAML: pip install "vouch-protocol[yaml]"')
    ):
        _use_rules(monkeypatch, rules)


def test_a_missing_policy_file_says_so(server, monkeypatch):
    from vouch.exceptions import PolicyError

    with pytest.raises(PolicyError, match=r"nowhere\.json: cannot read the policy file"):
        _use_rules(monkeypatch, server / "nowhere.json")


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
                "version": 1,
                "rules": [{"did": someone_else, "allow": [ACTION]}],
            }
        )
    )
    _use_rules(monkeypatch, rules)

    refusal = json.loads(notary.sign(**ACTION))
    assert refusal["error"] == "refused" and "proof" not in refusal
    assert refusal["reason"] == "unknown did"
    start = (
        f"the policy ({rules}) has no rules for {keys.did}, the DID this server signs as: "
        "add an entry for it; minimal JSON example: "
    )
    assert refusal["fix"].startswith(start)
    example = json.loads(refusal["fix"][len(start) :])
    assert example["rules"] == [{"did": keys.did, "allow": [ACTION]}]
    # check_action is about a DID the caller names, so its answer stays the plain reason.
    assert notary.check_action(did="did:web:stranger.example", **ACTION) == "DENY: unknown did"
