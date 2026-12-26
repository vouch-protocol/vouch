"""The Gemini CLI extension starts the MCP server that exists, passes it the
settings that server reads, and lists the tools it registers."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
EXT = REPO / "gemini-extension"


def _manifest():
    return json.loads((EXT / "gemini-extension.json").read_text(encoding="utf-8"))


def _registered_tools():
    source = (REPO / "vouch" / "servers" / "mcp_signer.py").read_text(encoding="utf-8")
    # Other decorators may sit between @mcp.tool() and the def (for example @_helped).
    pattern = r"@mcp\.tool\(\)\s*\n(?:\s*@\w+(?:\([^)]*\))?\s*\n)*(?:async\s+)?def\s+(\w+)\("
    return set(re.findall(pattern, source))


def _scripts():
    if sys.version_info >= (3, 11):
        import tomllib
    else:  # pragma: no cover
        tomllib = pytest.importorskip("tomli")
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["scripts"]


def test_manifest_runs_the_mcp_signer_with_its_policy():
    server = _manifest()["mcpServers"]["vouch"]
    assert server["command"] == "vouch-mcp-signer"
    assert server["command"] in _scripts()
    assert server["args"] == ["--policy", "${VOUCH_POLICY}"]
    # The server never runs in the workspace: a policy file there (a cloned
    # repository's) is never read unless the user names it.
    assert "cwd" not in server


def test_manifest_passes_only_current_settings():
    from vouch.keys.source import REMOVED_KEY_ENVS, REMOVED_VERIFY_ENVS

    env = _manifest()["mcpServers"]["vouch"]["env"]
    assert {"VOUCH_KEY", "VOUCH_KEY_PASSPHRASE", "VOUCH_DID", "VOUCH_POLICY"} <= set(env)
    for name, value in env.items():
        assert value == "${" + name + "}"
        assert name not in REMOVED_KEY_ENVS and name not in REMOVED_VERIFY_ENVS
    assert "VOUCH_AUTO_SIGN" not in env


def test_secret_settings_are_sensitive():
    settings = {s["envVar"]: s for s in _manifest()["settings"]}
    assert set(settings) == set(_manifest()["mcpServers"]["vouch"]["env"])
    assert settings["VOUCH_KEY"]["sensitive"] is True
    assert settings["VOUCH_KEY_PASSPHRASE"]["sensitive"] is True


def test_version_is_the_release():
    import vouch

    assert _manifest()["version"] == "4.4.0"
    assert vouch.__version__.split(".")[0] == "4"


def test_readme_tool_table_matches_the_server():
    tools = _registered_tools()
    assert len(tools) >= 20
    readme = (EXT / "README.md").read_text(encoding="utf-8")
    table = set(re.findall(r"^\| `(\w+)` \|", readme, re.M))
    assert table == tools


@pytest.mark.parametrize(
    "path", sorted(p.name for p in (EXT / "commands" / "vouch").glob("*.toml"))
)
def test_commands_name_only_registered_tools(path):
    text = (EXT / "commands" / "vouch" / path).read_text(encoding="utf-8")
    named = set(re.findall(r"`(\w+)` tool", text))
    assert named and named <= _registered_tools()
    for gone in ("VOUCH_PRIVATE_KEY", "Vouch-Token", "sign_action", "vouch-mcp\n", "init --env"):
        assert gone not in text


def test_context_file_has_no_removed_names():
    for name in ("GEMINI.md", "README.md"):
        text = (EXT / name).read_text(encoding="utf-8")
        for gone in ("VOUCH_PRIVATE_KEY", "VOUCH_AUTO_SIGN", "Vouch-Token", "sign_action", "—"):
            assert gone not in text, (name, gone)
        assert "`vouch-mcp`" not in text


# ---------------------------------------------------------------------------
# The same folder as an Antigravity CLI plugin
# ---------------------------------------------------------------------------

#: plugin.json keys the Antigravity schema allows (additionalProperties false).
PLUGIN_KEYS = {
    "$schema",
    "name",
    "displayName",
    "description",
    "version",
    "disabled",
    "logo",
    "suggestedPrompts",
    "skills",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
}


def test_plugin_manifest_fits_the_antigravity_schema():
    plugin = json.loads((EXT / "plugin.json").read_text(encoding="utf-8"))
    assert set(plugin) <= PLUGIN_KEYS
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", plugin["name"])
    for key in ("displayName", "description", "version", "author"):
        assert plugin[key]
    assert plugin["version"] == _manifest()["version"]
    assert len(plugin["suggestedPrompts"]) <= 3


def test_plugin_mcp_config_runs_the_signer_with_declared_variables():
    config = json.loads((EXT / "mcp_config.json").read_text(encoding="utf-8"))
    server = config["mcpServers"]["vouch"]
    assert server["command"] == "vouch-mcp-signer" and server["command"] in _scripts()
    assert server["args"] == ["--policy", "${VOUCH_POLICY}"]
    declared = {v["name"] for v in server["variables"]}
    used = set(re.findall(r"\$\{(\w+)\}", json.dumps({k: server[k] for k in ("args", "env")})))
    assert used <= declared, used - declared
    assert declared == {"VOUCH_POLICY", "VOUCH_KEY", "VOUCH_DID"}
    for variable in server["variables"]:
        assert set(variable) <= {"name", "title", "description", "link"}


def test_plugin_skills_and_rules():
    tools = _registered_tools()
    skills = sorted((EXT / "skills").iterdir())
    assert [s.name for s in skills] == ["vouch-identity", "vouch-session", "vouch-sign"]
    for folder in skills:
        text = (folder / "SKILL.md").read_text(encoding="utf-8")
        front = re.match(r"---\n(.*?)\n---\n", text, re.S).group(1)
        fields = dict(line.split(": ", 1) for line in front.splitlines())
        assert fields["name"] == folder.name
        assert 1 <= len(fields["description"]) <= 1024
        named = set(re.findall(r"`(\w+)` tool", text))
        assert named and named <= tools
        for gone in ("Gemini CLI", "{{args}}", "VOUCH_PRIVATE_KEY", "—"):
            assert gone not in text
    rules = (EXT / "rules" / "vouch-protocol.md").read_text(encoding="utf-8")
    assert not rules.startswith("---") and "Vouch-Credential" in rules
    assert "gemini extensions" not in rules
