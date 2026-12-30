"""
The developer reference on the website is complete and current.

The reference is generated from the code (scripts/reference/). These tests
fail when:

- a generated file is stale (run ``python3 scripts/reference/build_all.py``);
- a policy key has no description or no example;
- a command-line command or flag has no help text, or a command no example;
- a sidecar route is missing from go-sidecar/openapi.json, or has no
  description or example;
- a refusal reason has no meaning or fix;
- a public Python function or class (``vouch.__all__``) has no docstring or
  no runnable example, or a public TypeScript export lost its doc comment or
  example (see scripts/reference/api-gaps-baseline.json).

The examples themselves run in tests/test_first_run_doc_snippets.py.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts" / "reference"
DATA = REPO / "website" / "src" / "app" / "reference" / "_data"

if not SCRIPTS.exists():  # an installed copy of the tests, without the repository
    pytest.skip("scripts/reference is not part of this checkout", allow_module_level=True)

sys.path.insert(0, str(SCRIPTS))

import _common  # noqa: E402
import api_coverage  # noqa: E402
import gen_cli  # noqa: E402
import gen_refusals  # noqa: E402
import gen_sidecar  # noqa: E402


@pytest.fixture(autouse=True)
def _put_the_environment_back():
    """Building the command line's parsers takes every VOUCH_ setting away;
    the tests after these need theirs."""
    with mock.patch.dict(os.environ):
        yield


def _data(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Everything generated is current
# ---------------------------------------------------------------------------


def test_every_generated_file_is_current():
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "build_all.py"), "--check"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "name", ["policy.json", "cli.json", "sidecar.json", "refusals.json", "sdks.json"]
)
def test_generated_text_follows_the_house_style(name):
    problems = [p for t in _common.all_strings(_data(name)) for p in _common.style_problems(t)]
    assert problems == []


# ---------------------------------------------------------------------------
# Policy file
# ---------------------------------------------------------------------------


def _schema_keys(node, pointer, schema, out):
    """(pointer, node) for every property in the schema, $refs followed."""
    for key, child in node.get("properties", {}).items():
        ptr = f"{pointer}/{key}"
        out.append((ptr, child))
        target = child
        if "$ref" in child:
            target = schema["$defs"][child["$ref"].rsplit("/", 1)[-1]]
        _schema_keys(target, ptr, schema, out)
        items = target.get("items")
        if isinstance(items, dict):
            _schema_keys(items, ptr + "/[]", schema, out)
    return out


def test_every_policy_key_has_a_description_and_leaves_an_example():
    schema = json.loads((REPO / "schemas" / "vouch-policy-1.json").read_text())
    keys = _schema_keys(schema, "", schema, [])
    assert len(keys) > 60
    missing = [p for p, node in keys if not node.get("description")]
    assert missing == [], f"policy keys with no description: {missing}"

    def resolved(node):
        if "$ref" in node:
            return schema["$defs"][node["$ref"].rsplit("/", 1)[-1]]
        return node

    def is_leaf(node):
        node = resolved(node)
        items = node.get("items")
        return "properties" not in node and not (isinstance(items, dict) and "properties" in items)

    leaves = [(p, n) for p, n in keys if is_leaf(n)]
    no_example = [p for p, node in leaves if not node.get("examples")]
    assert no_example == [], f"policy keys with no example: {no_example}"
    for name, node in schema["$defs"].items():
        assert node.get("description"), f"$defs/{name} has no description"


def test_the_schema_copies_agree():
    a = json.loads((REPO / "schemas" / "vouch-policy-1.json").read_text())
    b = json.loads((REPO / "vouch" / "policy" / "vouch-policy-1.json").read_text())
    assert a == b


def test_every_loader_error_vector_is_documented_on_its_key():
    data = _data("policy.json")
    documented = {}
    for key in data["keys"]:
        documented.setdefault(key["pointer"], set()).update(r["message"] for r in key["refusals"])
    vectors = json.loads((REPO / "tests" / "policy_files" / "error_vectors.json").read_text())
    import gen_policy

    missing = []
    for case in vectors["cases"]:
        for line in case["errors"]:
            parsed = gen_policy._split_line(line)
            if not parsed or parsed[0] in ("", "/"):
                continue
            pointer, message = parsed
            norm = gen_policy._norm_pointer(pointer)
            if norm.startswith("/trust/keys/"):
                norm = "/trust/keys"
            norm = re.sub(
                r"^/freshness/tiers/(routine|sensitive|critical)/", "/freshness/tiers/<tier>/", norm
            )
            if norm not in documented:
                continue  # an unknown key under a section: shown on the section
            if message not in documented[norm]:
                missing.append(f"{pointer}: {message}")
    assert missing == []


# The documented defaults are the real ones, post-quantum included.
@pytest.mark.post_quantum_default
def test_policy_defaults_are_the_loaders():
    from vouch.policy import Policy

    effective = Policy.from_dict(
        {"version": 1, "heartbeat": {"vitalsService": {}}}, env={}
    ).to_dict()
    for key in _data("policy.json")["keys"]:
        if "default" not in key or key["default"] is None:
            continue
        here = effective
        for part in key["pointer"].strip("/").split("/"):
            here = here[part]
        assert here == key["default"], key["pointer"]


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def test_every_command_and_flag_is_described_and_every_command_has_an_example():
    data = _data("cli.json")
    problems = []
    for option in data["globalOptions"]:
        if not option["help"]:
            problems.append(f"vouch {option['name']}: no help text")
    for command in data["commands"]:
        if not command["summary"]:
            problems.append(f"vouch {command['path']}: no help text")
        if command["group"]:
            continue
        if not command["examples"]:
            problems.append(f"vouch {command['path']}: no example (vouch/cli/_examples.py)")
        for option in command["options"]:
            if not option["help"]:
                problems.append(f"vouch {command['path']} {option['name']}: no help text")
    assert problems == []


def test_every_example_names_a_real_command():
    from vouch.cli._examples import EXAMPLES

    paths = {c["path"] for c in _data("cli.json")["commands"] if not c["group"]}
    assert set(EXAMPLES) <= paths, sorted(set(EXAMPLES) - paths)


def _argv(command: str):
    """The vouch arguments of one example line (shell parts left out)."""
    command = re.sub(
        r"\$\([^)]*\)", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", command
    )
    words = shlex.split(command)
    while words and re.match(r"^[A-Z_]+=", words[0]):
        words.pop(0)
    out = []
    for word in words:
        if word in (">", "<", "|", "&&"):
            break
        out.append(word)
    assert out[0] == "vouch", command
    return out[1:]


def _cli_examples():
    from vouch.cli._examples import EXAMPLES

    return [(path, e.command) for path, examples in EXAMPLES.items() for e in examples]


@pytest.mark.parametrize("path, command", _cli_examples())
def test_every_cli_example_parses(path, command):
    argv = _argv(command)
    if path == "sidecar":
        flags = {f for o in gen_cli.sidecar_flags() for f in o["flags"]}
        for word in argv[1:]:
            if word.startswith("-"):
                assert word.lstrip("-") in {f.lstrip("-") for f in flags}, word
        return
    if path == "mcp-signer":
        parser = gen_cli.mcp_signer_parser()
        if parser is None:
            pytest.skip("the mcp-signer extra is not installed")
        parser.parse_args(argv[1:])
        return
    if path == "media serve":
        parser = gen_cli.media_serve_parser()
        if parser is None:
            pytest.skip("the media-server extra is not installed")
        parser.parse_args(argv[2:])
        return
    if argv[0] == "job":
        # vouch job takes its agent's command after "--" off before argparse
        # reads the rest, as cli.main does.
        from vouch.cli._job import split_command, take_words

        argv, command = split_command(argv)
        args, rest = gen_cli.vouch_parser().parse_known_args(argv)
        assert take_words(args, rest, command) == []
        return
    gen_cli.vouch_parser().parse_args(argv)


# ---------------------------------------------------------------------------
# Sidecar HTTP API
# ---------------------------------------------------------------------------


def test_every_sidecar_route_is_in_the_openapi_document():
    document = json.loads((REPO / "go-sidecar" / "openapi.json").read_text())
    assert document["openapi"] == "3.1.0"
    assert set(document["paths"]) == set(gen_sidecar.route_table())
    for path, operations in document["paths"].items():
        for method, op in operations.items():
            assert op["summary"] and op["description"], (method, path)
            assert op["x-vouch-examples"] and op["x-codeSamples"], (method, path)
            for code, response in op["responses"].items():
                assert response["description"], (method, path, code)


def test_the_route_table_is_found_in_the_go_source():
    assert "/sign" in gen_sidecar.route_table()


# ---------------------------------------------------------------------------
# Refusal reasons
# ---------------------------------------------------------------------------


def test_every_refusal_reason_has_a_meaning_and_a_fix():
    document = gen_refusals.build()  # stops on a reason with none
    reasons = [r for g in document["groups"] for r in g["reasons"]]
    assert len(reasons) > 100
    for reason in reasons:
        assert reason["meaning"].strip() and reason["fix"].strip(), reason["reason"]


def test_every_guard_reason_is_in_the_reference():
    from vouch.guard._engine import REASONS

    catalog = json.loads((SCRIPTS / "refusals.json").read_text())
    assert [r for r in REASONS if r not in catalog] == []


def test_every_reason_a_vector_expects_is_in_the_reference():
    catalog = json.loads((SCRIPTS / "refusals.json").read_text())
    missing = sorted(
        {gen_refusals.generalize(r) for r in gen_refusals.vector_reasons()} - set(catalog)
    )
    assert missing == []


# ---------------------------------------------------------------------------
# Python and TypeScript APIs
# ---------------------------------------------------------------------------


def test_every_public_python_name_has_a_docstring_and_an_example():
    gaps = api_coverage.python_gaps()
    assert gaps == {"noDescription": [], "noExample": []}


def test_typescript_exports_keep_their_docs():
    model = api_coverage.typedoc_json()
    if model is None:
        if os.environ.get("REFERENCE_REQUIRE_TYPEDOC"):
            pytest.fail("TypeDoc is not installed (npm install in packages/sdk-ts)")
        pytest.skip("TypeDoc is not installed (npm install in packages/sdk-ts)")
    found = api_coverage.problems(
        {"noDescription": [], "noExample": []}, api_coverage.typescript_gaps(model)
    )
    assert found == []
