"""The npm publish step labels each release and never moves `latest` backwards."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "npm-publish-once.sh"

FAKE_NPM = """#!/usr/bin/env bash
# A stand-in for npm: `view` reads the registry from $REGISTRY, `publish`
# records its arguments and adds the version to the registry.
reg="$REGISTRY"
if [ "$1" = view ]; then
  if [ -n "$VIEW_FAILS" ]; then echo "${VIEW_FAILS}" >&2; exit 1; fi
  echo "npm warn config production Use --omit=dev instead." >&2
  spec="$2"
  case "$spec" in
    *@[0-9]*) v="${spec##*@}"; grep -qx "$v" "$reg/versions" 2>/dev/null && echo "$v"; exit 0 ;;
  esac
  if [ -s "$reg/latest" ]; then cat "$reg/latest"; exit 0; fi
  echo "npm ERR! code E404" >&2; exit 1
fi
if [ "$1" = publish ]; then
  echo "$*" > "$reg/published"
  node -p "require('./package.json').version" >> "$reg/versions"
  exit 0
fi
exit 2
"""

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("node") is None,
    reason="needs bash and node",
)


def run(tmp_path, version, latest="", on_registry=(), view_fails=""):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "package.json").write_text(json.dumps({"name": "@example/pkg", "version": version}))
    reg = tmp_path / "registry"
    reg.mkdir()
    (reg / "latest").write_text(latest)
    (reg / "versions").write_text("".join(v + "\n" for v in on_registry))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    npm = bin_dir / "npm"
    npm.write_text(FAKE_NPM)
    npm.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", REGISTRY=str(reg))
    env["VIEW_FAILS"] = view_fails
    done = subprocess.run(
        ["bash", str(SCRIPT)], cwd=pkg, env=env, capture_output=True, text=True, timeout=60
    )
    published = reg / "published"
    return done, published.read_text() if published.exists() else None


@needs_tools
def test_a_test_version_goes_out_as_next(tmp_path):
    done, published = run(tmp_path, "6.0.0-rc.1", latest="5.4.1")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "--tag next" in published


@needs_tools
def test_a_newer_release_goes_out_as_latest(tmp_path):
    done, published = run(tmp_path, "6.0.0", latest="5.4.1")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "--tag latest" in published


@needs_tools
def test_a_first_release_goes_out_as_latest(tmp_path):
    done, published = run(tmp_path, "1.0.0")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "--tag latest" in published


@needs_tools
@pytest.mark.parametrize("version", ["4.4.0", "5.4.0", "5.3.9"])
def test_a_release_older_than_latest_is_refused_before_publishing(tmp_path, version):
    done, published = run(tmp_path, version, latest="5.4.1")
    assert done.returncode != 0
    assert published is None
    assert "refusing" in done.stdout


@needs_tools
def test_a_version_already_on_npm_is_skipped(tmp_path):
    done, published = run(tmp_path, "5.4.1", latest="5.4.1", on_registry=["5.4.1"])
    assert done.returncode == 0
    assert published is None
    assert "already on npm" in done.stdout


@needs_tools
@pytest.mark.parametrize(
    "error",
    ["npm ERR! code ETIMEDOUT", "npm ERR! network request to https://example.test/E404 failed"],
)
def test_a_registry_error_stops_the_publish(tmp_path, error):
    done, published = run(tmp_path, "6.0.0", latest="5.4.1", view_fails=error)
    assert done.returncode != 0
    assert published is None


@needs_tools
def test_an_npm_warning_never_hides_a_newer_latest(tmp_path):
    # npm prints warnings on stderr; they must not be read as the version.
    done, published = run(tmp_path, "6.0.0", latest="7.0.0")
    assert done.returncode != 0
    assert published is None
    assert "refusing" in done.stdout


@needs_tools
def test_an_unreadable_latest_stops_the_publish(tmp_path):
    done, published = run(tmp_path, "6.0.0", latest="not-a-version")
    assert done.returncode != 0
    assert published is None


@needs_tools
@pytest.mark.parametrize(("version", "ok"), [("6.0.0", True), ("5.4.2", False)])
def test_a_release_is_compared_with_a_test_version_in_semver_order(tmp_path, version, ok):
    done, published = run(tmp_path, version, latest="6.0.0-rc.2")
    assert (done.returncode == 0) is ok, done.stdout + done.stderr
    assert (published is not None) is ok
